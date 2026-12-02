//go:build linux

package fusefs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"golang.org/x/sys/unix"
)

const renameNoReplace = 1 // Linux RENAME_NOREPLACE

type cipherNode struct {
	fs.Inode
	cfs *CipherFS
}

var (
	_ fs.InodeEmbedder = (*cipherNode)(nil)
	_ fs.NodeLookuper  = (*cipherNode)(nil)
	_ fs.NodeGetattrer = (*cipherNode)(nil)
	_ fs.NodeSetattrer = (*cipherNode)(nil)
	_ fs.NodeReaddirer = (*cipherNode)(nil)
	_ fs.NodeOpener    = (*cipherNode)(nil)
	_ fs.NodeCreater   = (*cipherNode)(nil)
	_ fs.NodeReader    = (*cipherNode)(nil)
	_ fs.NodeWriter    = (*cipherNode)(nil)
	_ fs.NodeFlusher   = (*cipherNode)(nil)
	_ fs.NodeFsyncer   = (*cipherNode)(nil)
	_ fs.NodeReleaser  = (*cipherNode)(nil)
	_ fs.NodeMkdirer    = (*cipherNode)(nil)
	_ fs.NodeRmdirer    = (*cipherNode)(nil)
	_ fs.NodeUnlinker  = (*cipherNode)(nil)
	_ fs.NodeRenamer   = (*cipherNode)(nil)
	_ fs.NodeSymlinker = (*cipherNode)(nil)
	_ fs.NodeReadlinker = (*cipherNode)(nil)
	_ fs.NodeLinker    = (*cipherNode)(nil)
	_ fs.NodeStatfser  = (*cipherNode)(nil)
)

type cipherHandle struct {
	cf *CipherFile
}

var (
	_ fs.FileReader    = (*cipherHandle)(nil)
	_ fs.FileWriter    = (*cipherHandle)(nil)
	_ fs.FileGetattrer = (*cipherHandle)(nil)
	_ fs.FileSetattrer = (*cipherHandle)(nil)
	_ fs.FileFlusher   = (*cipherHandle)(nil)
	_ fs.FileFsyncer   = (*cipherHandle)(nil)
	_ fs.FileReleaser  = (*cipherHandle)(nil)
)

func (h *cipherHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	readN, err := h.cf.ReadAt(dest, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fs.ToErrno(err)
	}
	return fuse.ReadResultData(dest[:readN]), 0
}

func (h *cipherHandle) Write(ctx context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	written, err := h.cf.WriteAt(data, off)
	if err != nil {
		return uint32(written), fs.ToErrno(err)
	}
	return uint32(written), 0
}

func (h *cipherHandle) Getattr(ctx context.Context, out *fuse.AttrOut) syscall.Errno {
	_, attr, errno := stableAndAttrFromFile(h.cf)
	if errno != 0 {
		return errno
	}
	out.Attr = attr
	return 0
}

func (h *cipherHandle) Setattr(ctx context.Context, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if size, ok := in.GetSize(); ok {
		if err := h.cf.Truncate(int64(size)); err != nil {
			return fs.ToErrno(err)
		}
	}
	if mode, ok := in.GetMode(); ok {
		if err := h.cf.Chmod(os.FileMode(mode)); err != nil {
			return fs.ToErrno(err)
		}
	}
	atime, hasA := in.GetATime()
	mtime, hasM := in.GetMTime()
	if hasA || hasM {
		if !hasA || !hasM {
			now := time.Now()
			if info, err := h.cf.Stat(); err == nil {
				if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
					if !hasA {
						atime = time.Unix(st.Atim.Sec, st.Atim.Nsec)
					}
					if !hasM {
						mtime = time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
					}
				} else {
					if !hasA {
						atime = now
					}
					if !hasM {
						mtime = now
					}
				}
			} else {
				if !hasA {
					atime = now
				}
				if !hasM {
					mtime = now
				}
			}
		}
		tv := []unix.Timeval{
			unix.NsecToTimeval(atime.UnixNano()),
			unix.NsecToTimeval(mtime.UnixNano()),
		}
		if err := unix.Futimes(int(h.cf.File().Fd()), tv); err != nil {
			return fs.ToErrno(err)
		}
	}
	return h.Getattr(ctx, out)
}

func (h *cipherHandle) Flush(ctx context.Context) syscall.Errno {
	return 0
}

func (h *cipherHandle) Fsync(ctx context.Context, flags uint32) syscall.Errno {
	if err := h.cf.Sync(); err != nil {
		return fs.ToErrno(err)
	}
	return 0
}

func (h *cipherHandle) Release(ctx context.Context) syscall.Errno {
	if err := h.cf.Close(); err != nil {
		return fs.ToErrno(err)
	}
	return 0
}

func (n *cipherNode) relPath() string {
	return n.Path(n.Root())
}

func fillAttrFromStat(st *syscall.Stat_t, rel string, cfs *CipherFS, out *fuse.Attr) syscall.Errno {
	out.FromStat(st)
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		plainSize, err := PlainSize(st.Size)
		if err != nil {
			return syscall.EIO
		}
		out.Size = uint64(plainSize)
		out.Blocks = (out.Size + 511) / 512
	case syscall.S_IFLNK:
		if cfs != nil {
			if target, err := cfs.Readlink(rel); err == nil {
				out.Size = uint64(len(target))
			}
		}
	}
	return 0
}

func stableAndAttrFromFile(cf *CipherFile) (fs.StableAttr, fuse.Attr, syscall.Errno) {
	info, err := cf.Stat()
	if err != nil {
		return fs.StableAttr{}, fuse.Attr{}, fs.ToErrno(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fs.StableAttr{}, fuse.Attr{}, syscall.EIO
	}
	var attr fuse.Attr
	if errno := fillAttrFromStat(st, "", nil, &attr); errno != 0 {
		return fs.StableAttr{}, fuse.Attr{}, errno
	}
	sa := fs.StableAttr{
		Mode: uint32(st.Mode & syscall.S_IFMT),
		Ino:  st.Ino,
	}
	return sa, attr, 0
}

func (n *cipherNode) statNode(rel string) (fs.StableAttr, fuse.Attr, syscall.Errno) {
	cipherPath, _, err := n.cfs.ResolveCipherPath(rel)
	if err != nil {
		return fs.StableAttr{}, fuse.Attr{}, fs.ToErrno(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(cipherPath, &st); err != nil {
		return fs.StableAttr{}, fuse.Attr{}, fs.ToErrno(err)
	}
	var attr fuse.Attr
	if errno := fillAttrFromStat(&st, rel, n.cfs, &attr); errno != 0 {
		return fs.StableAttr{}, fuse.Attr{}, errno
	}
	sa := fs.StableAttr{
		Mode: uint32(st.Mode & syscall.S_IFMT),
		Ino:  st.Ino,
	}
	return sa, attr, 0
}

func (n *cipherNode) fillAttr(rel string, out *fuse.Attr) syscall.Errno {
	_, attr, errno := n.statNode(rel)
	if errno != 0 {
		return errno
	}
	*out = attr
	return 0
}

func (n *cipherNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	childRel := name
	if parent := n.relPath(); parent != "" {
		childRel = parent + "/" + name
	}
	sa, attr, errno := n.statNode(childRel)
	if errno != 0 {
		return nil, errno
	}
	out.Attr = attr
	child := &cipherNode{cfs: n.cfs}
	return n.NewInode(ctx, child, sa), 0
}

func (n *cipherNode) Getattr(ctx context.Context, f fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if fh, ok := f.(*cipherHandle); ok && fh != nil && fh.cf != nil {
		return fh.Getattr(ctx, out)
	}
	return n.fillAttr(n.relPath(), &out.Attr)
}

func (n *cipherNode) Setattr(ctx context.Context, f fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if fh, ok := f.(*cipherHandle); ok && fh != nil && fh.cf != nil {
		return fh.Setattr(ctx, in, out)
	}
	rel := n.relPath()
	if size, ok := in.GetSize(); ok {
		if err := n.cfs.Truncate(rel, int64(size)); err != nil {
			return fs.ToErrno(err)
		}
	}
	if mode, ok := in.GetMode(); ok {
		if err := n.cfs.Chmod(rel, os.FileMode(mode)); err != nil {
			return fs.ToErrno(err)
		}
	}
	atime, hasA := in.GetATime()
	mtime, hasM := in.GetMTime()
	if hasA || hasM {
		if !hasA || !hasM {
			if info, statErr := n.cfs.Stat(rel); statErr == nil {
				if !hasA {
					atime = info.ModTime
				}
				if !hasM {
					mtime = info.ModTime
				}
			} else {
				now := time.Now()
				if !hasA {
					atime = now
				}
				if !hasM {
					mtime = now
				}
			}
		}
		if err := n.cfs.Chtimes(rel, atime, mtime); err != nil {
			return fs.ToErrno(err)
		}
	}
	return n.fillAttr(rel, &out.Attr)
}

func (n *cipherNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	entries, err := n.cfs.ReadDir(n.relPath())
	if err != nil {
		return nil, fs.ToErrno(err)
	}
	fuseEntries := make([]fuse.DirEntry, 0, len(entries))
	for _, ent := range entries {
		mode := uint32(syscall.S_IFREG)
		if ent.IsDir {
			mode = syscall.S_IFDIR
		} else if ent.Mode&os.ModeSymlink != 0 {
			mode = syscall.S_IFLNK
		}
		fuseEntries = append(fuseEntries, fuse.DirEntry{
			Name: ent.Name,
			Mode: mode,
		})
	}
	return fs.NewListDirStream(fuseEntries), 0
}

func (n *cipherNode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	cf, err := n.cfs.OpenFile(n.relPath(), int(flags), 0)
	if err != nil {
		return nil, 0, fs.ToErrno(err)
	}
	// Do not use FOPEN_DIRECT_IO so Git mmap on .git/index and packfiles works via page cache.
	return &cipherHandle{cf: cf}, 0, 0
}

func (n *cipherNode) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	childRel := name
	if parent := n.relPath(); parent != "" {
		childRel = parent + "/" + name
	}
	cf, err := n.cfs.OpenFile(childRel, int(flags)|syscall.O_CREAT, os.FileMode(mode))
	if err != nil {
		return nil, nil, 0, fs.ToErrno(err)
	}
	sa, attr, errno := stableAndAttrFromFile(cf)
	if errno != 0 {
		_ = cf.Close()
		return nil, nil, 0, errno
	}
	out.Attr = attr
	child := &cipherNode{cfs: n.cfs}
	return n.NewInode(ctx, child, sa), &cipherHandle{cf: cf}, 0, 0
}

func (n *cipherNode) Read(ctx context.Context, f fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if fh, ok := f.(*cipherHandle); ok && fh != nil && fh.cf != nil {
		return fh.Read(ctx, dest, off)
	}
	readN, err := n.cfs.ReadAt(n.relPath(), dest, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fs.ToErrno(err)
	}
	return fuse.ReadResultData(dest[:readN]), 0
}

func (n *cipherNode) Write(ctx context.Context, f fs.FileHandle, data []byte, off int64) (uint32, syscall.Errno) {
	if fh, ok := f.(*cipherHandle); ok && fh != nil && fh.cf != nil {
		return fh.Write(ctx, data, off)
	}
	written, err := n.cfs.WriteAt(n.relPath(), data, off)
	if err != nil {
		return uint32(written), fs.ToErrno(err)
	}
	return uint32(written), 0
}

func (n *cipherNode) Flush(ctx context.Context, f fs.FileHandle) syscall.Errno {
	if fh, ok := f.(*cipherHandle); ok && fh != nil {
		return fh.Flush(ctx)
	}
	return 0
}

func (n *cipherNode) Fsync(ctx context.Context, f fs.FileHandle, flags uint32) syscall.Errno {
	if fh, ok := f.(*cipherHandle); ok && fh != nil && fh.cf != nil {
		return fh.Fsync(ctx, flags)
	}
	return 0
}

func (n *cipherNode) Release(ctx context.Context, f fs.FileHandle) syscall.Errno {
	if fh, ok := f.(*cipherHandle); ok && fh != nil && fh.cf != nil {
		return fh.Release(ctx)
	}
	return 0
}

func (n *cipherNode) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	childRel := name
	if parent := n.relPath(); parent != "" {
		childRel = parent + "/" + name
	}
	if err := n.cfs.Mkdir(childRel, os.FileMode(mode)); err != nil {
		return nil, fs.ToErrno(err)
	}
	sa, attr, errno := n.statNode(childRel)
	if errno != 0 {
		return nil, errno
	}
	out.Attr = attr
	child := &cipherNode{cfs: n.cfs}
	return n.NewInode(ctx, child, sa), 0
}

func (n *cipherNode) Rmdir(ctx context.Context, name string) syscall.Errno {
	childRel := name
	if parent := n.relPath(); parent != "" {
		childRel = parent + "/" + name
	}
	if err := n.cfs.Rmdir(childRel); err != nil {
		return fs.ToErrno(err)
	}
	return 0
}

func (n *cipherNode) Unlink(ctx context.Context, name string) syscall.Errno {
	childRel := name
	if parent := n.relPath(); parent != "" {
		childRel = parent + "/" + name
	}
	if err := n.cfs.Unlink(childRel); err != nil {
		return fs.ToErrno(err)
	}
	return 0
}

func (n *cipherNode) Rename(ctx context.Context, name string, newParent fs.InodeEmbedder, newName string, flags uint32) syscall.Errno {
	if flags&^renameNoReplace != 0 {
		return syscall.EINVAL
	}
	oldRel := name
	if parent := n.relPath(); parent != "" {
		oldRel = parent + "/" + name
	}
	dstNode, ok := newParent.(*cipherNode)
	if !ok {
		return syscall.EINVAL
	}
	newRel := newName
	if parent := dstNode.relPath(); parent != "" {
		newRel = parent + "/" + newName
	}
	if err := n.cfs.RenameWithFlags(oldRel, newRel, flags&renameNoReplace != 0); err != nil {
		return fs.ToErrno(err)
	}
	return 0
}

func (n *cipherNode) Symlink(ctx context.Context, target, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	childRel := name
	if parent := n.relPath(); parent != "" {
		childRel = parent + "/" + name
	}
	if err := n.cfs.Symlink(target, childRel); err != nil {
		return nil, fs.ToErrno(err)
	}
	sa, attr, errno := n.statNode(childRel)
	if errno != 0 {
		return nil, errno
	}
	out.Attr = attr
	child := &cipherNode{cfs: n.cfs}
	return n.NewInode(ctx, child, sa), 0
}

func (n *cipherNode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	target, err := n.cfs.Readlink(n.relPath())
	if err != nil {
		return nil, fs.ToErrno(err)
	}
	return []byte(target), 0
}

func (n *cipherNode) Link(ctx context.Context, target fs.InodeEmbedder, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	targetNode, ok := target.(*cipherNode)
	if !ok {
		return nil, syscall.EINVAL
	}
	newRel := name
	if parent := n.relPath(); parent != "" {
		newRel = parent + "/" + name
	}
	if err := n.cfs.Link(targetNode.relPath(), newRel); err != nil {
		return nil, fs.ToErrno(err)
	}
	sa, attr, errno := n.statNode(newRel)
	if errno != 0 {
		return nil, errno
	}
	out.Attr = attr
	child := &cipherNode{cfs: n.cfs}
	return n.NewInode(ctx, child, sa), 0
}

func (n *cipherNode) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	var st syscall.Statfs_t
	if err := syscall.Statfs(n.cfs.BackingRoot(), &st); err != nil {
		return fs.ToErrno(err)
	}
	out.Blocks = st.Blocks
	out.Bfree = st.Bfree
	out.Bavail = st.Bavail
	out.Files = st.Files
	out.Ffree = st.Ffree
	out.Bsize = uint32(st.Bsize)
	out.NameLen = 255
	out.Frsize = uint32(st.Frsize)
	return 0
}

// Mount exposes cipherDir in plaintext at mountpoint over Linux FUSE until ctx is cancelled
// or SIGINT/SIGTERM is received.
func Mount(ctx context.Context, cipherDir, mountpoint string, ks *crypto.KeySet, opts MountOptions) error {
	absMnt, err := filepath.Abs(mountpoint)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absMnt, 0o755); err != nil {
		return fmt.Errorf("fusefs: create mountpoint %s: %w", absMnt, err)
	}

	cfs, err := NewCipherFS(cipherDir, ks)
	if err != nil {
		return err
	}

	root := &cipherNode{cfs: cfs}
	timeout := time.Second
	fsOpts := &fs.Options{
		MountOptions: fuse.MountOptions{
			AllowOther: opts.AllowOther,
			Debug:      opts.Debug,
			FsName:     "githidecrypt",
			Name:       "githidecrypt",
		},
		EntryTimeout: &timeout,
		AttrTimeout:  &timeout,
	}

	server, err := fs.Mount(absMnt, root, fsOpts)
	if err != nil {
		return fmt.Errorf("fusefs: mount %s: %w", absMnt, err)
	}
	if err := server.WaitMount(); err != nil {
		_ = server.Unmount()
		return fmt.Errorf("fusefs: wait mount %s: %w", absMnt, err)
	}

	if opts.ReadyFD > 0 {
		readyFile := os.NewFile(uintptr(opts.ReadyFD), "ready")
		_, _ = readyFile.Write([]byte{1})
		_ = readyFile.Close()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			_ = server.Unmount()
		case <-sigCh:
			_ = server.Unmount()
		}
	}()

	server.Wait()
	return nil
}

// Unmount unmounts a FUSE filesystem mounted at mountpoint.
func Unmount(mountpoint string) error {
	absMnt, err := filepath.Abs(mountpoint)
	if err != nil {
		return err
	}
	var lastErr error
	for _, cmd := range [][]string{
		{"fusermount3", "-u", absMnt},
		{"fusermount", "-u", absMnt},
		{"umount", absMnt},
	} {
		path, lookErr := exec.LookPath(cmd[0])
		if lookErr != nil {
			continue
		}
		out, err := exec.Command(path, cmd[1:]...).CombinedOutput()
		if err == nil {
			return nil
		}
		lastErr = fmt.Errorf("%s: %v (%s)", cmd[0], err, string(out))
	}
	if lastErr != nil {
		return lastErr
	}
	return errors.New("fusefs: no unmount utility (fusermount3, fusermount, umount) found in PATH")
}
