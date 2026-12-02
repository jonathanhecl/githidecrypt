package fusefs

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// FuseHeaderFile stores Argon2id parameters and key verification token at the cipher directory root.
	FuseHeaderFile = ".githidecrypt-fuse.json"
	// DirIVFile stores the 16-byte per-directory IV for filename encryption.
	DirIVFile = ".githidecrypt.diriv"
	// LongNamePrefix is the sidecar filename prefix storing full encrypted long filenames.
	LongNamePrefix = ".githidecrypt.longname."
	// LongDiskPrefix is the backing entry name prefix when an encrypted name exceeds MaxDirectNameBytes.
	LongDiskPrefix = "githidecrypt.long."

	// FileVersion is the FUSE encrypted file header version.
	FileVersion byte = 1
	// FileIDSize is the byte length of the per-file random ID bound into every block's AAD.
	FileIDSize = 16
	// FileHeaderSize is 4-byte magic ("GHCF") + 1-byte version + 16-byte fileID.
	FileHeaderSize = 4 + 1 + FileIDSize
	// PlainBlockSize is the plaintext chunk size per encrypted block.
	PlainBlockSize = 4096
	// BlockOverhead is the XChaCha20-Poly1305 24-byte nonce + 16-byte tag per block.
	BlockOverhead = chacha20poly1305.NonceSizeX + 16
	// CipherBlockSize is the maximum ciphertext size of a full 4096-byte plaintext block.
	CipherBlockSize = PlainBlockSize + BlockOverhead
	// MaxDirectNameBytes triggers long-name sidecar encoding above this threshold.
	MaxDirectNameBytes = 140

	dirIVLen       = 16
	symlinkPrefix  = "ghclink:"
	symlinkAAD     = "githidecrypt:fuse:symlink"
)

var (
	fileMagic = [4]byte{'G', 'H', 'C', 'F'}

	// ErrInvalidCipherFile is returned when a backing encrypted file header or block layout is invalid.
	ErrInvalidCipherFile = errors.New("fusefs: invalid encrypted file format")
)

// FileInfo describes a decrypted virtual filesystem entry.
type FileInfo struct {
	Name    string
	Size    int64
	Mode    os.FileMode
	ModTime time.Time
	IsDir   bool
}

// DirEntry describes a decrypted entry inside a directory.
type DirEntry struct {
	Name  string
	IsDir bool
	Mode  os.FileMode
}

// CipherFS provides encrypted-at-rest file, directory, filename, and symlink operations
// over a backing cipher directory. It is safe for concurrent use across goroutines.
type CipherFS struct {
	root       string
	ks         *crypto.KeySet
	locksMu    sync.Mutex
	inodeLocks map[fileLockKey]*refMutex
	dirIVMu    sync.RWMutex
	dirIVCache map[string][]byte
}

type refMutex struct {
	mu   sync.Mutex
	refs int
}

// CipherFile is an open handle to an encrypted backing file. It keeps the underlying
// file descriptor and file ID cached across reads/writes and preserves POSIX semantics
// across Rename and Unlink.
type CipherFile struct {
	cfs        *CipherFS
	f          *os.File
	lockKey    fileLockKey
	mu         *sync.Mutex
	fileID     []byte
	appendMode bool
	closed     bool
}

// IsInternalFile reports whether name is githidecrypt FUSE metadata hidden from the plaintext view.
func IsInternalFile(name string) bool {
	return name == FuseHeaderFile || name == DirIVFile || strings.HasPrefix(name, LongNamePrefix)
}

// InitCipherDir initializes cipherDir with .githidecrypt-fuse.json and root .githidecrypt.diriv.
func InitCipherDir(cipherDir string, ks *crypto.KeySet, params crypto.Argon2Params) error {
	if err := os.MkdirAll(cipherDir, 0o700); err != nil {
		return fmt.Errorf("fusefs: create cipher dir %s: %w", cipherDir, err)
	}
	if _, err := os.Stat(filepath.Join(cipherDir, FuseHeaderFile)); err == nil {
		return fmt.Errorf("fusefs: %s already initialized", cipherDir)
	}
	entries, err := os.ReadDir(cipherDir)
	if err != nil {
		return fmt.Errorf("fusefs: read cipher dir %s: %w", cipherDir, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("fusefs: cipher dir %s is not empty", cipherDir)
	}

	hdr, err := vault.NewHeader(ks, params)
	if err != nil {
		return err
	}
	hdrBytes, err := hdr.MarshalJSONBytes()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cipherDir, FuseHeaderFile), hdrBytes, 0o600); err != nil {
		return fmt.Errorf("fusefs: write header: %w", err)
	}
	if err := writeDirIV(cipherDir); err != nil {
		return err
	}
	return nil
}

// LoadFuseHeader reads and validates .githidecrypt-fuse.json from cipherDir.
func LoadFuseHeader(cipherDir string) (*vault.Header, error) {
	data, err := os.ReadFile(filepath.Join(cipherDir, FuseHeaderFile))
	if err != nil {
		return nil, err
	}
	return vault.ParseHeader(data)
}

// NewCipherFS creates a CipherFS rooted at an initialized cipherDir.
func NewCipherFS(cipherDir string, ks *crypto.KeySet) (*CipherFS, error) {
	absRoot, err := filepath.Abs(cipherDir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(absRoot, DirIVFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := writeDirIV(absRoot); err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	return &CipherFS{
		root:       absRoot,
		ks:         ks,
		inodeLocks: make(map[fileLockKey]*refMutex),
		dirIVCache: make(map[string][]byte),
	}, nil
}

// BackingRoot returns the absolute path of the encrypted backing directory.
func (c *CipherFS) BackingRoot() string {
	return c.root
}

func (c *CipherFS) acquireInodeLock(key fileLockKey) *sync.Mutex {
	c.locksMu.Lock()
	defer c.locksMu.Unlock()
	rm, ok := c.inodeLocks[key]
	if !ok {
		rm = &refMutex{}
		c.inodeLocks[key] = rm
	}
	rm.refs++
	return &rm.mu
}

func (c *CipherFS) releaseInodeLock(key fileLockKey) {
	c.locksMu.Lock()
	defer c.locksMu.Unlock()
	rm, ok := c.inodeLocks[key]
	if !ok {
		return
	}
	rm.refs--
	if rm.refs <= 0 {
		delete(c.inodeLocks, key)
	}
}

// PlainSize converts a backing ciphertext file size to its plaintext byte size in O(1).
func PlainSize(cipherSize int64) (int64, error) {
	if cipherSize == 0 {
		return 0, nil
	}
	if cipherSize < FileHeaderSize {
		return 0, ErrInvalidCipherFile
	}
	body := cipherSize - FileHeaderSize
	if body == 0 {
		return 0, nil
	}
	fullBlocks := body / CipherBlockSize
	rem := body % CipherBlockSize
	if rem == 0 {
		return fullBlocks * PlainBlockSize, nil
	}
	if rem <= BlockOverhead {
		return 0, ErrInvalidCipherFile
	}
	return fullBlocks*PlainBlockSize + (rem - BlockOverhead), nil
}

// EncryptName deterministically encrypts plainName under dirIV and returns the backing
// disk name plus optional long-name sidecar metadata.
func (c *CipherFS) EncryptName(dirIV []byte, plainName string) (diskName, sidecarName, encToken string, err error) {
	if plainName == "" || plainName == "." || plainName == ".." || strings.ContainsRune(plainName, '/') || strings.ContainsRune(plainName, 0) {
		return "", "", "", os.ErrInvalid
	}
	nonce := c.nameNonce(dirIV, plainName)
	sealed, err := crypto.SealWithNonce(c.ks.FuseNameKey, nonce, []byte(plainName), dirIV)
	if err != nil {
		return "", "", "", err
	}
	raw := make([]byte, len(nonce)+len(sealed))
	copy(raw, nonce)
	copy(raw[len(nonce):], sealed)
	encToken = base64.RawURLEncoding.EncodeToString(raw)

	if len(encToken) <= MaxDirectNameBytes {
		return encToken, "", encToken, nil
	}
	sum := sha256.Sum256([]byte(encToken))
	suffix := hex.EncodeToString(sum[:16])
	return LongDiskPrefix + suffix, LongNamePrefix + suffix, encToken, nil
}

// DecryptName decrypts a backing entry name in cipherDir using dirIV.
func (c *CipherFS) DecryptName(cipherDir string, dirIV []byte, diskName string) (string, error) {
	if IsInternalFile(diskName) {
		return "", os.ErrNotExist
	}
	encToken := diskName
	if strings.HasPrefix(diskName, LongDiskPrefix) {
		suffix := strings.TrimPrefix(diskName, LongDiskPrefix)
		rawSidecar, err := os.ReadFile(filepath.Join(cipherDir, LongNamePrefix+suffix))
		if err != nil {
			return "", err
		}
		encToken = strings.TrimSpace(string(rawSidecar))
	}
	return c.decryptNameToken(dirIV, encToken)
}

func (c *CipherFS) decryptNameToken(dirIV []byte, encToken string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encToken)
	if err != nil {
		return "", err
	}
	if len(raw) <= chacha20poly1305.NonceSizeX {
		return "", ErrInvalidCipherFile
	}
	nonce := raw[:chacha20poly1305.NonceSizeX]
	ciphertext := raw[chacha20poly1305.NonceSizeX:]
	plain, err := crypto.OpenWithNonce(c.ks.FuseNameKey, nonce, ciphertext, dirIV)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (c *CipherFS) nameNonce(dirIV []byte, plainName string) []byte {
	mac := hmac.New(sha256.New, c.ks.FuseNameNonceKey)
	mac.Write(dirIV)
	mac.Write([]byte{0})
	mac.Write([]byte(plainName))
	return mac.Sum(nil)[:chacha20poly1305.NonceSizeX]
}

// ResolveCipherPath maps a relative plaintext path (e.g. "a/b/c.txt") to its backing cipher path.
func (c *CipherFS) ResolveCipherPath(relPath string) (cipherPath string, sidecarPath string, err error) {
	clean := cleanRelPath(relPath)
	if clean == "" || clean == "." {
		return c.root, "", nil
	}
	parts := strings.Split(clean, "/")
	curDir := c.root
	for i, part := range parts {
		dirIV, err := c.readDirIV(curDir)
		if err != nil {
			return "", "", err
		}
		diskName, sidecarName, _, err := c.EncryptName(dirIV, part)
		if err != nil {
			return "", "", err
		}
		nextPath := filepath.Join(curDir, diskName)
		if i == len(parts)-1 {
			if sidecarName != "" {
				return nextPath, filepath.Join(curDir, sidecarName), nil
			}
			return nextPath, "", nil
		}
		curDir = nextPath
	}
	return c.root, "", nil
}

func (c *CipherFS) resolveParent(relPath string) (parentDir string, baseName string, dirIV []byte, err error) {
	clean := cleanRelPath(relPath)
	if clean == "" || clean == "." {
		return "", "", nil, os.ErrInvalid
	}
	idx := strings.LastIndexByte(clean, '/')
	var parentRel string
	if idx < 0 {
		parentRel = ""
		baseName = clean
	} else {
		parentRel = clean[:idx]
		baseName = clean[idx+1:]
	}
	parentDir, _, err = c.ResolveCipherPath(parentRel)
	if err != nil {
		return "", "", nil, err
	}
	dirIV, err = c.readDirIV(parentDir)
	if err != nil {
		return "", "", nil, err
	}
	return parentDir, baseName, dirIV, nil
}

// Stat returns virtual file metadata for relPath.
func (c *CipherFS) Stat(relPath string) (FileInfo, error) {
	cipherPath, _, err := c.ResolveCipherPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	st, err := os.Lstat(cipherPath)
	if err != nil {
		return FileInfo{}, err
	}
	size := st.Size()
	if st.Mode().IsRegular() {
		size, err = PlainSize(st.Size())
		if err != nil {
			return FileInfo{}, err
		}
	} else if st.Mode()&os.ModeSymlink != 0 {
		if target, linkErr := c.Readlink(relPath); linkErr == nil {
			size = int64(len(target))
		}
	}
	name := filepath.Base(cleanRelPath(relPath))
	if name == "." || name == "" {
		name = "/"
	}
	return FileInfo{
		Name:    name,
		Size:    size,
		Mode:    st.Mode(),
		ModTime: st.ModTime(),
		IsDir:   st.IsDir(),
	}, nil
}

// ReadDir lists decrypted visible entries in relPath.
func (c *CipherFS) ReadDir(relPath string) ([]DirEntry, error) {
	cipherDir, _, err := c.ResolveCipherPath(relPath)
	if err != nil {
		return nil, err
	}
	dirIV, err := c.readDirIV(cipherDir)
	if err != nil {
		return nil, err
	}
	rawEntries, err := os.ReadDir(cipherDir)
	if err != nil {
		return nil, err
	}

	out := make([]DirEntry, 0, len(rawEntries))
	for _, ent := range rawEntries {
		diskName := ent.Name()
		if IsInternalFile(diskName) {
			continue
		}
		plainName, err := c.DecryptName(cipherDir, dirIV, diskName)
		if err != nil {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		out = append(out, DirEntry{
			Name:  plainName,
			IsDir: ent.IsDir(),
			Mode:  info.Mode(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// OpenFile opens or creates an encrypted file with POSIX flags (honoring O_CREAT,
// O_EXCL, O_TRUNC, and O_APPEND) and returns an open CipherFile handle.
func (c *CipherFS) OpenFile(relPath string, flags int, mode os.FileMode) (*CipherFile, error) {
	parentDir, baseName, dirIV, err := c.resolveParent(relPath)
	if err != nil {
		return nil, err
	}
	diskName, sidecarName, encToken, err := c.EncryptName(dirIV, baseName)
	if err != nil {
		return nil, err
	}
	cipherPath := filepath.Join(parentDir, diskName)

	wantCreate := flags&os.O_CREATE != 0
	wantTrunc := flags&os.O_TRUNC != 0
	appendMode := flags&os.O_APPEND != 0
	accMode := flags & (os.O_WRONLY | os.O_RDWR)
	writable := accMode != os.O_RDONLY

	backingFlags := flags &^ (os.O_APPEND | os.O_TRUNC)
	if accMode == os.O_WRONLY {
		// Block AEAD writes must be able to read the file header and partial blocks.
		backingFlags = (backingFlags &^ os.O_WRONLY) | os.O_RDWR
	}

	var perm os.FileMode
	if wantCreate {
		if mode == 0 {
			perm = 0o644
		} else {
			perm = mode.Perm()
		}
	}

	f, err := os.OpenFile(cipherPath, backingFlags, perm)
	if err != nil {
		return nil, err
	}

	if wantCreate && sidecarName != "" {
		if err := os.WriteFile(filepath.Join(parentDir, sidecarName), []byte(encToken), 0o600); err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	lockKey := fileLockKeyForStat(st, cipherPath)
	mu := c.acquireInodeLock(lockKey)

	cf := &CipherFile{
		cfs:        c,
		f:          f,
		lockKey:    lockKey,
		mu:         mu,
		appendMode: appendMode,
	}

	mu.Lock()
	var initErr error
	if wantTrunc {
		if st.Size() >= FileHeaderSize {
			initErr = cf.ensureHeaderLocked(false)
			if initErr == nil {
				initErr = f.Truncate(FileHeaderSize)
			}
		} else if writable {
			if st.Size() > 0 {
				initErr = f.Truncate(0)
			}
			if initErr == nil {
				initErr = cf.ensureHeaderLocked(true)
			}
		}
	} else if st.Size() == 0 && writable {
		initErr = cf.ensureHeaderLocked(true)
	} else if st.Size() > 0 {
		initErr = cf.ensureHeaderLocked(false)
	}
	mu.Unlock()

	if initErr != nil {
		_ = cf.Close()
		return nil, initErr
	}
	return cf, nil
}

func (cf *CipherFile) ensureHeaderLocked(allowInit bool) error {
	if len(cf.fileID) == FileIDSize {
		return nil
	}
	id, err := readOrInitFileHeader(cf.f, allowInit)
	if err != nil {
		return err
	}
	cf.fileID = id
	return nil
}

// File returns the underlying backing *os.File.
func (cf *CipherFile) File() *os.File {
	return cf.f
}

// Stat returns the backing FileInfo for the open handle.
func (cf *CipherFile) Stat() (os.FileInfo, error) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.closed {
		return nil, os.ErrClosed
	}
	return cf.f.Stat()
}

// Chmod updates permissions on the open handle.
func (cf *CipherFile) Chmod(mode os.FileMode) error {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.closed {
		return os.ErrClosed
	}
	return cf.f.Chmod(mode)
}

// Sync flushes modified backing file data to disk.
func (cf *CipherFile) Sync() error {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.closed {
		return os.ErrClosed
	}
	return cf.f.Sync()
}

// Close closes the backing file descriptor and releases the per-inode lock reference.
// It is safe to call Close multiple times.
func (cf *CipherFile) Close() error {
	cf.mu.Lock()
	if cf.closed {
		cf.mu.Unlock()
		return nil
	}
	cf.closed = true
	err := cf.f.Close()
	cf.mu.Unlock()

	cf.cfs.releaseInodeLock(cf.lockKey)
	return err
}

// ReadAt reads up to len(dst) plaintext bytes from the open CipherFile starting at off.
func (cf *CipherFile) ReadAt(dst []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	if len(dst) == 0 {
		return 0, nil
	}

	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.closed {
		return 0, os.ErrClosed
	}

	st, err := cf.f.Stat()
	if err != nil {
		return 0, err
	}
	plainSize, err := PlainSize(st.Size())
	if err != nil {
		return 0, err
	}
	if off >= plainSize {
		return 0, io.EOF
	}
	if err := cf.ensureHeaderLocked(false); err != nil {
		return 0, err
	}

	toRead := len(dst)
	if off+int64(toRead) > plainSize {
		toRead = int(plainSize - off)
	}

	totalRead := 0
	for totalRead < toRead {
		curOff := off + int64(totalRead)
		blockIdx := uint64(curOff / PlainBlockSize)
		inBlock := int(curOff % PlainBlockSize)

		plainBlock, err := cf.cfs.readBlock(cf.f, cf.fileID, blockIdx, plainSize)
		if err != nil {
			return totalRead, err
		}
		avail := len(plainBlock) - inBlock
		if avail <= 0 {
			break
		}
		take := toRead - totalRead
		if take > avail {
			take = avail
		}
		copy(dst[totalRead:totalRead+take], plainBlock[inBlock:inBlock+take])
		totalRead += take
	}
	if totalRead < len(dst) {
		return totalRead, io.EOF
	}
	return totalRead, nil
}

// WriteAt encrypts and writes data into the open CipherFile at plaintext offset off
// (or at the current EOF when opened with O_APPEND).
func (cf *CipherFile) WriteAt(data []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}

	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.closed {
		return 0, os.ErrClosed
	}

	if err := cf.ensureHeaderLocked(true); err != nil {
		return 0, err
	}
	st, err := cf.f.Stat()
	if err != nil {
		return 0, err
	}
	plainSize, err := PlainSize(st.Size())
	if err != nil {
		return 0, err
	}

	if cf.appendMode {
		off = plainSize
	}

	if off > plainSize {
		if err := cf.cfs.extendWithZeros(cf.f, cf.fileID, plainSize, off); err != nil {
			return 0, err
		}
		plainSize = off
	}

	if len(data) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(data) {
		curOff := off + int64(written)
		blockIdx := uint64(curOff / PlainBlockSize)
		inBlock := int(curOff % PlainBlockSize)
		take := PlainBlockSize - inBlock
		if take > len(data)-written {
			take = len(data) - written
		}

		var blockPlain []byte
		if inBlock == 0 && (take == PlainBlockSize || curOff+int64(take) >= plainSize) {
			blockPlain = data[written : written+take]
		} else {
			blockPlain, err = cf.cfs.readBlockForModify(cf.f, cf.fileID, blockIdx, plainSize, inBlock+take)
			if err != nil {
				return written, err
			}
			copy(blockPlain[inBlock:inBlock+take], data[written:written+take])
		}

		if err := cf.cfs.writeBlock(cf.f, cf.fileID, blockIdx, blockPlain); err != nil {
			return written, err
		}
		if curOff+int64(take) > plainSize {
			plainSize = curOff + int64(take)
		}
		written += take
	}
	return written, nil
}

// Truncate resizes the open CipherFile to plaintext byte length size.
func (cf *CipherFile) Truncate(size int64) error {
	if size < 0 {
		return os.ErrInvalid
	}

	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.closed {
		return os.ErrClosed
	}

	st, err := cf.f.Stat()
	if err != nil {
		return err
	}
	if st.Size() == 0 && size == 0 {
		return nil
	}
	if err := cf.ensureHeaderLocked(true); err != nil {
		return err
	}
	if st.Size() == 0 {
		st, err = cf.f.Stat()
		if err != nil {
			return err
		}
	}
	curSize, err := PlainSize(st.Size())
	if err != nil {
		return err
	}

	if size == curSize {
		return nil
	}
	if size > curSize {
		return cf.cfs.extendWithZeros(cf.f, cf.fileID, curSize, size)
	}

	// Shrinking file.
	if size == 0 {
		return cf.f.Truncate(FileHeaderSize)
	}
	lastIdx := uint64((size - 1) / PlainBlockSize)
	rem := int(size % PlainBlockSize)
	if rem == 0 {
		rem = PlainBlockSize
	}
	blockPlain, err := cf.cfs.readBlock(cf.f, cf.fileID, lastIdx, curSize)
	if err != nil {
		return err
	}
	if err := cf.cfs.writeBlock(cf.f, cf.fileID, lastIdx, blockPlain[:rem]); err != nil {
		return err
	}
	newCipherSize := int64(FileHeaderSize) + int64(lastIdx)*CipherBlockSize + int64(rem+BlockOverhead)
	return cf.f.Truncate(newCipherSize)
}

// CreateFile creates and initializes a new encrypted file with a random 16-byte file ID header.
func (c *CipherFS) CreateFile(relPath string, mode os.FileMode) error {
	cf, err := c.OpenFile(relPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	return cf.Close()
}

// ReadAt reads up to len(dst) plaintext bytes from relPath starting at off.
func (c *CipherFS) ReadAt(relPath string, dst []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	if len(dst) == 0 {
		return 0, nil
	}
	cf, err := c.OpenFile(relPath, os.O_RDONLY, 0)
	if err != nil {
		return 0, err
	}
	defer cf.Close()
	return cf.ReadAt(dst, off)
}

// WriteAt encrypts and writes data into relPath at plaintext offset off.
func (c *CipherFS) WriteAt(relPath string, data []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	cf, err := c.OpenFile(relPath, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer cf.Close()
	return cf.WriteAt(data, off)
}

// Truncate resizes relPath to plaintext byte length size.
func (c *CipherFS) Truncate(relPath string, size int64) error {
	if size < 0 {
		return os.ErrInvalid
	}
	cf, err := c.OpenFile(relPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer cf.Close()
	return cf.Truncate(size)
}

func (c *CipherFS) extendWithZeros(f *os.File, fileID []byte, curSize, targetSize int64) error {
	pos := curSize
	for pos < targetSize {
		blockIdx := uint64(pos / PlainBlockSize)
		blockStart := int64(blockIdx) * PlainBlockSize
		blockEnd := blockStart + PlainBlockSize
		if blockEnd > targetSize {
			blockEnd = targetSize
		}
		targetLen := int(blockEnd - blockStart)
		blockPlain, err := c.readBlockForModify(f, fileID, blockIdx, pos, targetLen)
		if err != nil {
			return err
		}
		if err := c.writeBlock(f, fileID, blockIdx, blockPlain); err != nil {
			return err
		}
		pos = blockEnd
	}
	return nil
}

func (c *CipherFS) readBlockForModify(f *os.File, fileID []byte, blockIdx uint64, curPlainSize int64, minLen int) ([]byte, error) {
	blockStart := int64(blockIdx) * PlainBlockSize
	existingLen := 0
	if curPlainSize > blockStart {
		rem := curPlainSize - blockStart
		if rem > PlainBlockSize {
			existingLen = PlainBlockSize
		} else {
			existingLen = int(rem)
		}
	}
	bufLen := existingLen
	if minLen > bufLen {
		bufLen = minLen
	}
	buf := make([]byte, bufLen)
	if existingLen > 0 {
		plain, err := c.readBlock(f, fileID, blockIdx, curPlainSize)
		if err != nil {
			return nil, err
		}
		copy(buf, plain)
	}
	return buf, nil
}

func (c *CipherFS) readBlock(f *os.File, fileID []byte, blockIdx uint64, plainSize int64) ([]byte, error) {
	blockStart := int64(blockIdx) * PlainBlockSize
	expectedPlainLen := int(plainSize - blockStart)
	if expectedPlainLen <= 0 {
		return nil, io.EOF
	}
	if expectedPlainLen > PlainBlockSize {
		expectedPlainLen = PlainBlockSize
	}

	cipherOffset := int64(FileHeaderSize) + int64(blockIdx)*CipherBlockSize
	cipherBuf := make([]byte, expectedPlainLen+BlockOverhead)
	if _, err := f.ReadAt(cipherBuf, cipherOffset); err != nil {
		return nil, err
	}
	nonce := cipherBuf[:chacha20poly1305.NonceSizeX]
	ct := cipherBuf[chacha20poly1305.NonceSizeX:]
	aad := blockAAD(fileID, blockIdx)
	return crypto.OpenWithNonce(c.ks.FuseFileKey, nonce, ct, aad)
}

func (c *CipherFS) writeBlock(f *os.File, fileID []byte, blockIdx uint64, plain []byte) error {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	aad := blockAAD(fileID, blockIdx)
	ct, err := crypto.SealWithNonce(c.ks.FuseFileKey, nonce, plain, aad)
	if err != nil {
		return err
	}
	out := make([]byte, len(nonce)+len(ct))
	copy(out, nonce)
	copy(out[len(nonce):], ct)

	cipherOffset := int64(FileHeaderSize) + int64(blockIdx)*CipherBlockSize
	_, err = f.WriteAt(out, cipherOffset)
	return err
}

func blockAAD(fileID []byte, blockIdx uint64) []byte {
	aad := make([]byte, FileIDSize+8)
	copy(aad[:FileIDSize], fileID)
	binary.BigEndian.PutUint64(aad[FileIDSize:], blockIdx)
	return aad
}

func readOrInitFileHeader(f *os.File, allowEmpty bool) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() == 0 && allowEmpty {
		var hdr [FileHeaderSize]byte
		copy(hdr[:4], fileMagic[:])
		hdr[4] = FileVersion
		if _, err := rand.Read(hdr[5:FileHeaderSize]); err != nil {
			return nil, err
		}
		if _, err := f.WriteAt(hdr[:], 0); err != nil {
			return nil, err
		}
		return append([]byte(nil), hdr[5:FileHeaderSize]...), nil
	}
	if st.Size() < FileHeaderSize {
		return nil, ErrInvalidCipherFile
	}
	var hdr [FileHeaderSize]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != fileMagic[0] || hdr[1] != fileMagic[1] || hdr[2] != fileMagic[2] || hdr[3] != fileMagic[3] || hdr[4] != FileVersion {
		return nil, ErrInvalidCipherFile
	}
	return append([]byte(nil), hdr[5:FileHeaderSize]...), nil
}

// Mkdir creates an encrypted directory and initializes its fresh .githidecrypt.diriv.
func (c *CipherFS) Mkdir(relPath string, mode os.FileMode) error {
	parentDir, baseName, dirIV, err := c.resolveParent(relPath)
	if err != nil {
		return err
	}
	diskName, sidecarName, encToken, err := c.EncryptName(dirIV, baseName)
	if err != nil {
		return err
	}
	if mode == 0 {
		mode = 0o755
	}
	dirPath := filepath.Join(parentDir, diskName)
	if err := os.Mkdir(dirPath, mode.Perm()|0o700); err != nil {
		return err
	}
	iv, err := writeDirIVBytes(dirPath)
	if err != nil {
		_ = os.Remove(dirPath)
		return err
	}
	c.cacheDirIV(dirPath, iv)
	if sidecarName != "" {
		if err := os.WriteFile(filepath.Join(parentDir, sidecarName), []byte(encToken), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Rmdir removes an empty virtual directory (cleaning up .githidecrypt.diriv and sidecar).
func (c *CipherFS) Rmdir(relPath string) error {
	cipherPath, sidecarPath, err := c.ResolveCipherPath(relPath)
	if err != nil {
		return err
	}
	if cipherPath == c.root {
		return os.ErrPermission
	}
	entries, err := os.ReadDir(cipherPath)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if !IsInternalFile(ent.Name()) {
			return fmt.Errorf("fusefs: directory not empty: %w", os.ErrExist)
		}
	}
	for _, ent := range entries {
		_ = os.Remove(filepath.Join(cipherPath, ent.Name()))
	}
	if err := os.Remove(cipherPath); err != nil {
		return err
	}
	c.invalidateDirIV(cipherPath)
	if sidecarPath != "" {
		_ = os.Remove(sidecarPath)
	}
	return nil
}

// Unlink removes an encrypted file or symlink and any associated long-name sidecar.
func (c *CipherFS) Unlink(relPath string) error {
	cipherPath, sidecarPath, err := c.ResolveCipherPath(relPath)
	if err != nil {
		return err
	}
	if err := os.Remove(cipherPath); err != nil {
		return err
	}
	if sidecarPath != "" {
		_ = os.Remove(sidecarPath)
	}
	return nil
}

// Rename atomically renames or moves oldRel to newRel, re-encrypting the basename under
// the destination directory's dirIV and replacing an existing destination if present.
func (c *CipherFS) Rename(oldRel, newRel string) error {
	return c.RenameWithFlags(oldRel, newRel, false)
}

// RenameWithFlags renames or moves oldRel to newRel; when noReplace is true, it fails
// with os.ErrExist if newRel already exists.
func (c *CipherFS) RenameWithFlags(oldRel, newRel string, noReplace bool) error {
	oldCipher, oldSidecar, err := c.ResolveCipherPath(oldRel)
	if err != nil {
		return err
	}
	newParent, newBase, newDirIV, err := c.resolveParent(newRel)
	if err != nil {
		return err
	}
	newDisk, newSidecarName, newToken, err := c.EncryptName(newDirIV, newBase)
	if err != nil {
		return err
	}
	newCipher := filepath.Join(newParent, newDisk)
	if noReplace {
		if _, err := os.Lstat(newCipher); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var newSidecar string
	if newSidecarName != "" {
		newSidecar = filepath.Join(newParent, newSidecarName)
		if err := os.WriteFile(newSidecar, []byte(newToken), 0o600); err != nil {
			return err
		}
	}

	if err := os.Rename(oldCipher, newCipher); err != nil {
		if newSidecar != "" && newSidecar != oldSidecar {
			_ = os.Remove(newSidecar)
		}
		return err
	}
	c.invalidateDirIV(oldCipher)
	c.invalidateDirIV(newCipher)
	if oldSidecar != "" && oldSidecar != newSidecar {
		_ = os.Remove(oldSidecar)
	}
	return nil
}

// Symlink creates a symlink at linkRel whose target string is encrypted.
func (c *CipherFS) Symlink(target, linkRel string) error {
	parentDir, baseName, dirIV, err := c.resolveParent(linkRel)
	if err != nil {
		return err
	}
	diskName, sidecarName, encToken, err := c.EncryptName(dirIV, baseName)
	if err != nil {
		return err
	}
	env, err := crypto.Seal(c.ks.FuseFileKey, []byte(target), []byte(symlinkAAD))
	if err != nil {
		return err
	}
	encTarget := symlinkPrefix + base64.RawURLEncoding.EncodeToString(env)
	if err := os.Symlink(encTarget, filepath.Join(parentDir, diskName)); err != nil {
		return err
	}
	if sidecarName != "" {
		if err := os.WriteFile(filepath.Join(parentDir, sidecarName), []byte(encToken), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Readlink reads and decrypts the symlink target at linkRel.
func (c *CipherFS) Readlink(linkRel string) (string, error) {
	cipherPath, _, err := c.ResolveCipherPath(linkRel)
	if err != nil {
		return "", err
	}
	raw, err := os.Readlink(cipherPath)
	if err != nil {
		return "", err
	}
	enc, ok := strings.CutPrefix(raw, symlinkPrefix)
	if !ok {
		return "", ErrInvalidCipherFile
	}
	env, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	plain, err := crypto.Open(c.ks.FuseFileKey, env, []byte(symlinkAAD))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Link creates a hard link from oldRel to newRel.
func (c *CipherFS) Link(oldRel, newRel string) error {
	oldCipher, _, err := c.ResolveCipherPath(oldRel)
	if err != nil {
		return err
	}
	newParent, newBase, newDirIV, err := c.resolveParent(newRel)
	if err != nil {
		return err
	}
	newDisk, newSidecarName, newToken, err := c.EncryptName(newDirIV, newBase)
	if err != nil {
		return err
	}
	if err := os.Link(oldCipher, filepath.Join(newParent, newDisk)); err != nil {
		return err
	}
	if newSidecarName != "" {
		if err := os.WriteFile(filepath.Join(newParent, newSidecarName), []byte(newToken), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Chmod updates file permissions on relPath.
func (c *CipherFS) Chmod(relPath string, mode os.FileMode) error {
	cipherPath, _, err := c.ResolveCipherPath(relPath)
	if err != nil {
		return err
	}
	return os.Chmod(cipherPath, mode)
}

// Chtimes updates access and modification timestamps on relPath.
func (c *CipherFS) Chtimes(relPath string, atime, mtime time.Time) error {
	cipherPath, _, err := c.ResolveCipherPath(relPath)
	if err != nil {
		return err
	}
	return os.Chtimes(cipherPath, atime, mtime)
}

func writeDirIVBytes(dirPath string) ([]byte, error) {
	iv := make([]byte, dirIVLen)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dirPath, DirIVFile), iv, 0o600); err != nil {
		return nil, err
	}
	return iv, nil
}

func writeDirIV(dirPath string) error {
	_, err := writeDirIVBytes(dirPath)
	return err
}

func (c *CipherFS) cacheDirIV(dirPath string, iv []byte) {
	clean := filepath.Clean(dirPath)
	ivCopy := append([]byte(nil), iv...)
	c.dirIVMu.Lock()
	c.dirIVCache[clean] = ivCopy
	c.dirIVMu.Unlock()
}

func (c *CipherFS) invalidateDirIV(cipherPath string) {
	clean := filepath.Clean(cipherPath)
	prefix := clean + string(filepath.Separator)
	c.dirIVMu.Lock()
	delete(c.dirIVCache, clean)
	for k := range c.dirIVCache {
		if strings.HasPrefix(k, prefix) {
			delete(c.dirIVCache, k)
		}
	}
	c.dirIVMu.Unlock()
}

func (c *CipherFS) readDirIV(dirPath string) ([]byte, error) {
	clean := filepath.Clean(dirPath)
	c.dirIVMu.RLock()
	if iv, ok := c.dirIVCache[clean]; ok {
		c.dirIVMu.RUnlock()
		return iv, nil
	}
	c.dirIVMu.RUnlock()

	iv, err := os.ReadFile(filepath.Join(clean, DirIVFile))
	if err != nil {
		return nil, err
	}
	if len(iv) != dirIVLen {
		return nil, fmt.Errorf("fusefs: invalid diriv length %d in %s", len(iv), clean)
	}

	c.dirIVMu.Lock()
	if cached, ok := c.dirIVCache[clean]; ok {
		c.dirIVMu.Unlock()
		return cached, nil
	}
	c.dirIVCache[clean] = iv
	c.dirIVMu.Unlock()
	return iv, nil
}

func cleanRelPath(relPath string) string {
	p := filepath.ToSlash(strings.TrimSpace(relPath))
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimSuffix(p, "/")
	if p == "" || p == "." {
		return ""
	}
	return p
}
