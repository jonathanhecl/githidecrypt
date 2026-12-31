package remote

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

// KeyResolver resolves a KeySet and LocalKeyRecord for a remote vault snapshot.
type KeyResolver func(snap *vault.RemoteSnapshot) (*crypto.KeySet, *crypto.LocalKeyRecord, error)

// Helper implements the Git remote-helper protocol over stdin/stdout for githidecrypt vaults.
type Helper struct {
	RemoteName  string
	RemoteURL   string
	LocalGitDir string
	VaultBranch string
	In          io.Reader
	Out         io.Writer
	Err         io.Writer
	ResolveKey  KeyResolver

	store            *vault.Store
	sendObjectFormat bool
	force            bool
	dryRun           bool
	verbosity        int
	verbositySet     bool

	cachedSnap  *vault.RemoteSnapshot
	cachedKS    *crypto.KeySet
	cachedRec   *crypto.LocalKeyRecord
	cachedState *vault.RefState
}

// NormalizeRemoteURL strips a leading "githidecrypt::" or "githidecrypt://" transport prefix.
func NormalizeRemoteURL(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if rest, ok := strings.CutPrefix(u, "githidecrypt::"); ok {
		return rest
	}
	if rest, ok := strings.CutPrefix(u, "githidecrypt://"); ok {
		return rest
	}
	return u
}

// Run processes Git remote-helper commands from In until EOF or protocol termination.
func (h *Helper) Run() error {
	defer func() {
		if h.cachedKS != nil {
			h.cachedKS.Zero()
			h.cachedKS = nil
		}
	}()

	if h.VaultBranch == "" {
		h.VaultBranch = vault.DefaultVaultBranch
	}
	if !h.verbositySet {
		h.verbosity = 1
	}
	h.RemoteURL = NormalizeRemoteURL(h.RemoteURL)
	if h.RemoteURL == "" {
		return errors.New("remote: missing remote URL")
	}
	if h.LocalGitDir == "" {
		return errors.New("remote: missing local GIT_DIR")
	}

	h.store = vault.NewStore(h.LocalGitDir, h.RemoteURL, h.VaultBranch)
	meta := gitexec.LoadCommitMeta(h.LocalGitDir, h.RemoteName)
	h.store.CommitMeta = &meta
	if h.ResolveKey == nil {
		h.ResolveKey = h.defaultResolveKey
	}

	scanner := bufio.NewScanner(h.In)
	// Support long command lines if needed.
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	bw := bufio.NewWriter(h.Out)

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if line == "" {
			return bw.Flush()
		}

		switch {
		case line == "capabilities":
			if err := h.handleCapabilities(bw); err != nil {
				return err
			}
		case strings.HasPrefix(line, "option "):
			if err := h.handleOption(bw, strings.TrimPrefix(line, "option ")); err != nil {
				return err
			}
		case line == "list" || line == "list for-push":
			if err := h.handleList(bw); err != nil {
				return err
			}
		case strings.HasPrefix(line, "fetch "):
			if err := h.handleFetchBatch(scanner, bw, line); err != nil {
				return err
			}
		case strings.HasPrefix(line, "push "):
			if err := h.handlePushBatch(scanner, bw, line); err != nil {
				return err
			}
		default:
			return fmt.Errorf("remote: unsupported command %q", line)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("remote: read stdin: %w", err)
	}
	return bw.Flush()
}

func (h *Helper) handleCapabilities(bw *bufio.Writer) error {
	_, _ = bw.WriteString("fetch\npush\noption\nobject-format\n\n")
	return bw.Flush()
}

func (h *Helper) handleOption(bw *bufio.Writer, rest string) error {
	name, value, _ := strings.Cut(rest, " ")
	reply := "unsupported\n"

	switch name {
	case "verbosity":
		if v, err := strconv.Atoi(value); err == nil {
			h.verbosity = v
			h.verbositySet = true
			reply = "ok\n"
		} else {
			reply = "error invalid verbosity\n"
		}
	case "progress", "cloning", "followtags":
		reply = "ok\n"
	case "force":
		h.force = value == "true"
		reply = "ok\n"
	case "dry-run":
		h.dryRun = value == "true"
		reply = "ok\n"
	case "object-format":
		if value == "true" {
			h.sendObjectFormat = true
			reply = "ok\n"
		} else {
			reply = "error unsupported object-format value\n"
		}
	}

	_, _ = bw.WriteString(reply)
	return bw.Flush()
}

func (h *Helper) handleList(bw *bufio.Writer) error {
	snap, err := h.ensureSynced()
	if err != nil {
		return err
	}

	if snap.Empty {
		if h.sendObjectFormat {
			if localFmt, fmtErr := gitexec.ObjectFormat(h.LocalGitDir); fmtErr == nil && localFmt != "" {
				_, _ = fmt.Fprintf(bw, ":object-format %s\n", localFmt)
			}
		}
		_, _ = bw.WriteString("\n")
		return bw.Flush()
	}

	ks, _, err := h.ensureKey(snap)
	if err != nil {
		return err
	}
	state, err := h.store.LoadState(snap, ks)
	if err != nil {
		return err
	}
	h.cachedState = state

	if h.sendObjectFormat {
		fmtName := state.ObjectFormat
		if fmtName == "" {
			fmtName = "sha1"
		}
		_, _ = fmt.Fprintf(bw, ":object-format %s\n", fmtName)
	}

	refNames := make([]string, 0, len(state.Refs))
	for name := range state.Refs {
		refNames = append(refNames, name)
	}
	sort.Strings(refNames)

	for _, name := range refNames {
		_, _ = fmt.Fprintf(bw, "%s %s\n", state.Refs[name], name)
	}
	if state.Head != "" && state.Refs[state.Head] != "" {
		_, _ = fmt.Fprintf(bw, "@%s HEAD\n", state.Head)
	}
	_, _ = bw.WriteString("\n")
	return bw.Flush()
}

func (h *Helper) handleFetchBatch(scanner *bufio.Scanner, bw *bufio.Writer, firstLine string) error {
	wants := make([]string, 0, 4)
	addFetchLine := func(line string) error {
		fields := strings.Fields(strings.TrimPrefix(line, "fetch "))
		if len(fields) < 1 {
			return fmt.Errorf("remote: malformed fetch command %q", line)
		}
		wants = append(wants, fields[0])
		return nil
	}

	if err := addFetchLine(firstLine); err != nil {
		return err
	}
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if line == "" {
			break
		}
		if !strings.HasPrefix(line, "fetch ") {
			return fmt.Errorf("remote: unexpected command inside fetch batch: %q", line)
		}
		if err := addFetchLine(line); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	snap, err := h.ensureSynced()
	if err != nil {
		return err
	}
	ks, _, err := h.ensureKey(snap)
	if err != nil {
		return err
	}
	state := h.cachedState
	if state == nil {
		state, err = h.store.LoadState(snap, ks)
		if err != nil {
			return err
		}
		h.cachedState = state
	}

	if _, err := h.store.FetchObjects(h.LocalGitDir, snap, ks, state.ObjectFormat, wants); err != nil {
		return err
	}
	_, _ = bw.WriteString("\n")
	return bw.Flush()
}

func (h *Helper) handlePushBatch(scanner *bufio.Scanner, bw *bufio.Writer, firstLine string) error {
	specs := make([]vault.PushSpec, 0, 4)
	addPushLine := func(line string) error {
		raw := strings.TrimSpace(strings.TrimPrefix(line, "push "))
		force := false
		if strings.HasPrefix(raw, "+") {
			force = true
			raw = raw[1:]
		}
		src, dst, ok := strings.Cut(raw, ":")
		if !ok || dst == "" {
			return fmt.Errorf("remote: malformed push refspec %q", line)
		}
		specs = append(specs, vault.PushSpec{
			Src:   src,
			Dst:   dst,
			Force: force,
		})
		return nil
	}

	if err := addPushLine(firstLine); err != nil {
		return err
	}
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if line == "" {
			break
		}
		if !strings.HasPrefix(line, "push ") {
			return fmt.Errorf("remote: unexpected command inside push batch: %q", line)
		}
		if err := addPushLine(line); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	snap, err := h.ensureSynced()
	if err != nil {
		return err
	}
	ks, rec, err := h.ensureKey(snap)
	if err != nil {
		return err
	}

	var statusW io.Writer
	if h.Err != nil && h.verbosity >= 1 {
		statusW = h.Err
	}

	results, err := h.store.PushRefsWithOptions(h.LocalGitDir, ks, rec, specs, vault.PushOptions{
		Force:           h.force,
		DryRun:          h.dryRun,
		InitialSnapshot: snap,
		InitialState:    h.cachedState,
		StatusWriter:    statusW,
	})
	if err != nil {
		return err
	}

	// Refresh cached state after push.
	h.cachedSnap = nil
	h.cachedState = nil

	for _, res := range results {
		if res.OK {
			_, _ = fmt.Fprintf(bw, "ok %s\n", res.Dst)
		} else {
			reason := strings.ReplaceAll(res.Reason, "\n", " ")
			reason = strings.ReplaceAll(reason, "\r", " ")
			if reason == "" {
				reason = "rejected"
			}
			_, _ = fmt.Fprintf(bw, "error %s %s\n", res.Dst, reason)
		}
	}
	_, _ = bw.WriteString("\n")
	return bw.Flush()
}

func (h *Helper) ensureSynced() (*vault.RemoteSnapshot, error) {
	if h.cachedSnap != nil {
		return h.cachedSnap, nil
	}
	snap, err := h.store.Sync()
	if err != nil {
		return nil, err
	}
	h.cachedSnap = snap
	return snap, nil
}

func (h *Helper) ensureKey(snap *vault.RemoteSnapshot) (*crypto.KeySet, *crypto.LocalKeyRecord, error) {
	if h.cachedKS != nil {
		return h.cachedKS, h.cachedRec, nil
	}
	ks, rec, err := h.ResolveKey(snap)
	if err != nil {
		return nil, nil, err
	}
	h.cachedKS = ks
	h.cachedRec = rec
	return ks, rec, nil
}

func (h *Helper) defaultResolveKey(snap *vault.RemoteSnapshot) (*crypto.KeySet, *crypto.LocalKeyRecord, error) {
	// 1. Check cached local key by remote name, by remote URL, and by any
	// configured remote whose URL matches the invoked URL (e.g. when Git is
	// invoked with an explicit URL instead of a remote name).
	candidates := make([]string, 0, 4)
	addCandidate := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		for _, existing := range candidates {
			if existing == id {
				return
			}
		}
		candidates = append(candidates, id)
	}
	addCandidate(h.RemoteName)
	addCandidate(h.RemoteURL)
	if remoteURLs, err := gitexec.RemoteURLs(h.LocalGitDir); err == nil {
		for name, rawURL := range remoteURLs {
			if NormalizeRemoteURL(rawURL) == h.RemoteURL {
				addCandidate(name)
			}
		}
	}

	var mismatchErr error
	tryCachedRecord := func(rec *crypto.LocalKeyRecord) (*crypto.KeySet, bool, error) {
		ks, err := rec.DeriveLocalKeySet()
		if err != nil {
			return nil, false, err
		}
		if snap != nil && !snap.Empty {
			if err := snap.Header.VerifyKey(ks); err != nil {
				ks.Zero()
				if mismatchErr == nil {
					mismatchErr = fmt.Errorf("%w (cached local key does not match remote vault; run 'githidecrypt unlock' or 'githidecrypt init --force' to overwrite the remote vault)", err)
				}
				return nil, false, nil
			}
		}
		return ks, true, nil
	}

	for _, keyID := range candidates {
		rec, err := crypto.LoadLocalKey(h.LocalGitDir, keyID)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, err
		}
		ks, ok, err := tryCachedRecord(rec)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			return ks, rec, nil
		}
	}

	// 2. Fallback: scan all cached key records and pick the one that unlocks the vault.
	if snap != nil && !snap.Empty {
		entries, err := os.ReadDir(crypto.LocalKeyDir(h.LocalGitDir))
		if err == nil {
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".key") {
					continue
				}
				rec, err := crypto.LoadLocalKeyFile(filepath.Join(crypto.LocalKeyDir(h.LocalGitDir), entry.Name()))
				if err != nil {
					continue
				}
				ks, ok, err := tryCachedRecord(rec)
				if err != nil {
					continue
				}
				if ok {
					return ks, rec, nil
				}
			}
		}
	}
	if mismatchErr != nil {
		return nil, nil, mismatchErr
	}

	// 2. If remote vault is empty and no local key exists, user must run `githidecrypt init`.
	if snap == nil || snap.Empty {
		return nil, nil, fmt.Errorf("remote: no local key configured for %q; run 'githidecrypt init' first", h.RemoteName)
	}

	// 3. Remote exists (e.g. git clone): resolve secret from env or /dev/tty and verify against vault.json.
	secret, err := crypto.ReadSecret(crypto.KeySource{
		Interactive: true,
		Confirm:     false,
		Prompt:      fmt.Sprintf("Enter githidecrypt passphrase for %s: ", h.RemoteURL),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("remote: %w (or run 'githidecrypt unlock')", err)
	}
	defer crypto.ZeroBytes(secret)

	mk, err := crypto.DeriveMasterKey(secret, snap.Header.KDFParams)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.ZeroBytes(mk)

	ks, err := crypto.DeriveKeySet(mk, snap.Header.KDFParams.Salt)
	if err != nil {
		return nil, nil, err
	}
	if err := snap.Header.VerifyKey(ks); err != nil {
		ks.Zero()
		return nil, nil, err
	}

	rec, err := crypto.NewLocalKeyRecord(mk, snap.Header.KDFParams, snap.Header.KeyCheck)
	if err != nil {
		ks.Zero()
		return nil, nil, err
	}
	if h.RemoteName != "" && h.LocalGitDir != "" {
		_ = crypto.SaveLocalKey(h.LocalGitDir, h.RemoteName, rec)
	}
	return ks, rec, nil
}
