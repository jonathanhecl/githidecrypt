package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
)

const maxPushRetries = 3

// ErrNotVault is returned when a non-empty remote branch does not contain a githidecrypt vault header.
var ErrNotVault = errors.New("vault: remote branch is not a githidecrypt vault")

// PushSpec describes a single ref update requested by Git.
type PushSpec struct {
	Src   string
	Dst   string
	Force bool
}

// PushOptions controls push validation, snapshot reuse, and progress reporting.
type PushOptions struct {
	Force           bool
	DryRun          bool
	InitialSnapshot *RemoteSnapshot
	InitialState    *RefState
	Progress        ProgressFunc
	StatusWriter    io.Writer
}

// PushResult reports the outcome of a single pushed destination ref.
type PushResult struct {
	Dst    string
	OK     bool
	Reason string
}

// RemoteSnapshot captures the fetched state of the opaque remote vault branch.
type RemoteSnapshot struct {
	Empty  bool
	TipOID string
	Header *Header
	Tree   map[string]string
}

// ProgressFunc receives incremental progress updates during long vault operations.
type ProgressFunc func(done, total int)

// VerifyReport summarizes a vault integrity check.
type VerifyReport struct {
	Full             bool
	ObjectFormat     string
	Head             string
	RefCount         int
	ObjectCount      int
	ReachableObjects int
	OrphanObjects    int
}

// RekeyOptions controls vault key rotation behavior.
type RekeyOptions struct {
	PurgeHistory bool
	Progress     ProgressFunc
}

// RekeyReport summarizes a completed vault key rotation.
type RekeyReport struct {
	ObjectCount     int
	RefCount        int
	PurgedHistory   bool
	HadRecoverySlot bool
}

// Store manages reading and writing encrypted Git objects against a remote opaque vault
// via a local bare shadow repository.
type Store struct {
	RemoteURL   string
	VaultBranch string
	ShadowDir   string
	CommitMeta  *gitexec.CommitMeta
}

func (s *Store) commitMeta() gitexec.CommitMeta {
	if s.CommitMeta != nil {
		return *s.CommitMeta
	}
	return gitexec.DefaultCommitMeta()
}

// ShadowDirForLocal returns the deterministic shadow repo path inside a local .git directory.
func ShadowDirForLocal(localGitDir, remoteURL string) string {
	sum := sha256.Sum256([]byte(remoteURL))
	return filepath.Join(localGitDir, "githidecrypt", "shadow", hex.EncodeToString(sum[:8])+".git")
}

// NewStore builds a Store backed by a shadow directory inside localGitDir.
func NewStore(localGitDir, remoteURL, vaultBranch string) *Store {
	if vaultBranch == "" {
		vaultBranch = DefaultVaultBranch
	}
	return &Store{
		RemoteURL:   remoteURL,
		VaultBranch: vaultBranch,
		ShadowDir:   ShadowDirForLocal(localGitDir, remoteURL),
	}
}

func alternateObjectFormat(cur string) string {
	if cur == "sha256" {
		return "sha1"
	}
	return "sha256"
}

func (s *Store) cleanStaleShadowLocks() {
	if s.ShadowDir == "" {
		return
	}
	if _, err := os.Stat(s.ShadowDir); err != nil {
		return
	}
	for _, name := range []string{"HEAD.lock", "packed-refs.lock", "config.lock", "shallow.lock"} {
		_ = os.Remove(filepath.Join(s.ShadowDir, name))
	}
	refsDir := filepath.Join(s.ShadowDir, "refs")
	if _, err := os.Stat(refsDir); err == nil {
		_ = filepath.WalkDir(refsDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d == nil {
				return nil
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".lock") {
				_ = os.Remove(path)
			}
			return nil
		})
	}
}

func (s *Store) recreateShadow(objectFormat string) error {
	if err := os.RemoveAll(s.ShadowDir); err != nil {
		return err
	}
	return gitexec.InitRepo(s.ShadowDir, objectFormat, s.VaultBranch, true)
}

// EnsureShadow initializes the bare shadow repository using the remote's object format (sha1/sha256).
// If a shadow repository already exists without a synced remote tracking ref and has a mismatched
// format (for example from a prior failed push), it is recreated cleanly.
func (s *Store) EnsureShadow() error {
	return s.withShadowLock(s.ensureShadowLocked)
}

func (s *Store) ensureShadowLocked() error {
	headFile := filepath.Join(s.ShadowDir, "HEAD")
	if _, err := os.Stat(headFile); err == nil {
		if _, revErr := gitexec.RevParse(s.ShadowDir, "refs/remotes/vault/"+s.VaultBranch); revErr == nil {
			return nil
		}
		if s.RemoteURL != "" {
			if remoteFmt, detErr := gitexec.RemoteObjectFormat(s.RemoteURL); detErr == nil && remoteFmt != "" {
				shadowFmt, fmtErr := gitexec.ObjectFormat(s.ShadowDir)
				if fmtErr != nil || shadowFmt != remoteFmt {
					return s.recreateShadow(remoteFmt)
				}
			}
		}
		return nil
	}

	remoteFmt := "sha1"
	if s.RemoteURL != "" {
		if detected, err := gitexec.RemoteObjectFormat(s.RemoteURL); err == nil && detected != "" {
			remoteFmt = detected
		}
	}
	return gitexec.InitRepo(s.ShadowDir, remoteFmt, s.VaultBranch, true)
}

// Sync fetches the remote vault branch into ShadowDir and parses vault.json + tree index.
func (s *Store) Sync() (*RemoteSnapshot, error) {
	var snap *RemoteSnapshot
	err := s.withShadowLock(func() error {
		var syncErr error
		snap, syncErr = s.syncLocked()
		return syncErr
	})
	return snap, err
}

func (s *Store) syncLocked() (*RemoteSnapshot, error) {
	if err := s.ensureShadowLocked(); err != nil {
		return nil, err
	}
	tip, exists, err := gitexec.ShadowFetch(s.ShadowDir, s.RemoteURL, s.VaultBranch)
	if errors.Is(err, gitexec.ErrHashAlgorithmMismatch) {
		curFmt, _ := gitexec.ObjectFormat(s.ShadowDir)
		nextFmt, detErr := gitexec.RemoteObjectFormat(s.RemoteURL)
		if detErr != nil || nextFmt == "" || nextFmt == curFmt {
			nextFmt = alternateObjectFormat(curFmt)
		}
		if rErr := s.recreateShadow(nextFmt); rErr != nil {
			return nil, rErr
		}
		tip, exists, err = gitexec.ShadowFetch(s.ShadowDir, s.RemoteURL, s.VaultBranch)
	}
	if err != nil {
		return nil, err
	}
	if !exists {
		return &RemoteSnapshot{Empty: true}, nil
	}

	treeMap, err := gitexec.LsTreeRecursive(s.ShadowDir, tip)
	if err != nil {
		return nil, err
	}
	headerBlobOID, ok := treeMap[HeaderFile]
	if !ok {
		return nil, fmt.Errorf("%w: branch %q is missing %s", ErrNotVault, s.VaultBranch, HeaderFile)
	}

	var header *Header
	if err := gitexec.CatFileBatch(s.ShadowDir, []string{headerBlobOID}, func(obj gitexec.RawObject) error {
		var parseErr error
		header, parseErr = ParseHeader(obj.Content)
		return parseErr
	}); err != nil {
		return nil, err
	}

	return &RemoteSnapshot{
		Empty:  false,
		TipOID: tip,
		Header: header,
		Tree:   treeMap,
	}, nil
}

// LoadState verifies ks against snap.Header and decrypts refs.enc.
func (s *Store) LoadState(snap *RemoteSnapshot, ks *crypto.KeySet) (*RefState, error) {
	if snap == nil || snap.Empty {
		return nil, errors.New("vault: remote vault is empty")
	}
	if err := snap.Header.VerifyKey(ks); err != nil {
		return nil, err
	}
	refsBlobOID, ok := snap.Tree[RefsFile]
	if !ok {
		return NewRefState("sha1"), nil
	}

	var state *RefState
	if err := gitexec.CatFileBatch(s.ShadowDir, []string{refsBlobOID}, func(obj gitexec.RawObject) error {
		var decErr error
		state, decErr = DecryptRefs(ks, obj.Content)
		return decErr
	}); err != nil {
		return nil, err
	}
	return state, nil
}

// FetchObjects downloads and decrypts wantOIDs and all missing reachable objects into localGitDir.
func (s *Store) FetchObjects(localGitDir string, snap *RemoteSnapshot, ks *crypto.KeySet, objectFormat string, wantOIDs []string) (int, error) {
	if snap == nil || snap.Empty {
		return 0, errors.New("vault: cannot fetch from empty remote vault")
	}
	hashLenBytes, err := gitexec.HashSizeBytes(objectFormat)
	if err != nil {
		return 0, err
	}

	seen := make(map[string]struct{}, len(wantOIDs))
	frontier := make([]string, 0, len(wantOIDs))
	for _, oid := range wantOIDs {
		oid = strings.ToLower(strings.TrimSpace(oid))
		if oid == "" {
			continue
		}
		if _, ok := seen[oid]; !ok {
			seen[oid] = struct{}{}
			frontier = append(frontier, oid)
		}
	}

	fetchedCount := 0
	for len(frontier) > 0 {
		existsMap, err := gitexec.BatchCheckExists(localGitDir, frontier)
		if err != nil {
			return fetchedCount, err
		}

		var missingOIDs []string
		var shadowBlobOIDs []string
		shadowToExpected := make(map[string]string)

		for _, oid := range frontier {
			if existsMap[oid] {
				continue
			}
			opaqueID := OpaqueObjectID(ks, oid)
			objPath := ObjectPath(opaqueID)
			blobOID, ok := snap.Tree[objPath]
			if !ok {
				return fetchedCount, fmt.Errorf("vault: missing encrypted object %s for %s", objPath, oid)
			}
			missingOIDs = append(missingOIDs, oid)
			if _, dup := shadowToExpected[blobOID]; !dup {
				shadowToExpected[blobOID] = oid
				shadowBlobOIDs = append(shadowBlobOIDs, blobOID)
			}
		}

		if len(shadowBlobOIDs) == 0 {
			break
		}

		layerFetched, layerDeps, err := streamFetchLayer(
			s.ShadowDir,
			localGitDir,
			objectFormat,
			ks,
			hashLenBytes,
			shadowBlobOIDs,
			shadowToExpected,
			missingOIDs,
		)
		fetchedCount += layerFetched
		if err != nil {
			return fetchedCount, err
		}

		var nextFrontier []string
		for _, dep := range layerDeps {
			dep = strings.ToLower(dep)
			if _, ok := seen[dep]; !ok {
				seen[dep] = struct{}{}
				nextFrontier = append(nextFrontier, dep)
			}
		}

		frontier = nextFrontier
	}

	return fetchedCount, nil
}

func streamFetchLayer(
	shadowDir, localGitDir, objectFormat string,
	ks *crypto.KeySet,
	hashLenBytes int,
	shadowBlobOIDs []string,
	shadowToExpected map[string]string,
	missingOIDs []string,
) (int, []string, error) {
	if len(shadowBlobOIDs) == 0 {
		return 0, nil, nil
	}

	type job struct {
		expectedOID string
		content     []byte
	}
	type result struct {
		deps []string
		err  error
	}

	workers := defaultWorkerCount()
	if workers > len(shadowBlobOIDs) {
		workers = len(shadowBlobOIDs)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan job, workers*2)
	results := make(chan result, workers*2)
	prodErrCh := make(chan error, 1)

	go func() {
		defer close(jobs)
		idx := 0
		err := gitexec.CatFileBatch(shadowDir, shadowBlobOIDs, func(blob gitexec.RawObject) error {
			expectedOID := shadowToExpected[blob.OID]
			if expectedOID == "" && idx < len(missingOIDs) {
				expectedOID = missingOIDs[idx]
			}
			idx++
			select {
			case jobs <- job{expectedOID: expectedOID, content: blob.Content}:
				return nil
			case <-ctx.Done():
				return errPipelineCancelled
			}
		})
		if errors.Is(err, errPipelineCancelled) {
			err = nil
		}
		prodErrCh <- err
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				rawObj, err := DecryptObject(ks, j.expectedOID, j.content)
				if err != nil {
					select {
					case results <- result{err: err}:
					case <-ctx.Done():
					}
					return
				}
				writtenOID, err := gitexec.WriteLooseObject(localGitDir, objectFormat, rawObj.Type, rawObj.Content)
				if err != nil {
					select {
					case results <- result{err: err}:
					case <-ctx.Done():
					}
					return
				}
				if !strings.EqualFold(writtenOID, j.expectedOID) {
					select {
					case results <- result{err: fmt.Errorf("vault: object hash mismatch after decryption: got %s, want %s", writtenOID, j.expectedOID)}:
					case <-ctx.Done():
					}
					return
				}
				deps, err := gitexec.ParseObjectDependencies(rawObj.Type, rawObj.Content, hashLenBytes)
				select {
				case results <- result{deps: deps, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	var allDeps []string
	fetched := 0
	for res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
				cancel()
			}
			continue
		}
		if firstErr != nil {
			continue
		}
		fetched++
		allDeps = append(allDeps, res.deps...)
	}

	if prodErr := <-prodErrCh; prodErr != nil && firstErr == nil {
		return fetched, nil, prodErr
	}
	return fetched, allDeps, firstErr
}

// ResetVault overwrites the remote vault branch with a fresh orphan encrypted vault
// initialized with ks, params, and objectFormat.
func (s *Store) ResetVault(ks *crypto.KeySet, params crypto.Argon2Params, objectFormat string) error {
	return s.withShadowLock(func() error {
		if err := s.ensureShadowLocked(); err != nil {
			return err
		}

		header, err := NewHeader(ks, params)
		if err != nil {
			return err
		}
		headerBytes, err := header.MarshalJSONBytes()
		if err != nil {
			return err
		}

		state := NewRefState(objectFormat)
		refsCiphertext, err := EncryptRefs(ks, state)
		if err != nil {
			return err
		}

		files := []gitexec.FastImportFile{
			{Path: HeaderFile, Data: headerBytes},
			{Path: RefsFile, Data: refsCiphertext},
		}

		for attempt := 0; attempt < 2; attempt++ {
			if _, err := gitexec.FastImportCommitWithMeta(s.ShadowDir, s.VaultBranch, "", files, nil, s.commitMeta()); err != nil {
				return err
			}
			err = gitexec.ShadowPushForce(s.ShadowDir, s.RemoteURL, s.VaultBranch)
			if err == nil {
				return nil
			}
			if errors.Is(err, gitexec.ErrHashAlgorithmMismatch) && attempt == 0 {
				curFmt, _ := gitexec.ObjectFormat(s.ShadowDir)
				if rErr := s.recreateShadow(alternateObjectFormat(curFmt)); rErr != nil {
					return rErr
				}
				continue
			}
			return err
		}
		return nil
	})
}

// PushRefs encrypts missing local objects for specs and pushes updated refs.enc to the remote vault.
func (s *Store) PushRefs(localGitDir string, ks *crypto.KeySet, localKeyRec *crypto.LocalKeyRecord, specs []PushSpec) ([]PushResult, error) {
	return s.PushRefsWithOptions(localGitDir, ks, localKeyRec, specs, PushOptions{})
}

func cloneRefState(src *RefState) *RefState {
	if src == nil {
		return nil
	}
	refs := make(map[string]string, len(src.Refs))
	for k, v := range src.Refs {
		refs[k] = v
	}
	return &RefState{
		Version:      src.Version,
		ObjectFormat: src.ObjectFormat,
		Head:         src.Head,
		Refs:         refs,
	}
}

func streamEncryptObjectsToFastImport(
	localGitDir string,
	ks *crypto.KeySet,
	oids []string,
	fi *gitexec.FastImportSession,
	progress ProgressFunc,
	statusW io.Writer,
) error {
	if len(oids) == 0 {
		return nil
	}

	type encResult struct {
		path string
		data []byte
		err  error
	}

	workers := defaultWorkerCount()
	if workers > len(oids) {
		workers = len(oids)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan gitexec.RawObject, workers*2)
	results := make(chan encResult, workers*2)
	prodErrCh := make(chan error, 1)

	go func() {
		defer close(jobs)
		err := gitexec.CatFileBatch(localGitDir, oids, func(obj gitexec.RawObject) error {
			select {
			case jobs <- obj:
				return nil
			case <-ctx.Done():
				return errPipelineCancelled
			}
		})
		if errors.Is(err, errPipelineCancelled) {
			err = nil
		}
		prodErrCh <- err
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for obj := range jobs {
				if ctx.Err() != nil {
					return
				}
				_, objPath, ciphertext, err := EncryptObject(ks, obj)
				select {
				case results <- encResult{path: objPath, data: ciphertext, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	done := 0
	lastStatus := time.Now()
	for res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
				cancel()
			}
			continue
		}
		if firstErr != nil {
			continue
		}
		if err := fi.WriteFile(res.path, res.data); err != nil {
			firstErr = err
			cancel()
			continue
		}
		done++
		if progress != nil {
			progress(done, len(oids))
		}
		if statusW != nil && time.Since(lastStatus) >= 2*time.Second {
			_, _ = fmt.Fprintf(statusW, "githidecrypt: encrypting objects %d/%d...\n", done, len(oids))
			lastStatus = time.Now()
		}
	}

	if prodErr := <-prodErrCh; prodErr != nil && firstErr == nil {
		return prodErr
	}
	return firstErr
}

func shadowPushWithKeepalive(shadowDir, remoteURL, branch string, statusW io.Writer) error {
	if statusW == nil {
		return gitexec.ShadowPush(shadowDir, remoteURL, branch)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		start := time.Now()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				_, _ = fmt.Fprintf(statusW, "githidecrypt: pushing encrypted vault... (%ds)\n", int(time.Since(start).Seconds()))
			}
		}
	}()
	err := gitexec.ShadowPush(shadowDir, remoteURL, branch)
	close(done)
	wg.Wait()
	return err
}

// PushRefsWithOptions executes PushRefs with force, dry-run, snapshot reuse, and progress controls.
func (s *Store) PushRefsWithOptions(localGitDir string, ks *crypto.KeySet, localKeyRec *crypto.LocalKeyRecord, specs []PushSpec, opts PushOptions) ([]PushResult, error) {
	localFmt, err := gitexec.ObjectFormat(localGitDir)
	if err != nil {
		return nil, err
	}

	type resolvedSpec struct {
		PushSpec
		srcOID string
		del    bool
	}

	resolved := make([]resolvedSpec, len(specs))
	for i, sp := range specs {
		resolved[i].PushSpec = sp
		if strings.TrimSpace(sp.Src) == "" {
			resolved[i].del = true
			continue
		}
		oid, err := gitexec.RevParse(localGitDir, sp.Src)
		if err != nil {
			return nil, fmt.Errorf("vault: resolve %q: %w", sp.Src, err)
		}
		resolved[i].srcOID = oid
	}

	localSymHead, _ := gitexec.SymbolicRef(localGitDir, "HEAD")

	var finalResults []PushResult
	err = s.withShadowLock(func() error {
		for attempt := 0; attempt < maxPushRetries; attempt++ {
			var snap *RemoteSnapshot
			var syncErr error
			reusedSnap := false
			if attempt == 0 && opts.InitialSnapshot != nil {
				snap = opts.InitialSnapshot
				reusedSnap = true
			} else {
				snap, syncErr = s.syncLocked()
				if syncErr != nil {
					return syncErr
				}
			}

			var state *RefState
			var header *Header
			if snap.Empty {
				if localKeyRec == nil {
					return errors.New("vault: local key record required to initialize empty remote vault")
				}
				var hdrErr error
				header, hdrErr = NewHeader(ks, localKeyRec.KDFParams)
				if hdrErr != nil {
					return hdrErr
				}
				if localKeyRec.RecoverySlotData != "" {
					header.RecoverySlot = &RecoverySlot{
						Version:          VaultVersion,
						WrappedMasterKey: localKeyRec.RecoverySlotData,
					}
				}
				state = NewRefState(localFmt)
			} else {
				if reusedSnap && opts.InitialState != nil {
					state = cloneRefState(opts.InitialState)
				} else {
					var loadErr error
					state, loadErr = s.LoadState(snap, ks)
					if loadErr != nil {
						return loadErr
					}
				}
				if state.ObjectFormat != localFmt {
					return fmt.Errorf("vault: object format mismatch (local=%s remote=%s)", localFmt, state.ObjectFormat)
				}
			}

			prevRemoteOIDs := make([]string, 0, len(state.Refs))
			for _, oid := range state.Refs {
				prevRemoteOIDs = append(prevRemoteOIDs, oid)
			}

			results := make([]PushResult, len(resolved))
			var includes []string
			refsChanged := false

			for i, sp := range resolved {
				oldOID, exists := state.Refs[sp.Dst]
				if sp.del {
					if exists {
						delete(state.Refs, sp.Dst)
						refsChanged = true
						if state.Head == sp.Dst {
							state.Head = ""
						}
					}
					results[i] = PushResult{Dst: sp.Dst, OK: true}
					continue
				}

				if exists && oldOID == sp.srcOID {
					results[i] = PushResult{Dst: sp.Dst, OK: true}
					continue
				}

				if exists && !sp.Force && !opts.Force {
					if !gitexec.ObjectExists(localGitDir, oldOID) {
						results[i] = PushResult{Dst: sp.Dst, OK: false, Reason: "fetch first"}
						continue
					}
					isAnc, ancErr := gitexec.MergeBaseIsAncestor(localGitDir, oldOID, sp.srcOID)
					if ancErr != nil {
						return ancErr
					}
					if !isAnc {
						results[i] = PushResult{Dst: sp.Dst, OK: false, Reason: "non-fast-forward"}
						continue
					}
				}

				state.Refs[sp.Dst] = sp.srcOID
				includes = append(includes, sp.srcOID)
				refsChanged = true
				results[i] = PushResult{Dst: sp.Dst, OK: true}
			}

			if state.Head == "" || state.Refs[state.Head] == "" {
				state.Head = pickHeadRef(localSymHead, state.Refs)
			}

			if opts.DryRun {
				finalResults = results
				return nil
			}

			if len(includes) == 0 && !refsChanged && !snap.Empty {
				finalResults = results
				return nil
			}

			// Collect reachable objects, excluding previous remote ref OIDs known locally so push is incremental.
			candidateOIDs, listErr := gitexec.ListReachableObjects(localGitDir, includes, prevRemoteOIDs)
			if listErr != nil {
				return listErr
			}

			var toUpload []string
			for _, oid := range candidateOIDs {
				opaqueID := OpaqueObjectID(ks, oid)
				if snap.Tree != nil {
					if _, exists := snap.Tree[ObjectPath(opaqueID)]; exists {
						continue
					}
				}
				toUpload = append(toUpload, oid)
			}

			if !snap.Empty && !refsChanged && len(toUpload) == 0 {
				finalResults = results
				return nil
			}

			if err := s.commitAndPushAttempt(localGitDir, ks, snap, header, state, toUpload, opts); err != nil {
				if errors.Is(err, gitexec.ErrHashAlgorithmMismatch) && attempt < maxPushRetries-1 {
					curFmt, _ := gitexec.ObjectFormat(s.ShadowDir)
					if rErr := s.recreateShadow(alternateObjectFormat(curFmt)); rErr != nil {
						return rErr
					}
					continue
				}
				if errors.Is(err, gitexec.ErrNonFastForward) && attempt < maxPushRetries-1 {
					continue
				}
				return err
			}
			finalResults = results
			return nil
		}

		return errors.New("vault: exceeded concurrent push retries")
	})
	if err != nil {
		return nil, err
	}
	return finalResults, nil
}

func (s *Store) commitAndPushAttempt(
	localGitDir string,
	ks *crypto.KeySet,
	snap *RemoteSnapshot,
	header *Header,
	state *RefState,
	toUpload []string,
	opts PushOptions,
) error {
	fi, err := gitexec.StartFastImportCommitWithMeta(s.ShadowDir, s.VaultBranch, snap.TipOID, s.commitMeta())
	if err != nil {
		return err
	}
	defer fi.Abort()

	if snap.Empty {
		headerBytes, err := header.MarshalJSONBytes()
		if err != nil {
			return err
		}
		if err := fi.WriteFile(HeaderFile, headerBytes); err != nil {
			return err
		}
	}

	if len(toUpload) > 0 {
		if err := streamEncryptObjectsToFastImport(localGitDir, ks, toUpload, fi, opts.Progress, opts.StatusWriter); err != nil {
			return err
		}
	}

	refsCiphertext, err := EncryptRefs(ks, state)
	if err != nil {
		return err
	}
	if err := fi.WriteFile(RefsFile, refsCiphertext); err != nil {
		return err
	}
	if _, err := fi.Close(); err != nil {
		return err
	}

	return shadowPushWithKeepalive(s.ShadowDir, s.RemoteURL, s.VaultBranch, opts.StatusWriter)
}

type vaultObjectItem struct {
	path     string
	opaqueID string
	blobOID  string
}

func collectVaultObjectItems(tree map[string]string) []vaultObjectItem {
	var items []vaultObjectItem
	for path, blobOID := range tree {
		opaqueID, ok := ParseOpaqueIDFromPath(path)
		if !ok {
			continue
		}
		items = append(items, vaultObjectItem{path: path, opaqueID: opaqueID, blobOID: blobOID})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].path < items[j].path })
	return items
}

// VerifyQuick verifies vault.json, decrypts refs.enc, and checks that every ref's root
// object exists in the remote vault tree without decrypting every object body.
func (s *Store) VerifyQuick(snap *RemoteSnapshot, ks *crypto.KeySet) (*VerifyReport, error) {
	state, err := s.LoadState(snap, ks)
	if err != nil {
		return nil, err
	}
	for refName, oid := range state.Refs {
		objPath := ObjectPath(OpaqueObjectID(ks, oid))
		if _, ok := snap.Tree[objPath]; !ok {
			return nil, fmt.Errorf("vault: ref %s points to missing object %s (%s)", refName, oid, objPath)
		}
	}
	items := collectVaultObjectItems(snap.Tree)
	return &VerifyReport{
		Full:         false,
		ObjectFormat: state.ObjectFormat,
		Head:         state.Head,
		RefCount:     len(state.Refs),
		ObjectCount:  len(items),
	}, nil
}

func defaultWorkerCount() int {
	n := runtime.GOMAXPROCS(0)
	if n < 1 {
		return 1
	}
	if n > 16 {
		return 16
	}
	return n
}

var errPipelineCancelled = errors.New("vault: pipeline cancelled")

func streamProcessObjects[R any](
	shadowDir string,
	items []vaultObjectItem,
	progress ProgressFunc,
	process func(vaultObjectItem, []byte) (R, error),
	collect func(R) error,
) error {
	if len(items) == 0 {
		return nil
	}

	type job struct {
		item    vaultObjectItem
		content []byte
	}
	type result struct {
		val R
		err error
	}

	workers := defaultWorkerCount()
	if workers > len(items) {
		workers = len(items)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan job, workers*2)
	results := make(chan result, workers*2)
	prodErrCh := make(chan error, 1)

	blobOIDs := make([]string, len(items))
	for i, it := range items {
		blobOIDs[i] = it.blobOID
	}

	// Producer: stream encrypted blobs from a single git cat-file --batch process.
	go func() {
		defer close(jobs)
		idx := 0
		err := gitexec.CatFileBatch(shadowDir, blobOIDs, func(blob gitexec.RawObject) error {
			it := items[idx]
			idx++
			select {
			case jobs <- job{item: it, content: blob.Content}:
				return nil
			case <-ctx.Done():
				return errPipelineCancelled
			}
		})
		if errors.Is(err, errPipelineCancelled) {
			err = nil
		}
		prodErrCh <- err
	}()

	// Workers: decrypt, verify, and optionally re-encrypt in parallel.
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				val, err := process(j.item, j.content)
				select {
				case results <- result{val: val, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	done := 0
	for res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
				cancel()
			}
			continue
		}
		if firstErr != nil {
			continue
		}
		if err := collect(res.val); err != nil {
			firstErr = err
			cancel()
			continue
		}
		done++
		if progress != nil {
			progress(done, len(items))
		}
	}

	if prodErr := <-prodErrCh; prodErr != nil && firstErr == nil {
		return prodErr
	}
	return firstErr
}

// VerifyFull decrypts and authenticates every object in objects/, verifies its Git OID
// matches its opaque ID path, and walks the full dependency graph from every ref.
func (s *Store) VerifyFull(snap *RemoteSnapshot, ks *crypto.KeySet, progress ProgressFunc) (*VerifyReport, error) {
	state, err := s.LoadState(snap, ks)
	if err != nil {
		return nil, err
	}
	hashLenBytes, err := gitexec.HashSizeBytes(state.ObjectFormat)
	if err != nil {
		return nil, err
	}

	items := collectVaultObjectItems(snap.Tree)
	oidToDeps := make(map[string][]string, len(items))

	type verifiedObj struct {
		oid  string
		deps []string
	}
	if err := streamProcessObjects(
		s.ShadowDir,
		items,
		progress,
		func(it vaultObjectItem, content []byte) (verifiedObj, error) {
			rawObj, err := DecryptAndVerifyObjectByOpaqueID(ks, it.opaqueID, state.ObjectFormat, content)
			if err != nil {
				return verifiedObj{}, fmt.Errorf("vault: integrity check failed at %s: %w", it.path, err)
			}
			deps, err := gitexec.ParseObjectDependencies(rawObj.Type, rawObj.Content, hashLenBytes)
			if err != nil {
				return verifiedObj{}, fmt.Errorf("vault: parse dependencies at %s (%s): %w", it.path, rawObj.OID, err)
			}
			return verifiedObj{oid: rawObj.OID, deps: deps}, nil
		},
		func(v verifiedObj) error {
			oidToDeps[v.oid] = v.deps
			return nil
		},
	); err != nil {
		return nil, err
	}

	// Verify reachability graph from every ref in refs.enc.
	visited := make(map[string]struct{}, len(oidToDeps))
	queue := make([]string, 0, len(state.Refs))
	for _, oid := range state.Refs {
		norm := strings.ToLower(strings.TrimSpace(oid))
		if _, seen := visited[norm]; !seen {
			visited[norm] = struct{}{}
			queue = append(queue, norm)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		deps, ok := oidToDeps[cur]
		if !ok {
			return nil, fmt.Errorf("vault: integrity check failed: missing referenced object %s (%s)", cur, ObjectPath(OpaqueObjectID(ks, cur)))
		}
		for _, dep := range deps {
			normDep := strings.ToLower(strings.TrimSpace(dep))
			if _, seen := visited[normDep]; !seen {
				visited[normDep] = struct{}{}
				queue = append(queue, normDep)
			}
		}
	}

	return &VerifyReport{
		Full:             true,
		ObjectFormat:     state.ObjectFormat,
		Head:             state.Head,
		RefCount:         len(state.Refs),
		ObjectCount:      len(items),
		ReachableObjects: len(visited),
		OrphanObjects:    len(items) - len(visited),
	}, nil
}

// VerifyAll verifies vault.json, decrypts refs.enc, and performs a full object & graph audit.
func (s *Store) VerifyAll(snap *RemoteSnapshot, ks *crypto.KeySet) (*VerifyReport, error) {
	return s.VerifyFull(snap, ks, nil)
}

// Rekey re-encrypts all vault objects, refs.enc, and vault.json under newKS and newParams.
func (s *Store) Rekey(oldKS, newKS *crypto.KeySet, newParams crypto.Argon2Params, opts RekeyOptions) (*RekeyReport, error) {
	var report *RekeyReport
	err := s.withShadowLock(func() error {
		snap, err := s.syncLocked()
		if err != nil {
			return err
		}
		if snap.Empty {
			return errors.New("vault: remote vault is empty (nothing to rekey)")
		}
		state, err := s.LoadState(snap, oldKS)
		if err != nil {
			return err
		}

		hadRecovery := snap.Header.RecoverySlot != nil
		items := collectVaultObjectItems(snap.Tree)

		parentOID := snap.TipOID
		if opts.PurgeHistory {
			parentOID = ""
		}
		fi, err := gitexec.StartFastImportCommitWithMeta(s.ShadowDir, s.VaultBranch, parentOID, s.commitMeta())
		if err != nil {
			return err
		}
		defer fi.Abort()

		if !opts.PurgeHistory {
			for _, it := range items {
				if err := fi.Delete(it.path); err != nil {
					return err
				}
			}
		}

		type rekeyedObj struct {
			newPath string
			data    []byte
		}
		if err := streamProcessObjects(
			s.ShadowDir,
			items,
			opts.Progress,
			func(it vaultObjectItem, content []byte) (rekeyedObj, error) {
				rawObj, err := DecryptAndVerifyObjectByOpaqueID(oldKS, it.opaqueID, state.ObjectFormat, content)
				if err != nil {
					return rekeyedObj{}, fmt.Errorf("vault: rekey decrypt %s: %w", it.path, err)
				}
				_, newPath, newCiphertext, err := EncryptObject(newKS, rawObj)
				if err != nil {
					return rekeyedObj{}, err
				}
				return rekeyedObj{newPath: newPath, data: newCiphertext}, nil
			},
			func(r rekeyedObj) error {
				return fi.WriteFile(r.newPath, r.data)
			},
		); err != nil {
			return err
		}

		newHeader, err := NewHeader(newKS, newParams)
		if err != nil {
			return err
		}
		headerBytes, err := newHeader.MarshalJSONBytes()
		if err != nil {
			return err
		}
		refsCiphertext, err := EncryptRefs(newKS, state)
		if err != nil {
			return err
		}
		if err := fi.WriteFile(HeaderFile, headerBytes); err != nil {
			return err
		}
		if err := fi.WriteFile(RefsFile, refsCiphertext); err != nil {
			return err
		}
		if _, err := fi.Close(); err != nil {
			return err
		}

		if opts.PurgeHistory {
			if err := gitexec.ShadowPushForce(s.ShadowDir, s.RemoteURL, s.VaultBranch); err != nil {
				return err
			}
		} else {
			if err := gitexec.ShadowPush(s.ShadowDir, s.RemoteURL, s.VaultBranch); err != nil {
				return err
			}
		}

		report = &RekeyReport{
			ObjectCount:     len(items),
			RefCount:        len(state.Refs),
			PurgedHistory:   opts.PurgeHistory,
			HadRecoverySlot: hadRecovery,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return report, nil
}

// UpdateHeader syncs the remote vault, verifies ks, applies mutate to vault.json, and pushes.
func (s *Store) UpdateHeader(ks *crypto.KeySet, mutate func(*Header) error) error {
	return s.withShadowLock(func() error {
		for attempt := 0; attempt < maxPushRetries; attempt++ {
			snap, err := s.syncLocked()
			if err != nil {
				return err
			}
			if snap.Empty {
				return errors.New("vault: remote vault is empty")
			}
			if err := snap.Header.VerifyKey(ks); err != nil {
				return err
			}
			hdr := *snap.Header
			if snap.Header.RecoverySlot != nil {
				slotCopy := *snap.Header.RecoverySlot
				hdr.RecoverySlot = &slotCopy
			}
			if err := mutate(&hdr); err != nil {
				return err
			}
			headerBytes, err := hdr.MarshalJSONBytes()
			if err != nil {
				return err
			}
			if _, err := gitexec.FastImportCommitWithMeta(s.ShadowDir, s.VaultBranch, snap.TipOID, []gitexec.FastImportFile{
				{Path: HeaderFile, Data: headerBytes},
			}, nil, s.commitMeta()); err != nil {
				return err
			}
			err = gitexec.ShadowPush(s.ShadowDir, s.RemoteURL, s.VaultBranch)
			if err == nil {
				return nil
			}
			if errors.Is(err, gitexec.ErrNonFastForward) && attempt < maxPushRetries-1 {
				continue
			}
			return err
		}
		return errors.New("vault: exceeded concurrent header update retries")
	})
}

func pickHeadRef(localSymHead string, refs map[string]string) string {
	if localSymHead != "" && refs[localSymHead] != "" {
		return localSymHead
	}
	if refs["refs/heads/main"] != "" {
		return "refs/heads/main"
	}
	if refs["refs/heads/master"] != "" {
		return "refs/heads/master"
	}
	var branches []string
	for name := range refs {
		if strings.HasPrefix(name, "refs/heads/") {
			branches = append(branches, name)
		}
	}
	sort.Strings(branches)
	if len(branches) > 0 {
		return branches[0]
	}
	return ""
}
