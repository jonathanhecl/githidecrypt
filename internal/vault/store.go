package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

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

// PushOptions controls push validation and execution.
type PushOptions struct {
	Force  bool
	DryRun bool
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
	if err := s.EnsureShadow(); err != nil {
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

		var nextFrontier []string
		idx := 0
		if err := gitexec.CatFileBatch(s.ShadowDir, shadowBlobOIDs, func(blob gitexec.RawObject) error {
			expectedOID := shadowToExpected[blob.OID]
			if expectedOID == "" && idx < len(missingOIDs) {
				expectedOID = missingOIDs[idx]
			}
			idx++

			rawObj, err := DecryptObject(ks, expectedOID, blob.Content)
			if err != nil {
				return err
			}
			writtenOID, err := gitexec.HashObjectWrite(localGitDir, rawObj.Type, rawObj.Content)
			if err != nil {
				return err
			}
			if !strings.EqualFold(writtenOID, expectedOID) {
				return fmt.Errorf("vault: object hash mismatch after decryption: got %s, want %s", writtenOID, expectedOID)
			}
			fetchedCount++

			deps, err := gitexec.ParseObjectDependencies(rawObj.Type, rawObj.Content, hashLenBytes)
			if err != nil {
				return err
			}
			for _, dep := range deps {
				dep = strings.ToLower(dep)
				if _, ok := seen[dep]; !ok {
					seen[dep] = struct{}{}
					nextFrontier = append(nextFrontier, dep)
				}
			}
			return nil
		}); err != nil {
			return fetchedCount, err
		}

		frontier = nextFrontier
	}

	return fetchedCount, nil
}

// ResetVault overwrites the remote vault branch with a fresh orphan encrypted vault
// initialized with ks, params, and objectFormat.
func (s *Store) ResetVault(ks *crypto.KeySet, params crypto.Argon2Params, objectFormat string) error {
	if err := s.EnsureShadow(); err != nil {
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
}

// PushRefs encrypts missing local objects for specs and pushes updated refs.enc to the remote vault.
func (s *Store) PushRefs(localGitDir string, ks *crypto.KeySet, localKeyRec *crypto.LocalKeyRecord, specs []PushSpec) ([]PushResult, error) {
	return s.PushRefsWithOptions(localGitDir, ks, localKeyRec, specs, PushOptions{})
}

// PushRefsWithOptions executes PushRefs with force and dry-run controls.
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

	for attempt := 0; attempt < maxPushRetries; attempt++ {
		snap, err := s.Sync()
		if err != nil {
			return nil, err
		}

		var state *RefState
		var header *Header
		if snap.Empty {
			if localKeyRec == nil {
				return nil, errors.New("vault: local key record required to initialize empty remote vault")
			}
			header, err = NewHeader(ks, localKeyRec.KDFParams)
			if err != nil {
				return nil, err
			}
			if localKeyRec.RecoverySlotData != "" {
				header.RecoverySlot = &RecoverySlot{
					Version:          VaultVersion,
					WrappedMasterKey: localKeyRec.RecoverySlotData,
				}
			}
			state = NewRefState(localFmt)
		} else {
			state, err = s.LoadState(snap, ks)
			if err != nil {
				return nil, err
			}
			if state.ObjectFormat != localFmt {
				return nil, fmt.Errorf("vault: object format mismatch (local=%s remote=%s)", localFmt, state.ObjectFormat)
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
				isAnc, err := gitexec.MergeBaseIsAncestor(localGitDir, oldOID, sp.srcOID)
				if err != nil {
					return nil, err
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
			return results, nil
		}

		if len(includes) == 0 && !refsChanged && !snap.Empty {
			return results, nil
		}

		// Collect reachable objects, excluding previous remote ref OIDs known locally so push is incremental.
		candidateOIDs, err := gitexec.ListReachableObjects(localGitDir, includes, prevRemoteOIDs)
		if err != nil {
			return nil, err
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
			return results, nil
		}

		files := make([]gitexec.FastImportFile, 0, len(toUpload)+2)
		if snap.Empty {
			headerBytes, err := header.MarshalJSONBytes()
			if err != nil {
				return nil, err
			}
			files = append(files, gitexec.FastImportFile{Path: HeaderFile, Data: headerBytes})
		}

		if len(toUpload) > 0 {
			if err := gitexec.CatFileBatch(localGitDir, toUpload, func(obj gitexec.RawObject) error {
				_, objPath, ciphertext, err := EncryptObject(ks, obj)
				if err != nil {
					return err
				}
				files = append(files, gitexec.FastImportFile{Path: objPath, Data: ciphertext})
				return nil
			}); err != nil {
				return nil, err
			}
		}

		refsCiphertext, err := EncryptRefs(ks, state)
		if err != nil {
			return nil, err
		}
		files = append(files, gitexec.FastImportFile{Path: RefsFile, Data: refsCiphertext})

		if _, err := gitexec.FastImportCommitWithMeta(s.ShadowDir, s.VaultBranch, snap.TipOID, files, nil, s.commitMeta()); err != nil {
			return nil, err
		}

		err = gitexec.ShadowPush(s.ShadowDir, s.RemoteURL, s.VaultBranch)
		if err == nil {
			return results, nil
		}
		if errors.Is(err, gitexec.ErrHashAlgorithmMismatch) && attempt < maxPushRetries-1 {
			curFmt, _ := gitexec.ObjectFormat(s.ShadowDir)
			if rErr := s.recreateShadow(alternateObjectFormat(curFmt)); rErr != nil {
				return nil, rErr
			}
			continue
		}
		if errors.Is(err, gitexec.ErrNonFastForward) && attempt < maxPushRetries-1 {
			continue
		}
		return nil, err
	}

	return nil, errors.New("vault: exceeded concurrent push retries")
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
	snap, err := s.Sync()
	if err != nil {
		return nil, err
	}
	if snap.Empty {
		return nil, errors.New("vault: remote vault is empty (nothing to rekey)")
	}
	state, err := s.LoadState(snap, oldKS)
	if err != nil {
		return nil, err
	}

	hadRecovery := snap.Header.RecoverySlot != nil
	items := collectVaultObjectItems(snap.Tree)

	parentOID := snap.TipOID
	if opts.PurgeHistory {
		parentOID = ""
	}
	fi, err := gitexec.StartFastImportCommitWithMeta(s.ShadowDir, s.VaultBranch, parentOID, s.commitMeta())
	if err != nil {
		return nil, err
	}
	defer fi.Abort()

	if !opts.PurgeHistory {
		for _, it := range items {
			if err := fi.Delete(it.path); err != nil {
				return nil, err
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
		return nil, err
	}

	newHeader, err := NewHeader(newKS, newParams)
	if err != nil {
		return nil, err
	}
	headerBytes, err := newHeader.MarshalJSONBytes()
	if err != nil {
		return nil, err
	}
	refsCiphertext, err := EncryptRefs(newKS, state)
	if err != nil {
		return nil, err
	}
	if err := fi.WriteFile(HeaderFile, headerBytes); err != nil {
		return nil, err
	}
	if err := fi.WriteFile(RefsFile, refsCiphertext); err != nil {
		return nil, err
	}
	if _, err := fi.Close(); err != nil {
		return nil, err
	}

	if opts.PurgeHistory {
		if err := gitexec.ShadowPushForce(s.ShadowDir, s.RemoteURL, s.VaultBranch); err != nil {
			return nil, err
		}
	} else {
		if err := gitexec.ShadowPush(s.ShadowDir, s.RemoteURL, s.VaultBranch); err != nil {
			return nil, err
		}
	}

	return &RekeyReport{
		ObjectCount:     len(items),
		RefCount:        len(state.Refs),
		PurgedHistory:   opts.PurgeHistory,
		HadRecoverySlot: hadRecovery,
	}, nil
}

// UpdateHeader syncs the remote vault, verifies ks, applies mutate to vault.json, and pushes.
func (s *Store) UpdateHeader(ks *crypto.KeySet, mutate func(*Header) error) error {
	for attempt := 0; attempt < maxPushRetries; attempt++ {
		snap, err := s.Sync()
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
