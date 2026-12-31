package gitexec

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrNonFastForward is returned when pushing to a remote vault branch rejected due to concurrent updates.
	ErrNonFastForward = errors.New("gitexec: non-fast-forward push rejected")
	// ErrNotFound is returned when a requested git config key or ref does not exist.
	ErrNotFound = errors.New("gitexec: not found")
	// ErrHashAlgorithmMismatch is returned when local/shadow and remote repositories use different hash algorithms (sha1 vs sha256).
	ErrHashAlgorithmMismatch = errors.New("gitexec: remote hash algorithm mismatch")
)

// RawObject represents an uncompressed Git object payload without the object header.
type RawObject struct {
	OID     string
	Type    string
	Content []byte
}

// FastImportFile represents a single file written into a shadow repository commit.
type FastImportFile struct {
	Path string
	Data []byte
}

var gitContextEnvKeys = map[string]bool{
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
	"GIT_INDEX_FILE":                   true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_COMMON_DIR":                   true,
	"GIT_QUARANTINE_PATH":              true,
	"GIT_PREFIX":                       true,
	"LC_ALL":                           true,
	"LC_MESSAGES":                      true,
	"LANGUAGE":                         true,
}

// SanitizedEnv returns os.Environ() with Git repository context variables stripped
// so subprocesses targeting another repository (like the shadow bare repo) cannot be polluted.
func SanitizedEnv(extra ...string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+len(extra)+3)
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && gitContextEnvKeys[key] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, "GIT_TERMINAL_PROMPT=0", "LC_MESSAGES=C", "LANGUAGE=C")
	out = append(out, extra...)
	return out
}

func runGit(dir, gitDir string, stdin io.Reader, args ...string) ([]byte, error) {
	fullArgs := make([]string, 0, len(args)+2)
	if gitDir != "" {
		fullArgs = append(fullArgs, "--git-dir="+gitDir)
	}
	fullArgs = append(fullArgs, args...)

	cmd := exec.Command("git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = SanitizedEnv()
	cmd.Stdin = stdin

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.Bytes(), nil
}

// GitDir resolves the absolute .git directory for dir.
func GitDir(dir string) (string, error) {
	out, err := runGit(dir, "", nil, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ObjectFormat returns "sha1" or "sha256" for gitDir.
func ObjectFormat(gitDir string) (string, error) {
	out, err := runGit("", gitDir, nil, "rev-parse", "--show-object-format")
	if err != nil {
		return "", err
	}
	fmtStr := strings.TrimSpace(string(out))
	if fmtStr == "" {
		return "sha1", nil
	}
	return fmtStr, nil
}

// NormalizeObjectFormat validates and normalizes a Git object format flag ("", "sha1", or "sha256").
func NormalizeObjectFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "":
		return "", nil
	case "sha1":
		return "sha1", nil
	case "sha256":
		return "sha256", nil
	default:
		return "", fmt.Errorf("gitexec: unsupported object format %q (expected sha1 or sha256)", format)
	}
}

// RemoteObjectFormat detects whether remoteURL uses "sha1" or "sha256".
func RemoteObjectFormat(remoteURL string) (string, error) {
	if info, err := os.Stat(remoteURL); err == nil && info.IsDir() {
		if fmtStr, fmtErr := ObjectFormat(remoteURL); fmtErr == nil && (fmtStr == "sha1" || fmtStr == "sha256") {
			return fmtStr, nil
		}
	}

	cmd := exec.Command("git", "-c", "protocol.version=2", "ls-remote", "--symref", remoteURL)
	cmd.Env = SanitizedEnv("GIT_TRACE_PACKET=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := filterPacketTraceLines(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git ls-remote %s: %s", remoteURL, msg)
	}
	return parseRemoteObjectFormat(stdout.Bytes(), stderr.Bytes()), nil
}

func filterPacketTraceLines(raw string) string {
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.Contains(line, "pkt-line.c:") || strings.Contains(line, "packet:") {
			continue
		}
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			kept = append(kept, trimmed)
		}
	}
	return strings.Join(kept, "\n")
}

func parseRemoteObjectFormat(stdout, stderr []byte) string {
	for _, line := range strings.Split(string(stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "ref:" {
			continue
		}
		if isHexLen(fields[0], 64) {
			return "sha256"
		}
		if isHexLen(fields[0], 40) {
			return "sha1"
		}
	}

	for _, line := range strings.Split(string(stderr), "\n") {
		if !strings.Contains(line, "packet:") {
			continue
		}
		_, after, ok := strings.Cut(line, "< ")
		if !ok {
			continue
		}
		cleaned := strings.ReplaceAll(after, "\x00", " ")
		for _, tok := range strings.Fields(cleaned) {
			switch tok {
			case "object-format=sha256":
				return "sha256"
			case "object-format=sha1":
				return "sha1"
			}
		}
	}
	return "sha1"
}

func isHexLen(s string, want int) bool {
	if len(s) != want {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// InitRepo initializes a new Git repository at dir.
func InitRepo(dir, objectFormat, initialBranch string, bare bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("gitexec: mkdir %s: %w", dir, err)
	}
	args := []string{"init"}
	if bare {
		args = append(args, "--bare")
	}
	if objectFormat != "" {
		args = append(args, "--object-format="+objectFormat)
	}
	if initialBranch != "" {
		args = append(args, "--initial-branch="+initialBranch)
	}
	_, err := runGit(dir, "", nil, args...)
	return err
}

// RevParse resolves a revision or ref name in gitDir to a full object ID.
func RevParse(gitDir, rev string) (string, error) {
	out, err := runGit("", gitDir, nil, "rev-parse", "--verify", "--quiet", rev)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrNotFound, rev)
	}
	return strings.TrimSpace(string(out)), nil
}

// SymbolicRef reads the target of a symbolic ref (such as HEAD) in gitDir.
func SymbolicRef(gitDir, name string) (string, error) {
	out, err := runGit("", gitDir, nil, "symbolic-ref", "--quiet", name)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return strings.TrimSpace(string(out)), nil
}

// ConfigGet reads a repository-local Git config key.
func ConfigGet(gitDir, key string) (string, error) {
	out, err := runGit("", gitDir, nil, "config", "--get", key)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	return strings.TrimSpace(string(out)), nil
}

// ConfigSet sets a repository-local Git config key.
func ConfigSet(gitDir, key, val string) error {
	_, err := runGit("", gitDir, nil, "config", key, val)
	return err
}

// RemoteGetURL reads remote.<name>.url from gitDir.
func RemoteGetURL(gitDir, name string) (string, error) {
	return ConfigGet(gitDir, "remote."+name+".url")
}

// RemoteURLs returns configured remote names mapped to their fetch URLs.
func RemoteURLs(gitDir string) (map[string]string, error) {
	out, err := runGit("", gitDir, nil, "config", "--get-regexp", `^remote\..*\.url$`)
	if err != nil {
		return nil, err
	}
	res := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		key, val, ok := strings.Cut(scanner.Text(), " ")
		if !ok {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(key, "remote."), ".url")
		if name == "" {
			continue
		}
		res[name] = strings.TrimSpace(val)
	}
	return res, scanner.Err()
}

// RemoteSetURL creates or updates remote.<name>.url in gitDir.
func RemoteSetURL(gitDir, name, url string) error {
	if _, err := RemoteGetURL(gitDir, name); err == nil {
		_, err = runGit("", gitDir, nil, "remote", "set-url", name, url)
		return err
	}
	_, err := runGit("", gitDir, nil, "remote", "add", name, url)
	return err
}

// MergeBaseIsAncestor returns true if ancestor is an ancestor of descendant in gitDir.
func MergeBaseIsAncestor(gitDir, ancestor, descendant string) (bool, error) {
	cmd := exec.Command("git", "--git-dir="+gitDir, "merge-base", "--is-ancestor", ancestor, descendant)
	cmd.Env = SanitizedEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("git merge-base --is-ancestor: %s", strings.TrimSpace(stderr.String()))
}

// ObjectExists checks whether oid exists in gitDir.
func ObjectExists(gitDir, oid string) bool {
	res, err := BatchCheckExists(gitDir, []string{oid})
	if err != nil {
		return false
	}
	return res[oid]
}

// BatchCheckExists checks existence of oids in a single git cat-file --batch-check call.
func BatchCheckExists(gitDir string, oids []string) (map[string]bool, error) {
	res := make(map[string]bool, len(oids))
	if len(oids) == 0 {
		return res, nil
	}
	var in bytes.Buffer
	for _, oid := range oids {
		in.WriteString(oid)
		in.WriteByte('\n')
	}
	out, err := runGit("", gitDir, &in, "cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasSuffix(line, " missing") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			res[fields[0]] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// ListReachableObjects enumerates all Git objects reachable from includes while excluding
// anything reachable from excludes that already exists in gitDir.
func ListReachableObjects(gitDir string, includes, excludes []string) ([]string, error) {
	if len(includes) == 0 {
		return nil, nil
	}

	seen := make(map[string]struct{})
	var ordered []string
	addOID := func(oid string) {
		if oid == "" {
			return
		}
		if _, ok := seen[oid]; ok {
			return
		}
		seen[oid] = struct{}{}
		ordered = append(ordered, oid)
	}

	existingExcludes, err := BatchCheckExists(gitDir, excludes)
	if err != nil {
		return nil, err
	}

	args := make([]string, 0, 2+len(includes)+len(excludes))
	args = append(args, "rev-list", "--objects")
	args = append(args, includes...)
	for _, ex := range excludes {
		if existingExcludes[ex] {
			args = append(args, "^"+ex)
		}
	}

	out, err := runGit("", gitDir, nil, args...)
	if err != nil {
		return nil, err
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		oid := line
		if sp := strings.IndexAny(line, " \t"); sp >= 0 {
			oid = line[:sp]
		}
		addOID(oid)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	for _, inc := range includes {
		addOID(inc)
	}
	return ordered, nil
}

// CatFileBatch streams oids through a single git cat-file --batch process and invokes fn
// for each object in order.
func CatFileBatch(gitDir string, oids []string, fn func(RawObject) error) error {
	if len(oids) == 0 {
		return nil
	}

	cmd := exec.Command("git", "--git-dir="+gitDir, "cat-file", "--batch")
	cmd.Env = SanitizedEnv()

	var in bytes.Buffer
	for _, oid := range oids {
		in.WriteString(oid)
		in.WriteByte('\n')
	}
	cmd.Stdin = &in

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git cat-file --batch pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("git cat-file --batch start: %w", err)
	}

	br := bufio.NewReaderSize(stdout, 64*1024)
	var callbackErr error
	for _, requested := range oids {
		headerLine, err := br.ReadString('\n')
		if err != nil {
			callbackErr = fmt.Errorf("git cat-file --batch read header for %s: %w", requested, err)
			break
		}
		headerLine = strings.TrimSuffix(headerLine, "\n")
		headerLine = strings.TrimSuffix(headerLine, "\r")

		if strings.HasSuffix(headerLine, " missing") {
			callbackErr = fmt.Errorf("git cat-file --batch: object %s missing", requested)
			break
		}

		parts := strings.Split(headerLine, " ")
		if len(parts) != 3 {
			callbackErr = fmt.Errorf("git cat-file --batch: malformed header %q", headerLine)
			break
		}
		size, err := strconv.Atoi(parts[2])
		if err != nil || size < 0 {
			callbackErr = fmt.Errorf("git cat-file --batch: invalid size in %q", headerLine)
			break
		}

		body := make([]byte, size)
		if _, err := io.ReadFull(br, body); err != nil {
			callbackErr = fmt.Errorf("git cat-file --batch read body for %s: %w", parts[0], err)
			break
		}
		if lf, err := br.ReadByte(); err != nil || lf != '\n' {
			callbackErr = fmt.Errorf("git cat-file --batch expected newline after %s", parts[0])
			break
		}

		if err := fn(RawObject{
			OID:     parts[0],
			Type:    parts[1],
			Content: body,
		}); err != nil {
			callbackErr = err
			break
		}
	}

	if callbackErr != nil {
		_ = stdout.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return callbackErr
	}

	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("git cat-file --batch: %s", msg)
	}
	return nil
}

// HashObjectWrite writes an uncompressed object of objType into gitDir and returns its OID.
func HashObjectWrite(gitDir, objType string, content []byte) (string, error) {
	out, err := runGit("", gitDir, bytes.NewReader(content), "hash-object", "-w", "-t", objType, "--stdin")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// WriteLooseObject writes a Git loose object directly to gitDir/objects/xx/yyyy...
// using pure Go zlib compression without spawning a git subprocess.
func WriteLooseObject(gitDir, objectFormat, objType string, content []byte) (string, error) {
	switch objType {
	case "blob", "tree", "commit", "tag":
	default:
		return "", fmt.Errorf("gitexec: unsupported object type %q", objType)
	}

	var h hash.Hash
	switch strings.ToLower(strings.TrimSpace(objectFormat)) {
	case "", "sha1":
		h = sha1.New()
	case "sha256":
		h = sha256.New()
	default:
		return "", fmt.Errorf("gitexec: unsupported object format %q", objectFormat)
	}

	header := fmt.Sprintf("%s %d\x00", objType, len(content))
	_, _ = io.WriteString(h, header)
	_, _ = h.Write(content)
	oid := hex.EncodeToString(h.Sum(nil))

	objDir := filepath.Join(gitDir, "objects", oid[:2])
	objPath := filepath.Join(objDir, oid[2:])
	if _, err := os.Stat(objPath); err == nil {
		return oid, nil
	}

	if err := os.MkdirAll(objDir, 0o755); err != nil {
		return "", fmt.Errorf("gitexec: mkdir %s: %w", objDir, err)
	}

	tmp, err := os.CreateTemp(objDir, "tmp_obj_*")
	if err != nil {
		return "", fmt.Errorf("gitexec: create temp object in %s: %w", objDir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	zw := zlib.NewWriter(tmp)
	if _, err := io.WriteString(zw, header); err != nil {
		_ = zw.Close()
		_ = tmp.Close()
		return "", fmt.Errorf("gitexec: zlib write header: %w", err)
	}
	if _, err := zw.Write(content); err != nil {
		_ = zw.Close()
		_ = tmp.Close()
		return "", fmt.Errorf("gitexec: zlib write content: %w", err)
	}
	if err := zw.Close(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("gitexec: zlib close: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("gitexec: close temp object: %w", err)
	}
	if err := os.Chmod(tmpName, 0o444); err != nil {
		return "", fmt.Errorf("gitexec: chmod temp object: %w", err)
	}
	if err := os.Rename(tmpName, objPath); err != nil {
		if _, statErr := os.Stat(objPath); statErr == nil {
			return oid, nil
		}
		return "", fmt.Errorf("gitexec: rename object %s: %w", objPath, err)
	}
	cleanup = false
	return oid, nil
}

// LsTreeRecursive lists all blob entries under treeish in gitDir as map[path]blobOID.
func LsTreeRecursive(gitDir, treeish string) (map[string]string, error) {
	out, err := runGit("", gitDir, nil, "ls-tree", "-r", "-z", treeish)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]string)
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(rec, '\t')
		if tabIdx < 0 {
			return nil, fmt.Errorf("gitexec: malformed ls-tree record %q", string(rec))
		}
		meta := strings.Fields(string(rec[:tabIdx]))
		if len(meta) < 3 {
			return nil, fmt.Errorf("gitexec: malformed ls-tree metadata %q", string(rec[:tabIdx]))
		}
		path := string(rec[tabIdx+1:])
		entries[path] = meta[2]
	}
	return entries, nil
}

// ShadowFetch fetches the opaque vault branch from remoteURL into shadowDir.
// If the remote repository is empty or does not yet have branch, exists=false and err=nil.
func ShadowFetch(shadowDir, remoteURL, branch string) (tipOID string, exists bool, err error) {
	refspec := fmt.Sprintf("refs/heads/%s:refs/remotes/vault/%s", branch, branch)
	cmd := exec.Command("git", "--git-dir="+shadowDir, "fetch", "--no-tags", "--force", remoteURL, refspec)
	cmd.Env = SanitizedEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "mismatched algorithms") ||
			strings.Contains(lower, "does not support this repository's hash algorithm") {
			return "", false, fmt.Errorf("%w: %s", ErrHashAlgorithmMismatch, msg)
		}
		if strings.Contains(lower, "couldn't find remote ref") ||
			strings.Contains(lower, "remote repository is empty") ||
			strings.Contains(lower, "no such ref was fetched") {
			return "", false, nil
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", false, fmt.Errorf("git fetch %s: %s", remoteURL, msg)
	}

	tip, err := RevParse(shadowDir, "refs/remotes/vault/"+branch)
	if err != nil {
		return "", false, nil
	}
	// Align local shadow branch with remote vault tip before building new commits.
	if _, err := runGit("", shadowDir, nil, "update-ref", "refs/heads/"+branch, tip); err != nil {
		return "", false, err
	}
	return tip, true, nil
}

// ShadowPush pushes the shadow branch to remoteURL (fast-forward only).
func ShadowPush(shadowDir, remoteURL, branch string) error {
	return shadowPush(shadowDir, remoteURL, branch, false)
}

// ShadowPushForce force-pushes the shadow branch to remoteURL (used by rekey --purge-history).
func ShadowPushForce(shadowDir, remoteURL, branch string) error {
	return shadowPush(shadowDir, remoteURL, branch, true)
}

func shadowPush(shadowDir, remoteURL, branch string, force bool) error {
	refspec := fmt.Sprintf("refs/heads/%s:refs/heads/%s", branch, branch)
	args := []string{"--git-dir=" + shadowDir, "push"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, remoteURL, refspec)
	cmd := exec.Command("git", args...)
	cmd.Env = SanitizedEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "mismatched algorithms") ||
			strings.Contains(lower, "does not support this repository's hash algorithm") {
			return fmt.Errorf("%w: %s", ErrHashAlgorithmMismatch, msg)
		}
		if !force && (strings.Contains(lower, "non-fast-forward") ||
			strings.Contains(lower, "fetch first") ||
			strings.Contains(lower, "[rejected]")) {
			return fmt.Errorf("%w: %s", ErrNonFastForward, msg)
		}
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("git push %s: %s", remoteURL, msg)
	}
	return nil
}

// FastImportSession streams file writes and deletions into a single git fast-import process.
type FastImportSession struct {
	shadowDir string
	branch    string
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	bw        *bufio.Writer
	stderr    bytes.Buffer
	closed    bool
}

const (
	// CommitDateNull writes synthetic epoch 0 timestamps ("0 +0000") on shadow commits.
	CommitDateNull = "null"
	// CommitDateReal writes the current UTC Unix timestamp on shadow commits.
	CommitDateReal = "real"
	// CommitDateRelated writes the current UTC date truncated to 00:00:00 UTC on shadow commits.
	CommitDateRelated = "related"
)

// CommitMeta configures the neutral commit message and timestamp written on remote shadow commits.
type CommitMeta struct {
	Text        string
	Incremental bool
	DateMode    string
	Now         func() time.Time
}

// DefaultCommitMeta returns the default remote shadow commit metadata configuration.
func DefaultCommitMeta() CommitMeta {
	return CommitMeta{
		Text:        "sync",
		Incremental: true,
		DateMode:    CommitDateReal,
	}
}

// ValidateCommitDateMode validates and normalizes a commit date mode ("null", "real", or "related").
func ValidateCommitDateMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case CommitDateNull:
		return CommitDateNull, nil
	case CommitDateReal:
		return CommitDateReal, nil
	case CommitDateRelated:
		return CommitDateRelated, nil
	default:
		return "", fmt.Errorf("gitexec: unsupported commit date mode %q (expected real, null, or related)", mode)
	}
}

// LoadCommitMeta loads configured remote shadow commit metadata from gitDir's .git/config,
// falling back to DefaultCommitMeta() for any unset key.
func LoadCommitMeta(gitDir, remoteName string) CommitMeta {
	meta := DefaultCommitMeta()
	if gitDir == "" || remoteName == "" {
		return meta
	}
	prefix := "githidecrypt." + remoteName + "."
	if v, err := ConfigGet(gitDir, prefix+"commitText"); err == nil && strings.TrimSpace(v) != "" {
		meta.Text = v
	}
	if v, err := ConfigGet(gitDir, prefix+"commitIncremental"); err == nil {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "1", "yes":
			meta.Incremental = true
		case "false", "0", "no":
			meta.Incremental = false
		}
	}
	if v, err := ConfigGet(gitDir, prefix+"commitDate"); err == nil {
		if mode, vErr := ValidateCommitDateMode(v); vErr == nil {
			meta.DateMode = mode
		}
	}
	return meta
}

// SaveCommitText saves the remote shadow commit message prefix and incremental numbering mode.
func SaveCommitText(gitDir, remoteName, text string, incremental bool) error {
	if strings.TrimSpace(text) == "" {
		return errors.New("gitexec: commit text must not be empty")
	}
	if strings.ContainsAny(text, "\r\n") {
		return errors.New("gitexec: commit text must be single-line")
	}
	prefix := "githidecrypt." + remoteName + "."
	if err := ConfigSet(gitDir, prefix+"commitText", text); err != nil {
		return err
	}
	incVal := "false"
	if incremental {
		incVal = "true"
	}
	return ConfigSet(gitDir, prefix+"commitIncremental", incVal)
}

// SaveCommitDate validates and saves the remote shadow commit timestamp mode.
func SaveCommitDate(gitDir, remoteName, dateMode string) error {
	mode, err := ValidateCommitDateMode(dateMode)
	if err != nil {
		return err
	}
	return ConfigSet(gitDir, "githidecrypt."+remoteName+".commitDate", mode)
}

func nextSyncCommitNumber(shadowDir, parentOID string) int {
	if parentOID == "" {
		return 1
	}
	if out, err := runGit("", shadowDir, nil, "log", "-1", "--format=%s", parentOID); err == nil {
		subject := strings.TrimSpace(string(out))
		if idx := strings.LastIndex(subject, " #"); idx >= 0 {
			if n, convErr := strconv.Atoi(strings.TrimSpace(subject[idx+2:])); convErr == nil && n > 0 {
				return n + 1
			}
		}
	}
	if out, err := runGit("", shadowDir, nil, "rev-list", "--count", parentOID); err == nil {
		if count, convErr := strconv.Atoi(strings.TrimSpace(string(out))); convErr == nil && count > 0 {
			return count + 1
		}
	}
	return 1
}

func formatShadowCommitMessage(shadowDir, parentOID string, meta CommitMeta) string {
	base := strings.TrimSpace(meta.Text)
	if base == "" {
		base = "sync"
	}
	if !meta.Incremental {
		return base
	}
	return fmt.Sprintf("%s #%d", base, nextSyncCommitNumber(shadowDir, parentOID))
}

func formatShadowCommitTimestamp(meta CommitMeta) string {
	nowFn := meta.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	mode, err := ValidateCommitDateMode(meta.DateMode)
	if err != nil {
		mode = CommitDateReal
	}
	switch mode {
	case CommitDateReal:
		return fmt.Sprintf("%d +0000", nowFn().UTC().Unix())
	case CommitDateRelated:
		u := nowFn().UTC()
		day := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		return fmt.Sprintf("%d +0000", day.Unix())
	default:
		return "0 +0000"
	}
}

// StartFastImportCommit opens a streaming git fast-import commit on refs/heads/<branch>
// using DefaultCommitMeta().
func StartFastImportCommit(shadowDir, branch, parentOID string) (*FastImportSession, error) {
	return StartFastImportCommitWithMeta(shadowDir, branch, parentOID, DefaultCommitMeta())
}

// StartFastImportCommitWithMeta opens a streaming git fast-import commit on refs/heads/<branch>
// using the configured CommitMeta for its message and author/committer timestamp.
func StartFastImportCommitWithMeta(shadowDir, branch, parentOID string, meta CommitMeta) (*FastImportSession, error) {
	msg := formatShadowCommitMessage(shadowDir, parentOID, meta)
	ts := formatShadowCommitTimestamp(meta)

	cmd := exec.Command("git", "--git-dir="+shadowDir, "fast-import", "--force", "--quiet")
	cmd.Env = SanitizedEnv()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("git fast-import pipe: %w", err)
	}
	sess := &FastImportSession{
		shadowDir: shadowDir,
		branch:    branch,
		cmd:       cmd,
		stdin:     stdin,
		bw:        bufio.NewWriterSize(stdin, 256*1024),
	}
	cmd.Stderr = &sess.stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("git fast-import start: %w", err)
	}

	_, _ = fmt.Fprintf(sess.bw, "commit refs/heads/%s\n", branch)
	_, _ = fmt.Fprintf(sess.bw, "author githidecrypt <noreply@githidecrypt.local> %s\n", ts)
	_, _ = fmt.Fprintf(sess.bw, "committer githidecrypt <noreply@githidecrypt.local> %s\n", ts)
	_, _ = fmt.Fprintf(sess.bw, "data %d\n%s\n", len(msg), msg)
	if parentOID != "" {
		_, _ = fmt.Fprintf(sess.bw, "from %s\n", parentOID)
	}
	return sess, nil
}

// Delete records a file deletion in the active fast-import commit.
func (s *FastImportSession) Delete(path string) error {
	_, err := fmt.Fprintf(s.bw, "D %s\n", filepath.ToSlash(path))
	return err
}

// WriteFile streams a file entry into the active fast-import commit.
func (s *FastImportSession) WriteFile(path string, data []byte) error {
	if _, err := fmt.Fprintf(s.bw, "M 100644 inline %s\ndata %d\n", filepath.ToSlash(path), len(data)); err != nil {
		return err
	}
	if _, err := s.bw.Write(data); err != nil {
		return err
	}
	return s.bw.WriteByte('\n')
}

// Close finalizes the fast-import commit, waits for git fast-import, and returns the new commit OID.
func (s *FastImportSession) Close() (string, error) {
	if s.closed {
		return "", errors.New("gitexec: fast-import session already closed")
	}
	s.closed = true

	if _, err := s.bw.WriteString("done\n"); err != nil {
		_ = s.stdin.Close()
		_ = s.cmd.Wait()
		return "", err
	}
	if err := s.bw.Flush(); err != nil {
		_ = s.stdin.Close()
		_ = s.cmd.Wait()
		return "", err
	}
	if err := s.stdin.Close(); err != nil {
		_ = s.cmd.Wait()
		return "", err
	}
	if err := s.cmd.Wait(); err != nil {
		msg := strings.TrimSpace(s.stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git fast-import: %s", msg)
	}
	return RevParse(s.shadowDir, "refs/heads/"+s.branch)
}

// Abort terminates an unfinished fast-import session without committing.
func (s *FastImportSession) Abort() {
	if s == nil || s.closed {
		return
	}
	s.closed = true
	_ = s.stdin.Close()
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	_ = s.cmd.Wait()
}

// FastImportCommit writes files and deletions as a neutral commit onto refs/heads/<branch>
// in shadowDir using DefaultCommitMeta() and returns the resulting commit OID.
func FastImportCommit(shadowDir, branch, parentOID string, files []FastImportFile, deletions []string) (string, error) {
	return FastImportCommitWithMeta(shadowDir, branch, parentOID, files, deletions, DefaultCommitMeta())
}

// FastImportCommitWithMeta writes files and deletions as a neutral commit onto refs/heads/<branch>
// in shadowDir using meta and returns the resulting commit OID.
func FastImportCommitWithMeta(shadowDir, branch, parentOID string, files []FastImportFile, deletions []string, meta CommitMeta) (string, error) {
	sess, err := StartFastImportCommitWithMeta(shadowDir, branch, parentOID, meta)
	if err != nil {
		return "", err
	}
	defer sess.Abort()

	for _, del := range deletions {
		if err := sess.Delete(del); err != nil {
			return "", err
		}
	}
	for _, f := range files {
		if err := sess.WriteFile(f.Path, f.Data); err != nil {
			return "", err
		}
	}
	return sess.Close()
}
