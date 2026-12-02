package gitexec

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// HashSizeBytes returns the raw binary hash length in bytes for a Git object format.
func HashSizeBytes(objectFormat string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(objectFormat)) {
	case "", "sha1":
		return 20, nil
	case "sha256":
		return 32, nil
	default:
		return 0, fmt.Errorf("gitexec: unsupported object format %q", objectFormat)
	}
}

// ParseObjectDependencies extracts direct referenced object IDs from a raw Git object body.
// Blobs have no dependencies. Commits return their tree and parent OIDs. Annotated tags
// return their target object OID. Trees return child entry OIDs (skipping 160000 gitlinks).
func ParseObjectDependencies(objType string, content []byte, hashLenBytes int) ([]string, error) {
	switch objType {
	case "blob":
		return nil, nil
	case "commit":
		return parseCommitDeps(content), nil
	case "tag":
		return parseTagDeps(content), nil
	case "tree":
		return parseTreeDeps(content, hashLenBytes)
	default:
		return nil, fmt.Errorf("gitexec: unknown object type %q", objType)
	}
}

func parseCommitDeps(content []byte) []string {
	header := content
	if idx := bytes.Index(content, []byte("\n\n")); idx >= 0 {
		header = content[:idx]
	}
	var deps []string
	for _, line := range bytes.Split(header, []byte{'\n'}) {
		s := string(line)
		if rest, ok := strings.CutPrefix(s, "tree "); ok {
			deps = append(deps, strings.TrimSpace(rest))
		} else if rest, ok := strings.CutPrefix(s, "parent "); ok {
			deps = append(deps, strings.TrimSpace(rest))
		}
	}
	return deps
}

func parseTagDeps(content []byte) []string {
	header := content
	if idx := bytes.Index(content, []byte("\n\n")); idx >= 0 {
		header = content[:idx]
	}
	var deps []string
	for _, line := range bytes.Split(header, []byte{'\n'}) {
		s := string(line)
		if rest, ok := strings.CutPrefix(s, "object "); ok {
			deps = append(deps, strings.TrimSpace(rest))
			break
		}
	}
	return deps
}

func parseTreeDeps(content []byte, hashLenBytes int) ([]string, error) {
	if hashLenBytes != 20 && hashLenBytes != 32 {
		return nil, fmt.Errorf("gitexec: invalid hash length %d", hashLenBytes)
	}
	var deps []string
	i := 0
	for i < len(content) {
		spaceIdx := bytes.IndexByte(content[i:], ' ')
		if spaceIdx <= 0 {
			return nil, errors.New("gitexec: malformed tree entry (missing mode separator)")
		}
		mode := string(content[i : i+spaceIdx])
		nameStart := i + spaceIdx + 1
		nulRel := bytes.IndexByte(content[nameStart:], 0)
		if nulRel < 0 {
			return nil, errors.New("gitexec: malformed tree entry (missing NUL terminator)")
		}
		hashStart := nameStart + nulRel + 1
		hashEnd := hashStart + hashLenBytes
		if hashEnd > len(content) {
			return nil, errors.New("gitexec: truncated tree entry hash")
		}
		// Skip submodule gitlinks (mode 160000); their commits live in another repository.
		if mode != "160000" {
			deps = append(deps, hex.EncodeToString(content[hashStart:hashEnd]))
		}
		i = hashEnd
	}
	return deps, nil
}
