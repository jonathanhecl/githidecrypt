package gitexec

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseObjectDependencies(t *testing.T) {
	sha1A := strings.Repeat("11", 20)
	sha1B := strings.Repeat("22", 20)
	sha1C := strings.Repeat("33", 20)
	sha256A := strings.Repeat("aa", 32)
	sha256B := strings.Repeat("bb", 32)

	mustHex := func(h string) []byte {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	buildTree := func(entries ...struct {
		mode string
		name string
		oid  string
	}) []byte {
		var buf bytes.Buffer
		for _, e := range entries {
			buf.WriteString(e.mode)
			buf.WriteByte(' ')
			buf.WriteString(e.name)
			buf.WriteByte(0)
			buf.Write(mustHex(e.oid))
		}
		return buf.Bytes()
	}

	cases := []struct {
		name      string
		objType   string
		content   []byte
		hashLen   int
		want      []string
		wantError bool
	}{
		{
			name:    "blob-no-deps",
			objType: "blob",
			content: []byte("hello world"),
			hashLen: 20,
			want:    nil,
		},
		{
			name:    "commit-merge-parents",
			objType: "commit",
			content: []byte("tree " + sha1A + "\nparent " + sha1B + "\nparent " + sha1C + "\nauthor A <a@b> 0 +0000\n\nmerge"),
			hashLen: 20,
			want:    []string{sha1A, sha1B, sha1C},
		},
		{
			name:    "annotated-tag",
			objType: "tag",
			content: []byte("object " + sha1A + "\ntype commit\ntag v1.0\n\nrelease"),
			hashLen: 20,
			want:    []string{sha1A},
		},
		{
			name:    "sha1-tree-skips-gitlink",
			objType: "tree",
			content: buildTree(
				struct{ mode, name, oid string }{"100644", "README.md", sha1A},
				struct{ mode, name, oid string }{"160000", "submod", sha1B},
				struct{ mode, name, oid string }{"40000", "src", sha1C},
			),
			hashLen: 20,
			want:    []string{sha1A, sha1C},
		},
		{
			name:    "sha256-tree",
			objType: "tree",
			content: buildTree(
				struct{ mode, name, oid string }{"100644", "file.go", sha256A},
				struct{ mode, name, oid string }{"100755", "run.sh", sha256B},
			),
			hashLen: 32,
			want:    []string{sha256A, sha256B},
		},
		{
			name:      "malformed-tree-truncated",
			objType:   "tree",
			content:   []byte("100644 file\x00short"),
			hashLen:   20,
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseObjectDependencies(tc.objType, tc.content, tc.hashLen)
			if tc.wantError {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGitPlumbingIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping git subprocess integration test in -short mode")
	}

	for _, format := range []string{"sha1", "sha256"} {
		t.Run("format-"+format, func(t *testing.T) {
			tmp := t.TempDir()
			localDir := filepath.Join(tmp, "local")
			bareRemote := filepath.Join(tmp, "remote.git")
			shadowDir := filepath.Join(tmp, "shadow.git")

			if err := InitRepo(localDir, format, "main", false); err != nil {
				t.Fatalf("InitRepo local: %v", err)
			}
			if err := InitRepo(bareRemote, "sha1", "main", true); err != nil {
				t.Fatalf("InitRepo bare remote: %v", err)
			}
			if err := InitRepo(shadowDir, "sha1", "main", true); err != nil {
				t.Fatalf("InitRepo shadow: %v", err)
			}

			gitDir, err := GitDir(localDir)
			if err != nil {
				t.Fatalf("GitDir: %v", err)
			}
			gotFmt, err := ObjectFormat(gitDir)
			if err != nil {
				t.Fatalf("ObjectFormat: %v", err)
			}
			if gotFmt != format {
				t.Fatalf("ObjectFormat = %q, want %q", gotFmt, format)
			}

			// Create a commit in localDir.
			filePath := filepath.Join(localDir, "hello.bin")
			payload := []byte{0x00, 0x01, '\n', 'h', 'i', 0xff}
			if err := os.WriteFile(filePath, payload, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := runGit(localDir, "", nil, "config", "user.name", "Tester"); err != nil {
				t.Fatal(err)
			}
			if _, err := runGit(localDir, "", nil, "config", "user.email", "tester@example.com"); err != nil {
				t.Fatal(err)
			}
			if _, err := runGit(localDir, "", nil, "add", "hello.bin"); err != nil {
				t.Fatal(err)
			}
			if _, err := runGit(localDir, "", nil, "commit", "-m", "initial"); err != nil {
				t.Fatal(err)
			}

			headOID, err := RevParse(gitDir, "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			oids, err := ListReachableObjects(gitDir, []string{headOID}, nil)
			if err != nil {
				t.Fatalf("ListReachableObjects: %v", err)
			}
			if len(oids) != 3 {
				t.Fatalf("expected 3 objects (commit, tree, blob), got %d: %v", len(oids), oids)
			}

			var objs []RawObject
			if err := CatFileBatch(gitDir, oids, func(o RawObject) error {
				objs = append(objs, o)
				return nil
			}); err != nil {
				t.Fatalf("CatFileBatch: %v", err)
			}
			if len(objs) != 3 {
				t.Fatalf("CatFileBatch returned %d objects", len(objs))
			}

			// Re-hash into a fresh repo of the same format and verify identical OIDs.
			cloneGit := filepath.Join(tmp, "target")
			if err := InitRepo(cloneGit, format, "main", false); err != nil {
				t.Fatal(err)
			}
			targetGitDir, err := GitDir(cloneGit)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range objs {
				written, err := HashObjectWrite(targetGitDir, o.Type, o.Content)
				if err != nil {
					t.Fatalf("HashObjectWrite %s: %v", o.Type, err)
				}
				if written != o.OID {
					t.Fatalf("OID mismatch for %s: got %s want %s", o.Type, written, o.OID)
				}
			}

			// Test ShadowFetch (empty), FastImportCommit, ShadowPush, ShadowFetch (populated).
			_, exists, err := ShadowFetch(shadowDir, bareRemote, "main")
			if err != nil {
				t.Fatalf("ShadowFetch empty: %v", err)
			}
			if exists {
				t.Fatal("expected empty bare remote to return exists=false")
			}

			tip, err := FastImportCommit(shadowDir, "main", "", []FastImportFile{
				{Path: "vault.json", Data: []byte(`{"version":1}`)},
				{Path: "objects/aa/bb.enc", Data: payload},
			}, nil)
			if err != nil {
				t.Fatalf("FastImportCommit: %v", err)
			}
			if err := ShadowPush(shadowDir, bareRemote, "main"); err != nil {
				t.Fatalf("ShadowPush: %v", err)
			}

			shadowDir2 := filepath.Join(tmp, "shadow2.git")
			if err := InitRepo(shadowDir2, "sha1", "main", true); err != nil {
				t.Fatal(err)
			}
			gotTip, exists, err := ShadowFetch(shadowDir2, bareRemote, "main")
			if err != nil {
				t.Fatalf("ShadowFetch populated: %v", err)
			}
			if !exists || gotTip != tip {
				t.Fatalf("ShadowFetch got exists=%v tip=%s, want true %s", exists, gotTip, tip)
			}
			treeMap, err := LsTreeRecursive(shadowDir2, gotTip)
			if err != nil {
				t.Fatalf("LsTreeRecursive: %v", err)
			}
			if _, ok := treeMap["objects/aa/bb.enc"]; !ok {
				t.Fatalf("expected objects/aa/bb.enc in tree, got %v", treeMap)
			}
		})
	}
}
