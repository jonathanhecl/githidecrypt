package gitexec

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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

func TestNormalizeObjectFormat(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: ""},
		{in: "sha1", want: "sha1"},
		{in: " SHA256 ", want: "sha256"},
		{in: "md5", wantErr: true},
	}
	for _, tc := range cases {
		got, err := NormalizeObjectFormat(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeObjectFormat(%q) expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeObjectFormat(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeObjectFormat(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRemoteObjectFormat(t *testing.T) {
	for _, wantFmt := range []string{"sha1", "sha256"} {
		t.Run("empty-and-populated-"+wantFmt, func(t *testing.T) {
			tmp := t.TempDir()
			bareRemote := filepath.Join(tmp, "remote.git")
			if err := InitRepo(bareRemote, wantFmt, "main", true); err != nil {
				t.Fatal(err)
			}

			// Local directory fast-path (empty).
			got, err := RemoteObjectFormat(bareRemote)
			if err != nil {
				t.Fatalf("RemoteObjectFormat(%s): %v", bareRemote, err)
			}
			if got != wantFmt {
				t.Fatalf("local dir format = %q, want %q", got, wantFmt)
			}

			// file:// URL (empty remote -> protocol v2 packet trace).
			fileURL := "file://" + filepath.ToSlash(bareRemote)
			got, err = RemoteObjectFormat(fileURL)
			if err != nil {
				t.Fatalf("RemoteObjectFormat(%s) empty: %v", fileURL, err)
			}
			if got != wantFmt {
				t.Fatalf("file:// empty format = %q, want %q", got, wantFmt)
			}

			// Populate remote and verify ref OID detection over file:// URL.
			shadow := filepath.Join(tmp, "shadow.git")
			if err := InitRepo(shadow, wantFmt, "main", true); err != nil {
				t.Fatal(err)
			}
			if _, err := FastImportCommit(shadow, "main", "", []FastImportFile{
				{Path: "vault.json", Data: []byte(`{"version":1}`)},
			}, nil); err != nil {
				t.Fatal(err)
			}
			if err := ShadowPush(shadow, bareRemote, "main"); err != nil {
				t.Fatal(err)
			}

			got, err = RemoteObjectFormat(fileURL)
			if err != nil {
				t.Fatalf("RemoteObjectFormat(%s) populated: %v", fileURL, err)
			}
			if got != wantFmt {
				t.Fatalf("file:// populated format = %q, want %q", got, wantFmt)
			}
		})
	}

	t.Run("parseRemoteObjectFormat-unit", func(t *testing.T) {
		sha1Hex := strings.Repeat("a", 40)
		sha256Hex := strings.Repeat("b", 64)

		if got := parseRemoteObjectFormat([]byte(sha256Hex+"\trefs/heads/main\n"), nil); got != "sha256" {
			t.Fatalf("got %q, want sha256", got)
		}
		if got := parseRemoteObjectFormat([]byte("ref: refs/heads/main\tHEAD\n"+sha1Hex+"\trefs/heads/main\n"), nil); got != "sha1" {
			t.Fatalf("got %q, want sha1", got)
		}
		v2Trace := []byte("00:00:00 pkt-line.c:85 packet: ls-remote< object-format=sha256\n")
		if got := parseRemoteObjectFormat(nil, v2Trace); got != "sha256" {
			t.Fatalf("v2 trace got %q, want sha256", got)
		}
		v1Trace := []byte("00:00:00 pkt-line.c:85 packet: ls-remote< 0000000000000000000000000000000000000000 capabilities^{}\x00object-format=sha256 symref=HEAD:refs/heads/main\n")
		if got := parseRemoteObjectFormat(nil, v1Trace); got != "sha256" {
			t.Fatalf("v1 trace got %q, want sha256", got)
		}
		if got := parseRemoteObjectFormat(nil, nil); got != "sha1" {
			t.Fatalf("legacy fallback got %q, want sha1", got)
		}
	})
}

func TestSequentialSyncCommitMessages(t *testing.T) {
	tmp := t.TempDir()
	shadowDir := filepath.Join(tmp, "shadow.git")
	if err := InitRepo(shadowDir, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}

	tip1, err := FastImportCommit(shadowDir, "main", "", []FastImportFile{{Path: "a", Data: []byte("1")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tip2, err := FastImportCommit(shadowDir, "main", tip1, []FastImportFile{{Path: "b", Data: []byte("2")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tip3, err := FastImportCommit(shadowDir, "main", tip2, []FastImportFile{{Path: "c", Data: []byte("3")}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	out, err := runGit("", shadowDir, nil, "log", "--format=%s", tip3)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	want := []string{"sync #3", "sync #2", "sync #1"}
	if !slices.Equal(got, want) {
		t.Fatalf("sequential sync messages = %v, want %v", got, want)
	}

	// Orphan commit (parentOID == "") resets numbering back to sync #1.
	tipOrphan, err := FastImportCommit(shadowDir, "main", "", []FastImportFile{{Path: "d", Data: []byte("4")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	outOrphan, err := runGit("", shadowDir, nil, "log", "-1", "--format=%s", tipOrphan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(outOrphan)) != "sync #1" {
		t.Fatalf("orphan commit message = %q, want %q", strings.TrimSpace(string(outOrphan)), "sync #1")
	}
}

func TestCommitMetaFormattingAndConfig(t *testing.T) {
	tmp := t.TempDir()
	localDir := filepath.Join(tmp, "local")
	shadowDir := filepath.Join(tmp, "shadow.git")
	if err := InitRepo(localDir, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}
	if err := InitRepo(shadowDir, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}
	gitDir, err := GitDir(localDir)
	if err != nil {
		t.Fatal(err)
	}

	// Default config when unset.
	def := LoadCommitMeta(gitDir, "origin")
	if def.Text != "sync" || !def.Incremental || def.DateMode != CommitDateReal {
		t.Fatalf("unexpected default CommitMeta: %+v", def)
	}

	// Save & reload fixed text + related date, then incremental text + real date.
	if err := SaveCommitText(gitDir, "origin", "sync", false); err != nil {
		t.Fatal(err)
	}
	if err := SaveCommitDate(gitDir, "origin", "related"); err != nil {
		t.Fatal(err)
	}
	got := LoadCommitMeta(gitDir, "origin")
	if got.Text != "sync" || got.Incremental || got.DateMode != CommitDateRelated {
		t.Fatalf("unexpected reloaded CommitMeta: %+v", got)
	}
	if err := SaveCommitText(gitDir, "origin", "backup", true); err != nil {
		t.Fatal(err)
	}
	if err := SaveCommitDate(gitDir, "origin", "real"); err != nil {
		t.Fatal(err)
	}
	got2 := LoadCommitMeta(gitDir, "origin")
	if got2.Text != "backup" || !got2.Incremental || got2.DateMode != CommitDateReal {
		t.Fatalf("unexpected reloaded CommitMeta 2: %+v", got2)
	}

	// Validation errors.
	if err := SaveCommitText(gitDir, "origin", "   ", false); err == nil {
		t.Fatal("expected empty commit text to fail")
	}
	if err := SaveCommitText(gitDir, "origin", "line1\nline2", false); err == nil {
		t.Fatal("expected multiline commit text to fail")
	}
	if err := SaveCommitDate(gitDir, "origin", "bogus"); err == nil {
		t.Fatal("expected invalid commit date mode to fail")
	}

	// Deterministic timestamps and text transitions.
	fixedNow := time.Date(2026, 12, 2, 15, 45, 30, 0, time.FixedZone("ART", -3*3600))
	fixedClock := func() time.Time { return fixedNow }
	wantReal := "1796237130" // 2026-12-02 18:45:30 UTC
	wantDay := "1796169600"  // 2026-12-02 00:00:00 UTC

	tip1, err := FastImportCommitWithMeta(shadowDir, "main", "", []FastImportFile{{Path: "1", Data: []byte("1")}}, nil, CommitMeta{
		Text: "sync", Incremental: true, DateMode: CommitDateNull, Now: fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	tip2, err := FastImportCommitWithMeta(shadowDir, "main", tip1, []FastImportFile{{Path: "2", Data: []byte("2")}}, nil, CommitMeta{
		Text: "sync", Incremental: false, DateMode: CommitDateRelated, Now: fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Switching back to incremental with a new prefix continues sequential numbering from rev-list count + 1.
	tip3, err := FastImportCommitWithMeta(shadowDir, "main", tip2, []FastImportFile{{Path: "3", Data: []byte("3")}}, nil, CommitMeta{
		Text: "backup", Incremental: true, DateMode: CommitDateReal, Now: fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Switching prefix while incremental preserves parent #3 -> #4.
	tip4, err := FastImportCommitWithMeta(shadowDir, "main", tip3, []FastImportFile{{Path: "4", Data: []byte("4")}}, nil, CommitMeta{
		Text: "vault", Incremental: true, DateMode: CommitDateNull, Now: fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}

	out, err := runGit("", shadowDir, nil, "log", "--format=%at|%s", tip4)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	want := []string{
		"0|vault #4",
		wantReal + "|backup #3",
		wantDay + "|sync",
		"0|sync #1",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("commit meta log = %v, want %v", lines, want)
	}
}

func TestWriteLooseObject(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping git loose object integration test in -short mode")
	}

	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			tmp := t.TempDir()
			repoDir := filepath.Join(tmp, "repo")
			if err := InitRepo(repoDir, format, "main", false); err != nil {
				t.Fatal(err)
			}
			gitDir, err := GitDir(repoDir)
			if err != nil {
				t.Fatal(err)
			}

			blobData := []byte("loose object pure go zlib payload\x00\xff\n")
			blobOID, err := WriteLooseObject(gitDir, format, "blob", blobData)
			if err != nil {
				t.Fatalf("WriteLooseObject blob: %v", err)
			}
			// Idempotent second write must return identical OID.
			blobOID2, err := WriteLooseObject(gitDir, format, "blob", blobData)
			if err != nil || blobOID2 != blobOID {
				t.Fatalf("second WriteLooseObject got (%q, %v), want %q", blobOID2, err, blobOID)
			}

			oidBytes, err := hex.DecodeString(blobOID)
			if err != nil {
				t.Fatal(err)
			}
			var treeBuf bytes.Buffer
			treeBuf.WriteString("100644 hello.bin\x00")
			treeBuf.Write(oidBytes)
			treeOID, err := WriteLooseObject(gitDir, format, "tree", treeBuf.Bytes())
			if err != nil {
				t.Fatalf("WriteLooseObject tree: %v", err)
			}

			commitData := []byte("tree " + treeOID + "\nauthor Alice <alice@example.com> 1700000000 +0000\ncommitter Alice <alice@example.com> 1700000000 +0000\n\nloose commit\n")
			commitOID, err := WriteLooseObject(gitDir, format, "commit", commitData)
			if err != nil {
				t.Fatalf("WriteLooseObject commit: %v", err)
			}

			if _, err := runGit("", gitDir, nil, "update-ref", "refs/heads/main", commitOID); err != nil {
				t.Fatal(err)
			}
			gotBlob, err := runGit("", gitDir, nil, "cat-file", "blob", blobOID)
			if err != nil || !bytes.Equal(gotBlob, blobData) {
				t.Fatalf("cat-file blob mismatch: err=%v len=%d", err, len(gotBlob))
			}
			if _, err := runGit("", gitDir, nil, "fsck", "--full"); err != nil {
				t.Fatalf("git fsck --full failed: %v", err)
			}
		})
	}
}
