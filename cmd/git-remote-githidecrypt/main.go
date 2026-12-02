package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/remote"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: git-remote-githidecrypt <remote> [<url>]")
		os.Exit(2)
	}

	remoteName := os.Args[1]
	rawURL := remoteName
	if len(os.Args) >= 3 && os.Args[2] != "" {
		rawURL = os.Args[2]
	}

	gitDir := os.Getenv("GIT_DIR")
	if gitDir == "" {
		var err error
		gitDir, err = gitexec.GitDir(".")
		if err != nil {
			fmt.Fprintf(os.Stderr, "git-remote-githidecrypt: resolve GIT_DIR: %v\n", err)
			os.Exit(1)
		}
	} else {
		absDir, err := filepath.Abs(gitDir)
		if err == nil {
			gitDir = absDir
		}
	}

	vaultBranch := vault.DefaultVaultBranch
	if b, err := gitexec.ConfigGet(gitDir, "githidecrypt."+remoteName+".branch"); err == nil && b != "" {
		vaultBranch = b
	}

	h := &remote.Helper{
		RemoteName:  remoteName,
		RemoteURL:   rawURL,
		LocalGitDir: gitDir,
		VaultBranch: vaultBranch,
		In:          os.Stdin,
		Out:         os.Stdout,
		Err:         os.Stderr,
	}
	if err := h.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "git-remote-githidecrypt: %v\n", err)
		os.Exit(1)
	}
}
