package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
)

func runCommit(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("commit", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return showCommitMeta(*remoteName, stdout)
	}

	sub := rest[0]
	subArgs := rest[1:]

	subFS := newFlagSet("commit "+sub, stderr)
	subRemote := subFS.String("remote", *remoteName, "Git remote name")
	if err := subFS.Parse(subArgs); err != nil {
		return err
	}
	targetRemote := *subRemote
	pos := subFS.Args()

	switch sub {
	case "show":
		if len(pos) > 0 {
			return fmt.Errorf("usage: githidecrypt commit show [--remote origin]")
		}
		return showCommitMeta(targetRemote, stdout)
	case "text":
		if len(pos) < 1 || len(pos) > 2 {
			return fmt.Errorf("usage: githidecrypt commit text [--remote origin] <text> [inc]")
		}
		text := pos[0]
		incremental := false
		if len(pos) == 2 {
			if strings.ToLower(strings.TrimSpace(pos[1])) != "inc" {
				return fmt.Errorf("unexpected modifier %q (expected \"inc\" or omit for fixed message); usage: githidecrypt commit text <text> [inc]", pos[1])
			}
			incremental = true
		}
		ctx, err := resolveRemoteContext(".", targetRemote)
		if err != nil {
			return err
		}
		if err := gitexec.SaveCommitText(ctx.GitDir, targetRemote, text, incremental); err != nil {
			return err
		}
		modeLabel := "fixed"
		preview := strings.TrimSpace(text)
		if incremental {
			modeLabel = "incremental"
			preview += " #1, #2, ..."
		}
		_, _ = fmt.Fprintf(stdout, "Configured remote %q commit message: %q (%s)\n", targetRemote, preview, modeLabel)
		return nil
	case "date":
		if len(pos) != 1 {
			return fmt.Errorf("usage: githidecrypt commit date [--remote origin] <real|null|related>")
		}
		ctx, err := resolveRemoteContext(".", targetRemote)
		if err != nil {
			return err
		}
		if err := gitexec.SaveCommitDate(ctx.GitDir, targetRemote, pos[0]); err != nil {
			return err
		}
		mode, _ := gitexec.ValidateCommitDateMode(pos[0])
		_, _ = fmt.Fprintf(stdout, "Configured remote %q commit date mode: %s\n", targetRemote, mode)
		return nil
	default:
		return fmt.Errorf("unknown commit subcommand %q (expected text, date, or show)", sub)
	}
}

func showCommitMeta(remoteName string, stdout io.Writer) error {
	ctx, err := resolveRemoteContext(".", remoteName)
	if err != nil {
		return err
	}
	meta := gitexec.LoadCommitMeta(ctx.GitDir, remoteName)
	modeLabel := "fixed"
	if meta.Incremental {
		modeLabel = "incremental"
	}
	_, _ = fmt.Fprintf(stdout, "Remote:     %s\n", remoteName)
	_, _ = fmt.Fprintf(stdout, "CommitText: %q (%s)\n", meta.Text, modeLabel)
	_, _ = fmt.Fprintf(stdout, "CommitDate: %s\n", meta.DateMode)
	return nil
}
