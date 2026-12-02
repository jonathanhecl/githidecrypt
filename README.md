# githidecrypt

**Client-side encrypted Git repositories where the remote sees nothing.**

`githidecrypt` encrypts every Git object (`blob`, `tree`, `commit`, `tag`), branch name, tag name, commit message, author, and timestamp on your machine before pushing to any standard Git host (GitHub, GitLab, Gitea, SSH bare repos). Locally, developers and AI agents use standard `git add`, `git commit`, `git push`, and `git pull` with zero special commands.

---

## Quick Start

1. **Install both binaries** into your `$PATH` (pure Go, `CGO_ENABLED=0`):

   ```bash
   CGO_ENABLED=0 go install ./cmd/githidecrypt ./cmd/git-remote-githidecrypt
   # Or build locally:
   make build && sudo cp bin/githidecrypt bin/git-remote-githidecrypt /usr/local/bin/
   ```

2. **Initialize an encrypted repository**:

   ```bash
   mkdir my-secret-repo && cd my-secret-repo
   githidecrypt init git@github.com:your-user/your-opaque-repo.git
   ```

3. **Work normally with Git** (human or AI agent):

   ```bash
   echo "API_KEY=super-secret" > .env.local
   git add .env.local
   git commit -m "Add local config"
   git push -u origin main
   ```

4. **Clone on another machine**:

   ```bash
   githidecrypt clone git@github.com:your-user/your-opaque-repo.git
   # Or directly via Git:
   git clone githidecrypt::git@github.com:your-user/your-opaque-repo.git
   ```

---

## Architecture (Model 1: Encrypted Object Vault)

Instead of exposing plaintext trees or commit graphs, `githidecrypt` stores an **opaque vault** inside a single neutral remote branch (`main` by default). Every local Git object becomes an individually encrypted file on the remote:

```text
+-----------------------------------+        +-----------------------------------------+
| Local Machine (Plaintext Git)     |        | Remote Host (Completely Opaque)         |
|                                   |        |                                         |
|  git add / commit / push / pull   |        |  Branch: main (single neutral branch)   |
|                |                  |        |  Commit: "sync" (author: githidecrypt)  |
|                v                  |        |                                         |
|    git-remote-githidecrypt        | -----> |  vault.json   (Argon2id params+check)   |
|   (Argon2id + HKDF + XChaCha20)   |        |  refs.enc     (branches, tags, HEAD)    |
|                |                  |        |  objects/                               |
|   .git/githidecrypt/shadow/*.git  |        |    ├─ a4/9f81...c2.enc  (1 obj = 1 file)|
|   .git/githidecrypt/remotes/*.key |        |    └─ e1/30bd...7a.enc                 |
+-----------------------------------+        +-----------------------------------------+
```

- **Zero metadata leakage**: Remote hosts see only `vault.json`, `refs.enc`, `objects/<2hex>/<62hex>.enc`, and generic `sync` commits with zeroed timestamps (`0 +0000`).
- **Incremental transfers**: Only objects whose opaque ID is absent from the remote vault are encrypted and uploaded on `git push`; `git pull`/`fetch` only downloads missing objects.
- **Exact Git fidelity**: Local commit hashes (both `sha1` and `sha256` repositories), merges, branches, lightweight tags, and annotated tags roundtrip bit-for-bit across machines.

---

## Cryptography

| Purpose | Algorithm / Construction | Details |
|---|---|---|
| Key Derivation | **Argon2id** | 32-byte CSPRNG salt, `time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32` |
| Subkey Expansion | **HKDF-SHA256** | Domain-separated 32-byte keys (`keycheck`, `object-enc`, `object-id`, `refs-enc`, FUSE keys) |
| Object & Refs AEAD | **XChaCha20-Poly1305** | Fresh 24-byte CSPRNG nonce per encryption, `"GHC\x01"` framed envelope |
| Opaque Object Names | **HMAC-SHA256** | `HMAC(ObjectIDKey, lowercase(oid))` mapped to `objects/<2hex>/<62hex>.enc` |
| Anti-Swap Binding | **AEAD Associated Data** | Object AAD = `githidecrypt:v1:obj:<opaqueID>`; refs AAD = `githidecrypt:v1:refs` |
| FUSE Workspace (Optional) | **4 KiB Chunked XChaCha20-Poly1305 + DirIV** | Per-file 16-byte random `fileID` bound into block AAD; deterministic synthetic-IV filenames |

---

## Initialization Modes

`githidecrypt init` supports three secret input methods:

### 1. Interactive passphrase (minimum 12 characters, confirmed via `/dev/tty`)

```bash
githidecrypt init git@github.com:user/vault.git
```

### 2. Passphrase from file (`--password-file`)

```bash
githidecrypt init --password-file ~/.secrets/repo.pass git@github.com:user/vault.git
```

### 3. Random 32-byte binary key file (`--key-file`)

```bash
githidecrypt keygen --out ~/.secrets/repo.key
githidecrypt init --key-file ~/.secrets/repo.key git@github.com:user/vault.git
```

> **Note:** `--password-file` and `--key-file` are mutually exclusive. During `git-remote-githidecrypt` operations, interactive prompts read from `/dev/tty` directly so Git's stdin protocol stream is never disturbed.

---

## Complete End-to-End Walkthrough

### Machine A: Create and push an encrypted repository

```bash
# 1. Prepare a bare remote (or an empty GitHub/GitLab repository)
git init --bare /tmp/opaque-remote.git

# 2. Initialize local project with githidecrypt
mkdir project-alpha && cd project-alpha
githidecrypt keygen --out /tmp/alpha.key
githidecrypt init --key-file /tmp/alpha.key /tmp/opaque-remote.git

# 3. Normal Git workflow (no special commands needed)
mkdir -p secrets
echo "DB_PASS=correct-horse-battery-staple" > secrets/prod.env
git add secrets/prod.env
git commit -m "Add production database credentials"
git checkout -b feat/billing
echo "stripe_live_key" > secrets/billing.key
git add secrets/billing.key
git commit -m "Add billing key"
git push -u origin main feat/billing
```

### Inspecting the opaque remote

```bash
git -C /tmp/opaque-remote.git show-ref
# <oid> refs/heads/main   (only one neutral branch)

git -C /tmp/opaque-remote.git log --format="%an <%ae> %s" main
# githidecrypt <noreply@githidecrypt.local> sync

git -C /tmp/opaque-remote.git ls-tree -r --name-only main
# objects/19/a8...4f.enc
# objects/4c/e2...91.enc
# ...
# refs.enc
# vault.json
```

### Machine B: Clone, update, and pull back

```bash
# Clone using the same key file (or passphrase)
githidecrypt clone --key-file /tmp/alpha.key /tmp/opaque-remote.git /tmp/project-alpha-b

cd /tmp/project-alpha-b
git log --oneline main         # Shows original plaintext commit message & author
cat secrets/prod.env           # DB_PASS=correct-horse-battery-staple

# Push changes back transparently
echo "REDIS_PASS=secret" >> secrets/prod.env
git commit -am "Add Redis secret"
git push
```

Back on Machine A:

```bash
git pull origin main
githidecrypt verify            # Decrypt-checks vault.json, refs.enc, and every object
```

---

## Transparency for AI Agents & Key Locking

Once `githidecrypt init`, `githidecrypt clone`, or `githidecrypt unlock` succeeds, the derived master key is stored locally with `0600` permissions in:

```text
.git/githidecrypt/remotes/<remote>.key
```

Because the key is cached inside `.git/`, AI coding agents and standard Git tooling can run `git status`, `git add`, `git commit`, `git push`, and `git pull` with **zero passphrase prompts or wrapper scripts**.

To remove the cached key from disk when finished (e.g., on a shared workstation):

```bash
githidecrypt lock              # Securely overwrites and deletes the cached local key
githidecrypt status            # Shows remote URL, object format, and KeyStatus: locked
githidecrypt unlock            # Re-derives and caches the key after verifying vault.json
```

---

## Optional FUSE Workspace (`mount` / `umount`)

If you also want **local files at rest** encrypted on disk while you work on Linux (tested target: Nobara / CachyOS with `fuse3`), `githidecrypt` provides an optional pure-Go FUSE layer:

- Files inside `<cipher-dir>` have encrypted names (`DirIV` + synthetic-nonce AEAD) and 4 KiB chunk-encrypted contents.
- While mounted at `<mountpoint>`, tools, editors, and `git` see normal plaintext files.
- When you run `git push` inside `<mountpoint>`, `git-remote-githidecrypt` still encrypts every Git object before sending it to the remote vault.

```bash
# Initialize and mount an encrypted local workspace (Linux)
githidecrypt mount --init --password-file ~/.secrets/ws.pass ~/vault-cipher ~/workspace

# Work inside ~/workspace normally (plaintext view, encrypted on disk)
cd ~/workspace
githidecrypt init --key-file ~/.secrets/repo.key git@github.com:user/opaque-repo.git
echo "local-secret" > secret.txt
git add secret.txt && git commit -m "Encrypted locally and remotely"
git push -u origin main

# Unmount when done
cd ~
githidecrypt umount ~/workspace
```

> **Note:** On non-Linux hosts (such as macOS), `githidecrypt mount` reports that FUSE mounting requires Linux `/dev/fuse`. All `git-remote-githidecrypt` functionality (`init`, `clone`, `git add/commit/push/pull`, `verify`, `lock`, `unlock`) works natively on both Linux and macOS without FUSE.

---

## CLI Reference

| Command | Purpose |
|---|---|
| `githidecrypt init [--remote origin] [--branch main] [--password-file \| --key-file] [--force] [url]` | Configure remote transport and local encryption key |
| `githidecrypt clone [--branch main] [--password-file \| --key-file] <url> [dir]` | Verify key, clone vault, and checkout default branch |
| `githidecrypt keygen --out <path> [--force]` | Generate a 32-byte random binary key file (`0600`) |
| `githidecrypt unlock [--remote origin] [--password-file \| --key-file]` | Verify secret against remote `vault.json` and cache key locally |
| `githidecrypt lock [--remote origin]` | Zero-overwrite and remove cached local key |
| `githidecrypt status [--remote origin]` | Display remote config, object format, key status, and helper path |
| `githidecrypt verify [--remote origin] [--password-file \| --key-file]` | Verify `vault.json`, `refs.enc`, and decrypt-check all `objects/` |
| `githidecrypt mount [--init] [--foreground] [--allow-other] [--password-file \| --key-file] <cipher-dir> <mountpoint>` | Mount encrypted local workspace over Linux FUSE |
| `githidecrypt umount <mountpoint>` | Unmount FUSE workspace |

### Environment Variables (Non-Interactive Automation / CI)

| Variable | Effect |
|---|---|
| `GITHIDECRYPT_KEY_FILE` | Path to 32+ byte binary key file |
| `GITHIDECRYPT_PASSWORD_FILE` | Path to passphrase file |
| `GITHIDECRYPT_PASSPHRASE` | Passphrase string directly |

---

## Security Model & Tradeoffs

- **What the remote cannot see**: File names, directory hierarchy, file contents, commit messages, authors, emails, timestamps, commit graph topology, branch names, and tag names.
- **What the remote can observe**: Total repository size, approximate individual object sizes (plus 44-byte XChaCha20-Poly1305 framing overhead), number of encrypted objects, and push timestamps.
- **Key custody**: Keys never leave the local machine. Losing your passphrase or binary key file makes the remote vault permanently unrecoverable.
- **Local plaintext**: Without the optional FUSE mount, your normal Git working tree and `.git/` remain plaintext locally for speed and transparency. Use `githidecrypt lock` (or FUSE `mount` + full-disk encryption) if untrusted local users share the machine.

---

## Development & Building

```bash
# Build native binaries (CGO_ENABLED=0)
make build

# Cross-compile static Linux binaries (amd64 & arm64)
make build-linux

# Run full test suite with race detector and go vet
make test
make vet
```

---

## License

[MIT](LICENSE) — Copyright (c) 2026 Jonathan Hecl
