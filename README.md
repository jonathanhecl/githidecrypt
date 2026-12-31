<p align="center">
  <img src="assets/logo.svg" alt="githidecrypt — client-side encrypted Git vaults" width="740" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.25+" />
  <img src="https://img.shields.io/badge/CGO-DISABLED-10B981?style=for-the-badge" alt="CGO Disabled" />
  <img src="https://img.shields.io/badge/Cipher-XChaCha20--Poly1305-06B6D4?style=for-the-badge" alt="XChaCha20-Poly1305" />
  <img src="https://img.shields.io/badge/KDF-Argon2id-6366F1?style=for-the-badge" alt="Argon2id" />
  <img src="https://img.shields.io/badge/Git-SHA--1%20%26%20SHA--256-F59E0B?style=for-the-badge&logo=git&logoColor=white" alt="Git SHA-1 and SHA-256" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-34D399?style=for-the-badge" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>Client-side encrypted Git repositories where the remote sees nothing.</strong><br/>
  Zero plaintext files, zero directory trees, zero commit messages, and zero branch names ever leave your machine.
</p>

<p align="center">
  <a href="#at-a-glance--local-vs-remote">Local vs. Remote</a> •
  <a href="#quick-start--installation">Quick Start</a> •
  <a href="#transparent-git-usage-no-fuse-required">No-FUSE Flow</a> •
  <a href="#architecture-encrypted-object-vault">Architecture</a> •
  <a href="#cryptographic-design">Cryptography</a> •
  <a href="#operations-rekey-verify-recovery--ai-agents">Operations</a> •
  <a href="#benchmarks--performance">Benchmarks</a> •
  <a href="#cli-reference">CLI</a>
</p>

---

## At a Glance — Local vs. Remote

`githidecrypt` wraps your Git objects inside an **opaque single-branch vault** via a native `git-remote-githidecrypt` helper. You and your AI coding agents work with ordinary Git locally, while GitHub/GitLab/Gitea or your bare SSH server sees only encrypted blobs and neutral metadata.

| Repository Artifact | On Your Local Machine | On the Remote Host |
|---|---|---|
| **Filenames & Folders** | Normal tree (`secrets/prod.env`, `src/main.go`) | Encrypted inside `tree` objects under `objects/<2hex>/<62hex>.enc` |
| **File Contents** | Normal plaintext working files | Individually AEAD-encrypted (`XChaCha20-Poly1305`, fresh 24B nonce) |
| **Commit Messages** | Full history (`"Add billing credentials"`) | Synthetic commit messages (`"sync #1"`, `"sync #2"`, …) only |
| **Author & Timestamps** | Your real Git identity and commit dates | `githidecrypt <noreply@githidecrypt.local>` at the real commit timestamp (can be hidden with `commit date null`) |
| **Branches & Tags** | `main`, `feat/billing`, `v1.0`, etc. | Single neutral branch (`main`) + encrypted `refs.enc` manifest |
| **Object Hashes** | Exact Git `sha1` or `sha256` OIDs preserved | Keyed `HMAC-SHA256` opaque IDs (`objects/19/a8...4f.enc`) |
| **Push / Pull Granularity** | Standard `git push` / `git pull` | Incremental 1-object-to-1-encrypted-file transfers (no giant packfile) |

<table>
<tr>
<th width="50%">Local Repository (Plaintext Git)</th>
<th width="50%">Remote Host (Completely Opaque Vault)</th>
</tr>
<tr>
<td>

```text
my-secret-repo/
├── .git/
│   └── githidecrypt/remotes/origin.key  (0600)
├── docs/
│   └── q4/
│       └── acquisition-plan.md
├── secrets/
│   └── prod/
│       └── db.env
└── src/
    └── auth/
        └── v2/
            ├── token.go
            └── middleware.go

Branches: main, feat/billing, v1.0
```

</td>
<td>

```text
opaque-remote.git/  (branch: main ONLY)
├── vault.json      (Argon2id params + key_check)
├── refs.enc        (encrypted branches, tags, HEAD)
└── objects/        (256 flat hash-prefix buckets: 00..ff)
    ├── 19/
    │   ├── a8f3...4f.enc  (encrypted blob or tree)
    │   └── c09d...7b.enc  (many files per bucket)
    ├── 4c/
    │   └── e291...91.enc  (encrypted commit)
    └── ff/
        └── 04ab...12.enc  (no limit on depth/count)
```

</td>
</tr>
</table>

> [!NOTE]
> **`objects/00/` through `objects/ff/` are NOT your folders.** Just like `.git/objects/`, they are 256 fixed 2-hex-digit sharding buckets derived from the first byte of each object's 64-hex `HMAC-SHA256` ID. Your real directories and nested subfolders (`src/auth/v2/`, etc.) are serialized into Git `tree` objects, encrypted like any other object, and distributed evenly across those 256 buckets—so there is no 256-folder limit and arbitrarily deep folder hierarchies remain completely flat and invisible on the remote.

---

## Key Features

| Capability | Details |
|---|---|
| **Zero-Leakage Encrypted Vault** | Encrypts every `blob`, `tree`, `commit`, and `tag` individually plus `refs.enc`, hiding folder structure, commit graphs, authors, and branch names. |
| **100% Transparent Native Git** | Powered by `git-remote-githidecrypt`. Use `git add`, `git commit`, `git push`, `git pull`, `git clone`, and tags with **no FUSE mount required**. |
| **Built for AI Agents & Automation** | Local `0600` key caching in `.git/githidecrypt/` lets coding agents run normal Git commands without passphrase prompts or wrapper scripts. |
| **Pure Go Static Binaries** | Built with `CGO_ENABLED=0`. Cross-compiles cleanly to static Linux (`amd64` / `arm64`) and macOS binaries with zero C library dependencies. |
| **Online Key Rotation (`rekey`)** | Rotate between passphrases and binary key files with progress reporting, including `--purge-history` for compromised-key incident response. |
| **Deep Audit (`verify --full`)** | Parallel worker-pool audit that decrypts every object, recomputes its SHA-1/SHA-256 Git OID, and walks the entire dependency graph from every ref. |
| **Emergency Recovery Keys** | Exportable `GHC1-...` recovery keys wrapped into `vault.json` via XChaCha20-Poly1305 AEAD (`recovery-key create` / `revoke`). |
| **Optional Linux FUSE Workspace** | Keep local files encrypted at rest on disk with `mount` / `umount` (4 KiB chunked AEAD + per-directory `DirIV`), tested for Nobara/CachyOS (`fuse3`). |

---

## Quick Start & Installation

### 1. Install Both Binaries

<img src="https://img.shields.io/badge/Recommended-One--Liner_Install_%E2%80%A2_No_Sudo-10B981?style=for-the-badge&logo=gnubash&logoColor=white" alt="Recommended One-Liner Install" />

> [!TIP]
> **User install (default — `~/.local/bin`, no `sudo`, available from any folder for your user):**
> ```bash
> curl -fsSL https://raw.githubusercontent.com/jonathanhecl/githidecrypt/main/install.sh | sh
> ```
>
> **System-wide install (`/usr/local/bin`, available to all users — uses `sudo` if needed):**
> ```bash
> curl -fsSL https://raw.githubusercontent.com/jonathanhecl/githidecrypt/main/install.sh | sh -s -- --system
> ```
> Builds static pure-Go (`CGO_ENABLED=0`) binaries for both `githidecrypt` and `git-remote-githidecrypt`. Pass `--uninstall` (`| sh -s -- --uninstall`) to remove them.

<details>
<summary><strong>Other installation options (local checkout, Go install, cross-compile)</strong></summary>

```bash
# From a cloned local repository:
./install.sh              # Installs to ~/.local/bin (no sudo)
./install.sh --system     # Installs to /usr/local/bin
./install.sh --uninstall  # Removes both binaries

# Directly via Go (pure Go, zero CGO):
CGO_ENABLED=0 go install ./cmd/githidecrypt ./cmd/git-remote-githidecrypt

# Build locally or cross-compile static Linux binaries (amd64 & arm64):
make build
make build-linux
```

</details>

### 2. Initialize, Commit, Push, and Clone

```bash
# 1. Create and initialize a local encrypted repository
mkdir my-secret-repo && cd my-secret-repo
githidecrypt init git@github.com:your-user/your-opaque-repo.git
# (Automatically detects SHA-256 remotes, or pass --object-format=sha256 explicitly)

# 2. Work with standard Git commands
echo "API_KEY=super-secret" > .env.local
git add .env.local
git commit -m "Add local config"
git push -u origin main

# 3. Clone on another machine (using githidecrypt or native git clone)
githidecrypt clone git@github.com:your-user/your-opaque-repo.git
# or:
git clone githidecrypt::git@github.com:your-user/your-opaque-repo.git
```

> [!NOTE]
> A plain `git clone <url>` without `githidecrypt` downloads the opaque remote vault files (`vault.json`, `refs.enc`, `objects/*.enc`), which cannot be mounted with FUSE. Always use `githidecrypt clone <url>` (or `git clone githidecrypt::<url>`) to decrypt—and if you already ran a plain `git clone` into `./opaque-copy`, you can decrypt it locally without re-downloading via `githidecrypt clone ./opaque-copy ./decrypted-repo`.

---

## Transparent Git Usage (No FUSE Required)

> [!TIP]
> **You do not need FUSE for full client-side encryption.** In the standard workflow, `git-remote-githidecrypt` encrypts all repository data and metadata automatically during `git push` and decrypts on `git pull` / `git fetch`.

```bash
# 1. Initialize encryption and configure the remote
githidecrypt init git@github.com:your-user/your-opaque-repo.git
# (Or inside an existing repo that already has an 'origin' remote: githidecrypt init)

# 2. Use standard Git commands — no FUSE mount required
git add .
git commit -m "secret message"
git push -u origin main
```

What happens automatically under the hood:
- Local `git add` and `git commit` run natively with zero overhead.
- On `git push`, Git spawns `git-remote-githidecrypt`, which reads your local objects via `git cat-file --batch`, encrypts every missing object individually, encrypts `refs.enc`, commits them into a single neutral `sync` commit in a bare shadow cache, and pushes to the remote's `main` branch.
- When you only need local disk encryption on Linux in addition to remote encryption, add the optional [FUSE workspace](#optional-linux-fuse-workspace-mount--umount).

> [!NOTE]
> `githidecrypt init` and `githidecrypt clone` store the original clean URL in `remote.<name>.url` and set `remote.<name>.vcs=githidecrypt`. Git routes that remote through `git-remote-githidecrypt` automatically, while GUI Git clients (such as OpenChamber) still see a standard HTTPS/SSH remote URL. Repositories created by older versions with a `githidecrypt::` URL can be migrated without re-encrypting:
>
> ```bash
> git config remote.origin.url git@github.com:your-user/your-opaque-repo.git
> git config remote.origin.vcs githidecrypt
> ```

> [!IMPORTANT]
> **Local guard hooks keep plaintext repositories safe from GUI clients that bypass `remote.<name>.vcs`.** Some Git GUIs (including OpenChamber) run `git fetch <raw-url>` / `git push <raw-url>` instead of using the configured remote name. Without a guard, a raw fetch would check out the opaque vault branch locally and a raw push could publish plaintext objects. `githidecrypt init`, `clone`, and `unlock` install two repository hooks (only when no user hook already exists):
>
> - `.git/hooks/reference-transaction` — detects when a raw fetch updates a remote-tracking/temporary ref to an encrypted vault commit and transparently re-fetches that ref through `git-remote-githidecrypt`, so local refs stay plaintext.
> - `.git/hooks/pre-push` — refuses direct pushes to a githidecrypt remote URL that would skip encryption, telling you to push via the configured remote name (`git push origin ...`).
>
> To refresh configuration and hooks on an existing encrypted repository, run `githidecrypt init` inside it (no passphrase is needed when the cached local key already unlocks the vault).

```mermaid
sequenceDiagram
    actor User as Developer or AI Agent
    participant Git as Local Git
    participant Helper as git-remote-githidecrypt
    participant Shadow as Local Shadow Repo
    participant Remote as Remote Git Host

    User->>Git: git add . && git commit -m "secret"
    User->>Git: git push -u origin main
    Git->>Helper: push refs/heads/main:refs/heads/main
    Helper->>Shadow: Sync remote vault branch
    Helper->>Git: Stream missing objects (cat-file --batch)
    Helper->>Helper: Encrypt objects & refs.enc (XChaCha20-Poly1305)
    Helper->>Shadow: Write neutral "sync" commit (fast-import)
    Helper->>Remote: git push neutral branch (main)
    Remote-->>Helper: ok
    Helper-->>Git: ok refs/heads/main
    Git-->>User: Everything pushed (remote sees nothing)
```

---

## Architecture (Encrypted Object Vault)

Instead of exposing plaintext directory trees or commit history graphs, `githidecrypt` encapsulates the entire repository inside an **Encrypted Object Vault** stored on a single neutral remote branch (`main` by default).

```mermaid
flowchart LR
    subgraph Local["Local Workstation (Plaintext Git)"]
        WT["Working Tree and .git Objects"]
        KeyCache[".git/githidecrypt/remotes/*.key (0600)"]
        Shadow[".git/githidecrypt/shadow/*.git"]
        Helper["git-remote-githidecrypt (Pure Go)"]
        WT -->|"git push / fetch"| Helper
        KeyCache -->|"HKDF Subkeys"| Helper
        Helper <-->|"fast-import / cat-file"| Shadow
    end

    subgraph Remote["Remote Host (Opaque Single Branch)"]
        VaultJSON["vault.json (Argon2id + key_check)"]
        RefsEnc["refs.enc (branches, tags, HEAD)"]
        ObjDir["objects/xx/yyyy...enc (1 object = 1 file)"]
    end

    Shadow -->|"Neutral 'sync' commits only"| VaultJSON
    Shadow -->|"Encrypted manifest"| RefsEnc
    Shadow -->|"Incremental object files"| ObjDir
```

### Remote Vault Layout

| File / Path | Format | Contents |
|---|---|---|
| `vault.json` | Plaintext JSON | Version, cipher (`xchacha20-poly1305`), Argon2id `salt` & cost params, encrypted `key_check`, and optional `recovery_slot`. |
| `refs.enc` | GHC1 AEAD Envelope | Encrypted JSON storing `object_format` (`sha1`/`sha256`), `head`, and every branch/tag OID map. |
| `objects/<2hex>/<62hex>.enc` | GHC1 AEAD Envelope | One file per Git object (`blob`, `tree`, `commit`, `tag`), addressed by `HMAC-SHA256(ObjectIDKey, oid)`. |

> [!IMPORTANT]
> Because every object is stored individually under `objects/<2hex>/<62hex>.enc` rather than a single monolithic packfile, pushes and pulls are **incremental** while revealing zero filenames, commit messages, or branch topology.

---

## Cryptographic Design

Every secret subkey is derived from a single 32-byte master key with strict HKDF domain separation, and every ciphertext is bound with Associated Authenticated Data (AAD) to defeat tampering or object-swapping attacks.

```mermaid
flowchart TD
    Secret["Passphrase, Key File, or Combined 2FA (CombineSecrets)"] -->|"Argon2id (salt 32B, t=3, m=64MiB, p=4)"| MK["32-byte Master Key"]
    RK["Optional Recovery Key (GHC1-...)"] -->|"Wrap / Unwrap (AAD = salt)"| MK
    MK -->|"HKDF-SHA256"| K1["KeyCheckKey (vault verification)"]
    MK -->|"HKDF-SHA256"| K2["ObjectEncKey (objects/ AEAD)"]
    MK -->|"HKDF-SHA256"| K3["ObjectIDKey (HMAC-SHA256 paths)"]
    MK -->|"HKDF-SHA256"| K4["RefsEncKey (refs.enc AEAD)"]
    MK -->|"HKDF-SHA256"| K5["FUSE Keys (File, Name, NameNonce)"]
```

| Purpose | Primitive / Construction | Technical Parameters |
|---|---|---|
| **Combined 2FA Secret** | **SHA-256** (`CombineSecrets`) | Domain-separated `"githidecrypt/v1/combined-secret\x00" \|\| SHA-256(password) \|\| SHA-256(keyFile)` when both factors are provided |
| **Master Key Derivation** | **Argon2id** | 32-byte CSPRNG salt, `time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32` |
| **Subkey Expansion** | **HKDF-SHA256** | Domain-separated 32-byte keys (`keycheck`, `object-enc`, `object-id`, `refs-enc`, FUSE keys) |
| **Authenticated Encryption** | **XChaCha20-Poly1305** | Fresh 24-byte CSPRNG nonce per encryption, `"GHC\x01"` framed envelope (+44 bytes overhead) |
| **Opaque Object Naming** | **HMAC-SHA256** | `HMAC(ObjectIDKey, lowercase(oid))` mapped to `objects/<2hex>/<62hex>.enc` |
| **Anti-Swap Binding** | **AEAD Associated Data** | Object AAD = `githidecrypt:v1:obj:<opaqueID>`; refs AAD = `githidecrypt:v1:refs` |
| **Recovery Key Slot** | **XChaCha20-Poly1305** | 32-byte CSPRNG key (`GHC1-...` Base32) wrapping Master Key with `salt` AAD |
| **FUSE Layer (Optional)** | **4 KiB Chunked AEAD + DirIV** | Per-file 16-byte random `fileID` bound to block index AAD; synthetic-IV filenames + longname sidecars |

---

## Initialization Modes

`githidecrypt init` supports five ways to supply the root secret (single-factor or two-factor combined):

| Mode | Flag | Best For | Behavior |
|---|---|---|---|
| **Interactive Passphrase** | *(default)* or `--password` | Everyday developers | Prompts twice via `/dev/tty` (min 12 chars, strength-checked, see [Passphrase Policy](#passphrase-strength-policy)); never touches stdin or shell history. |
| **Passphrase File** | `--password-file <path>` | Scripts & reproducible setups | Reads passphrase from file (strips one trailing `\n` or `\r\n`); strength-checked when creating a new vault. |
| **Binary Key File** | `--key-file <path>` | Maximum entropy & CI/CD | Reads 32+ raw CSPRNG bytes generated via `githidecrypt keygen` (`0600`). |
| **Key File + Interactive Passphrase (2FA)** | `--key-file <path> --password` | High-security interactive | Prompts passphrase via `/dev/tty` at runtime and combines both factors (`CombineSecrets`) before Argon2id. |
| **Key File + Passphrase File (2FA)** | `--key-file <path> --password-file <path>` | High-security automation | Combines key file + passphrase file (`CombineSecrets`) before Argon2id. |

```bash
# 1. Interactive passphrase (minimum 12 characters + strength policy, confirmed via /dev/tty)
githidecrypt init git@github.com:user/vault.git

# 2. Passphrase from file
githidecrypt init --password-file ~/.secrets/repo.pass git@github.com:user/vault.git

# 3. Random 32-byte binary key file
githidecrypt keygen --out ~/.secrets/repo.key
githidecrypt init --key-file ~/.secrets/repo.key git@github.com:user/vault.git

# 4. Two-factor: key file + interactive passphrase (prompted at runtime, never in shell history)
githidecrypt init --key-file ~/.secrets/repo.key --password git@github.com:user/vault.git

# 5. Two-factor: key file + passphrase file
githidecrypt init --key-file ~/.secrets/repo.key --password-file ~/.secrets/repo.pass git@github.com:user/vault.git
```

> [!NOTE]
> `--password` takes **no value** on the command line so typed passwords are never recorded in terminal history—it always prompts via `/dev/tty`. `--password` and `--password-file` are mutually exclusive, while `--key-file` can be combined with either one. Interactive prompts open `/dev/tty` directly so Git's remote-helper stdin protocol stream is never disturbed.

### Passphrase Strength Policy

When a **new** passphrase is chosen (`init`, `rekey`, `mount --init` — interactive or via file), `githidecrypt` refuses weak secrets with a `weak passphrase` error. The policy is checked only when creating or rotating a secret; existing vaults created with older passphrases can still be unlocked, cloned, and verified.

A new passphrase is accepted when it:

- Has at least **12 characters** (the hard length floor).
- Is not a commonly used password/wordlist entry (normalized, including leet substitutions and trailing digits, e.g. `P@ssw0rd!2024`).
- Uses at least **5 distinct characters** and is not a repetition of a shorter block (`abcabcabcabc`).
- Has an estimated entropy of at least **70 bits** after penalties for repeated characters and alphabetic/digit/keyboard sequences (`abcdef`, `123456`, `qwerty`).

In practice: use a long passphrase of **16+ characters** (multiple unrelated words are excellent), or a 12+ character password that mixes upper/lowercase, digits, and symbols without dictionary words or sequences. Passphrase files are validated with the same policy on creation, and binary key-file secrets (single-factor or 2FA) are not subject to passphrase rules.

### Overwriting an Existing Remote (`init --force`) & SHA-256 Remotes

- **Overwriting an existing remote vault or plain branch**: By default, `githidecrypt init` refuses if the remote already has a vault or plain Git commits. Pass `--force` to overwrite the remote branch with a fresh orphan encrypted vault (`vault.json` + empty `refs.enc`) using your new key and local object format, then `git push -u origin main`:
  ```bash
  githidecrypt init --force --key-file ~/.secrets/new.key --password git@github.com:user/vault.git
  git push -u origin main
  ```
- **SHA-256 remotes (e.g. GitHub SHA-256 repositories)**: `githidecrypt init` automatically probes the remote and selects `--object-format=sha256` when creating a new local repository (or you can pass `--object-format=sha1|sha256` explicitly). Note that `format: sha1|sha256` in `init`/`clone`/`status` refers only to Git's internal object hash format—encryption always uses XChaCha20-Poly1305, Argon2id, HKDF-SHA256, and HMAC-SHA256.

### Remote Commit Metadata (`commit text` / `commit date`)

You can customize the opaque commit message and timestamp written to the remote at any time (even on an already-initialized repository):

```bash
githidecrypt commit text "sync"          # Fixed message ("sync") without counter
githidecrypt commit text "sync" inc      # Incremental message ("sync #1", "sync #2", ...) [default]
githidecrypt commit date real            # Current UTC timestamp [default]
githidecrypt commit date null            # Epoch 0 timestamp ("0 +0000")
githidecrypt commit date related         # Current UTC date truncated to 00:00:00 UTC (day-level)
githidecrypt commit                      # Show current settings
```

---

## Complete End-to-End Walkthrough

### Step 1 — Machine A: Create & Push an Encrypted Repository

```bash
# Prepare a bare remote (or an empty GitHub/GitLab repository)
git init --bare /tmp/opaque-remote.git

# Initialize local project with a generated binary key
mkdir project-alpha && cd project-alpha
githidecrypt keygen --out /tmp/alpha.key
githidecrypt init --key-file /tmp/alpha.key /tmp/opaque-remote.git

# Work with normal Git commands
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

<details>
<summary><strong>Inspect what the remote repository actually sees (click to expand)</strong></summary>

```bash
git -C /tmp/opaque-remote.git show-ref
# <oid> refs/heads/main   (only ONE neutral branch — feat/billing is hidden!)

git -C /tmp/opaque-remote.git log --format="%an <%ae> | %at | %s" main
# githidecrypt <noreply@githidecrypt.local> | 0 | sync #1

git -C /tmp/opaque-remote.git ls-tree -r --name-only main
# objects/19/a8...4f.enc
# objects/4c/e2...91.enc
# ...
# refs.enc
# vault.json
```

</details>

### Step 2 — Machine B: Clone, Push Back, and Verify

```bash
# Clone using the same key file (or passphrase / recovery key)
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
githidecrypt verify --full     # Parallel decrypt + OID hash + graph audit
```

---

## Operations: Rekey, Verify, Recovery & AI Agents

### Key Rotation (`rekey`)

Rotate passphrases or binary key files at any time. `githidecrypt rekey` decrypts and OID-verifies every object in parallel, generates a fresh Argon2id salt and master key, streams re-encrypted objects with brand-new opaque paths and nonces directly into `git fast-import`, and updates your local cached key.

| Rotation Mode | Command | Remote Git History | Use Case |
|---|---|---|---|
| **Standard (Fast-Forward)** | `githidecrypt rekey` | Keeps prior encrypted commits | Routine key hygiene or switching passphrase ↔ keyfile |
| **Compromise Response** | `githidecrypt rekey --purge-history` | Force-pushes a single orphan commit | Leaked passphrase/keyfile; follow with `git gc --prune=now` on bare remotes |

```bash
# Interactive passphrase rotation
githidecrypt rekey

# Rotate from passphrase to a new 32-byte key file
githidecrypt keygen --out ~/.secrets/new.key
githidecrypt rekey --new-key-file ~/.secrets/new.key

# Incident response: purge old encrypted vault history
githidecrypt rekey --new-key-file ~/.secrets/fresh.key --purge-history

# On other authorized machines, refresh the local key cache:
githidecrypt unlock --key-file ~/.secrets/new.key
```

### Vault Integrity Verification (`verify`)

| Mode | Command | What It Checks |
|---|---|---|
| **Quick Check** | `githidecrypt verify` | Validates `vault.json`, decrypts `refs.enc`, and verifies every branch/tag tip object exists on the remote. |
| **Full Audit** | `githidecrypt verify --full` | Runs a parallel worker pool to AEAD-decrypt every object under `objects/`, recompute its SHA-1/SHA-256 Git OID, and walk the entire dependency graph from every ref. |

### Emergency Recovery Keys (`recovery-key`)

Generate an exportable recovery key (`GHC1-...`) wrapped into `vault.json` so you can still unlock, clone, or rotate keys if a passphrase is forgotten:

```bash
# Create and save a recovery key (or omit --out to print to stdout)
githidecrypt recovery-key create --out ~/.secrets/vault-recovery.key

# Unlock, clone, or rotate keys using the recovery key
githidecrypt unlock --recovery-key-file ~/.secrets/vault-recovery.key
githidecrypt clone --recovery-key-file ~/.secrets/vault-recovery.key git@github.com:user/vault.git
githidecrypt rekey --recovery-key-file ~/.secrets/vault-recovery.key --new-password-file ~/.secrets/new.pass

# Revoke an active recovery key
githidecrypt recovery-key revoke
```

> [!WARNING]
> Running `githidecrypt rekey` automatically invalidates any previous recovery key. Re-run `githidecrypt recovery-key create` after rotation if you want a new recovery backup.

### AI Agent Transparency & Key Locking (`lock` / `unlock`)

Once `init`, `clone`, or `unlock` succeeds, the derived master key is cached locally with `0600` permissions in `.git/githidecrypt/remotes/<remote>.key`. AI coding agents and standard Git tooling can run `git status`, `git add`, `git commit`, `git push`, and `git pull` with zero prompts.

```bash
githidecrypt lock              # Zero-overwrites and deletes the cached local key
githidecrypt status            # Shows remote URL, object format, and KeyStatus: locked
githidecrypt unlock            # Re-verifies secret against vault.json and caches key
```

---

## Optional Linux FUSE Workspace (`mount` / `umount`)

Need **local files at rest** encrypted on your workstation disk too? On Linux (tested target: Nobara / CachyOS with `fuse3`), `githidecrypt` includes an optional pure-Go FUSE workspace layer:

- Files inside `<cipher-dir>` use deterministic synthetic-IV encrypted names (`DirIV` + sidecars for long names) and 4 KiB chunked XChaCha20-Poly1305 contents with per-file `fileID` AAD binding.
- While mounted at `<mountpoint>`, your editor, terminal, and `git` see normal plaintext files; pushing still encrypts every Git object for the remote.

```bash
# Initialize and mount an encrypted local workspace (Linux)
githidecrypt mount --init --password-file ~/.secrets/ws.pass ~/vault-cipher ~/workspace
# Or with two-factor key file + interactive passphrase (prompted at runtime):
githidecrypt mount --init --key-file ~/.secrets/ws.key --password ~/vault-cipher ~/workspace
# Or with two-factor key file + passphrase file:
githidecrypt mount --init --key-file ~/.secrets/ws.key --password-file ~/.secrets/ws.pass ~/vault-cipher ~/workspace

# Work inside ~/workspace normally (encrypted on local disk AND encrypted on remote)
cd ~/workspace
githidecrypt init --key-file ~/.secrets/repo.key git@github.com:user/opaque-repo.git
echo "local-secret" > secret.txt
git add secret.txt && git commit -m "Encrypted locally and remotely"
git push -u origin main

# Unmount when done
cd ~
githidecrypt umount ~/workspace
```

> [!NOTE]
> On non-Linux hosts (such as macOS), `githidecrypt mount` reports that FUSE mounting requires Linux `/dev/fuse`. All `git-remote-githidecrypt` features (`init`, `clone`, `git add/commit/push/pull`, `rekey`, `verify`, `recovery-key`, `lock`, `unlock`) work natively on both Linux and macOS without FUSE.

---

## Benchmarks & Performance

Measured with `make bench` (`go test -run=^$ -bench=. -benchmem ./internal/crypto/...`) on `darwin/arm64` (Apple M5):

| Operation | Payload Size | Throughput | Allocations |
|---|---:|---:|---:|
| **Seal** (`XChaCha20-Poly1305`) | `1 KB` | `411.47 MB/s` | `3 allocs/op` |
| **Seal** (`XChaCha20-Poly1305`) | `100 KB` | `684.30 MB/s` | `3 allocs/op` |
| **Seal** (`XChaCha20-Poly1305`) | `1 MB` | `685.96 MB/s` | `3 allocs/op` |
| **Seal** (`XChaCha20-Poly1305`) | `10 MB` | `690.35 MB/s` | `3 allocs/op` |
| **Open** (`XChaCha20-Poly1305`) | `1 KB` | `488.10 MB/s` | `2 allocs/op` |
| **Open** (`XChaCha20-Poly1305`) | `100 KB` | `684.58 MB/s` | `2 allocs/op` |
| **Open** (`XChaCha20-Poly1305`) | `1 MB` | `686.86 MB/s` | `2 allocs/op` |
| **Open** (`XChaCha20-Poly1305`) | `10 MB` | `683.33 MB/s` | `2 allocs/op` |

For large vaults, `verify --full` and `rekey` stream objects out of a single `git cat-file --batch` pipe into a bounded parallel worker pool (`GOMAXPROCS` capped at 16), and `rekey` streams newly encrypted objects directly into `git fast-import` with `O(workers)` memory footprint.

---

## How `githidecrypt` Compares

| Feature | `githidecrypt` | `git-crypt` | `git-remote-gcrypt` |
|---|---|---|---|
| **Encrypts file contents** | ✅ XChaCha20-Poly1305 | ✅ AES-256-CTR/GCM | ✅ GPG / symmetric |
| **Encrypts filenames & folder trees** | ✅ Completely hidden | ❌ Visible in repo tree | ✅ Hidden |
| **Encrypts commits, authors & branches** | ✅ Neutral `sync` wrapper | ❌ Completely visible | ✅ Hidden |
| **1 object = 1 individual encrypted file** | ✅ `objects/<2hex>/<62hex>.enc` | ⚠️ Repo file tree | ❌ Monolithic packfile |
| **Transparent `git add/commit/push/pull`** | ✅ Native remote helper | ✅ Filter-based | ✅ Remote helper |
| **Pure Go / Zero CGO** | ✅ Single static binaries | ❌ C++ + OpenSSL | ❌ Shell + GPG |
| **Built-in `rekey` + Recovery Keys** | ✅ Native CLI support | ⚠️ Manual GPG rekey | ⚠️ Key rotation via full push |

---

## CLI Reference

### Commands

| Category | Command | Purpose |
|---|---|---|
| **Repository** | `githidecrypt init [--remote origin] [--branch main] [--object-format sha1\|sha256] [--key-file <path>] [--password \| --password-file <path>] [--force] [url]` | Configure remote transport and local encryption key (`--force` overwrites an existing remote vault/branch; auto-detects SHA-1/SHA-256) |
| **Repository** | `githidecrypt clone [--branch main] [--key-file <path>] [--password \| --password-file <path>] [--recovery-key-file <path>] <url> [dir]` | Verify key, clone vault, and checkout default branch |
| **Repository** | `githidecrypt status [--remote origin]` | Display remote config, object format, commit metadata, key status, and helper path |
| **Repository** | `githidecrypt commit [text "<msg>" [inc] \| date <real\|null\|related> \| show] [--remote origin]` | Configure or show remote shadow commit message and timestamp mode |
| **Repository** | `githidecrypt verify [--remote origin] [--full] [--key-file <path>] [--password \| --password-file <path>] [--recovery-key-file <path>]` | Verify `vault.json` & `refs.enc` (`--full` audits all objects + graph) |
| **Repository** | `githidecrypt rekey [--remote origin] [--key-file <path>] [--password \| --password-file <path>] [--recovery-key-file <path>] [--new-key-file <path>] [--new-password \| --new-password-file <path>] [--purge-history]` | Rotate master key and re-encrypt every vault object and ref |
| **Keys** | `githidecrypt keygen --out <path> [--force]` | Generate a 32-byte random binary key file (`0600`) |
| **Keys** | `githidecrypt unlock [--remote origin] [--key-file <path>] [--password \| --password-file <path>] [--recovery-key-file <path>]` | Verify secret against remote `vault.json` and cache key locally |
| **Keys** | `githidecrypt lock [--remote origin]` | Zero-overwrite and remove cached local key |
| **Keys** | `githidecrypt recovery-key <create\|revoke> [--remote origin] [--out <path>] [--key-file <path>] [--password \| --password-file <path>]` | Create or revoke an exportable `GHC1-...` recovery key |
| **FUSE (Linux)** | `githidecrypt mount [--init] [--foreground] [--allow-other] [--key-file <path>] [--password \| --password-file <path>] <cipher-dir> <mountpoint>` | Mount encrypted local workspace over Linux FUSE |
| **FUSE (Linux)** | `githidecrypt umount <mountpoint>` | Unmount FUSE workspace |
| **Info** | `githidecrypt version` (`-v`, `--version`) | Print CalVer build-date version and build timestamp (`YYYY.MM.DD-HHMMSS+<rev>`) |

### Environment Variables (Automation & CI)

Combine `GITHIDECRYPT_KEY_FILE` with `GITHIDECRYPT_PASSWORD_FILE`, `GITHIDECRYPT_PASSPHRASE`, or `GITHIDECRYPT_ASK_PASSWORD=1` to unlock two-factor vaults during native Git operations (`git clone`, `git push`, `git pull`).

| Variable | Effect |
|---|---|
| `GITHIDECRYPT_KEY_FILE` | Path to 32+ byte binary key file |
| `GITHIDECRYPT_PASSWORD_FILE` | Path to passphrase file |
| `GITHIDECRYPT_PASSPHRASE` | Passphrase string directly |
| `GITHIDECRYPT_ASK_PASSWORD` | Set to `1`/`true`/`yes` to prompt interactively via `/dev/tty` (useful with `GITHIDECRYPT_KEY_FILE`) |
| `GITHIDECRYPT_RECOVERY_KEY_FILE` | Path to formatted `GHC1-...` recovery key file |
| `GITHIDECRYPT_RECOVERY_KEY` | Formatted `GHC1-...` recovery key string directly |

---

## Security, Development & License

See [SECURITY.md](SECURITY.md) for the complete threat model, cryptographic guarantees, observable metadata disclosure, and key-rotation runbook.

```bash
make build         # Build native binaries (CGO_ENABLED=0)
make build-linux   # Cross-compile static Linux binaries (amd64 & arm64)
make test          # Run full test suite with -race
make bench         # Run Seal/Open crypto throughput benchmarks
make vet           # Run go vet across all packages
```

[MIT License](LICENSE) — Copyright (c) 2026 Jonathan Hecl
