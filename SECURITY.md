# Security Policy & Threat Model

`githidecrypt` is designed so that untrusted Git remotes (GitHub, GitLab, Gitea, self-hosted SSH/bare repositories, or cloud storage mirrors) receive **zero plaintext repository data or Git metadata**.

---

## 1. Threat Model

### Protected Against an Untrusted Remote

The remote repository stores a single neutral branch (`main` by default) with synthetic commits (`githidecrypt <noreply@githidecrypt.local>`, current UTC timestamp by default, message `sync #1`, `sync #2`, …). An attacker or provider with full read access to the remote cannot read:

- File contents, file names, or directory structure
- Commit messages, author/committer names, emails, or original commit timestamps (remote commit timestamps default to the push time; use `githidecrypt commit date null` to hide them)
- Branch names, tag names, or commit DAG topology

### Observable by the Remote (Out of Scope)

- Approximate sizes of individual Git objects (+44 bytes for `"GHC\x01"` framing, 24-byte nonce, and 16-byte Poly1305 tag) and total repository size
- Total count of encrypted objects under `objects/`
- Network push timing and IP/SSH identity used to push to the remote host

### Local Workstation Assumptions

- Without the optional Linux FUSE workspace (`githidecrypt mount`), your local working tree and `.git/` remain plaintext for native Git performance and AI agent transparency.
- Interactive `--password` and `--new-password` flags accept **no** command-line value: typed passphrases are always read directly from `/dev/tty` at runtime so they are never recorded in shell history.
- When unlocked, the derived 32-byte master key is cached locally in `.git/githidecrypt/remotes/<remote>.key` with `0600` permissions. Run `githidecrypt lock` on shared machines to overwrite and remove it.
- Anyone with read/write access to your local machine while unlocked—or with both your passphrase/key-file and the remote—can access the vault.
- `githidecrypt init`, `clone`, and `unlock` install repository-local guard hooks (`.git/hooks/reference-transaction` and `.git/hooks/pre-push`) when no user hook exists. The ref guard repairs remote-tracking/temporary refs that a GUI client updated directly to an encrypted vault commit, and the push guard blocks pushes sent straight to a githidecrypt remote URL that would bypass encryption. Hooks are local code in the repository; review them if you inspect untrusted checkouts.

---

## 2. Cryptographic Design

| Layer | Primitive | Purpose |
|---|---|---|
| Combined 2FA Secret | **SHA-256** (`"githidecrypt/v1/combined-secret\x00" \|\| SHA-256(password) \|\| SHA-256(keyFile)`) | Domain-separated combination when both a binary key file and a passphrase are used together |
| KDF | **Argon2id** (`salt=32B`, `t=3`, `m=64 MiB`, `p=4`) | Derives 32-byte master key from passphrase, binary key file, or combined 2FA secret |
| Key Expansion | **HKDF-SHA256** | Domain-separated 32-byte subkeys (`keycheck`, `object-enc`, `object-id`, `refs-enc`, FUSE keys) |
| AEAD | **XChaCha20-Poly1305** (24-byte CSPRNG nonce) | Authenticated encryption for every Git object, `refs.enc`, and `key_check` |
| Object Addressing | **HMAC-SHA256** (`ObjectIDKey`, `oid`) | Maps Git OIDs to opaque paths `objects/<2hex>/<62hex>.enc` without leaking hashes |
| Anti-Swap Binding | AEAD Associated Data (`githidecrypt:v1:obj:<opaqueID>`) | Prevents an attacker from swapping encrypted object files on the remote |
| Recovery Key | 32-byte CSPRNG (`GHC1-...`) + XChaCha20-Poly1305 wrap | Wraps the master key in `vault.json` bound to `salt` via AAD |

---

### Passphrase Policy (Weak-Secret Mitigation)

Because an adversary who exfiltrates the encrypted remote can attack the Argon2id output offline at their own pace, the passphrase is the primary practical weak point. `githidecrypt` therefore enforces a passphrase policy whenever a **new** secret is chosen (`init`, `rekey`, `mount --init`, whether interactive or from a password file / environment):

- Minimum length 12 characters.
- Rejection of common/breached password base words after normalization (symbols stripped, leet substitutions folded, trailing digits removed).
- Rejection of passphrases with fewer than 5 distinct characters or exact repetition of a shorter block.
- Minimum estimated entropy of **70 bits**, with penalties for repeated-character runs, alphabetic/digit sequences, and keyboard walks.

The policy is **not** applied when unlocking, cloning, or verifying an existing vault, so older vaults remain accessible. Binary key files bypass the policy (they are 32 CSPRNG bytes); when combined with a passphrase (2FA), the passphrase component is still validated at creation time.

---

## 3. Key Rotation Runbook (`githidecrypt rekey`)

### Routine Rotation (Passphrase Change or Key Hygiene)

```bash
# Interactive prompt for new passphrase
githidecrypt rekey

# Or rotate to a newly generated 32-byte binary key file
githidecrypt keygen --out ~/.secrets/new-vault.key
githidecrypt rekey --new-key-file ~/.secrets/new-vault.key
```

What `rekey` does:
1. Syncs the remote vault and authenticates with your current key.
2. Decrypts and OID-verifies every object under `objects/`.
3. Generates a fresh 32-byte Argon2id salt and new master key.
4. Re-encrypts every object (with brand-new opaque paths, nonces, and AAD), `refs.enc`, and `vault.json`.
5. Pushes the rotated vault and updates your local `.git/githidecrypt/remotes/<remote>.key`.

### Compromised Key Rotation (`--purge-history`)

If an old passphrase, `.key` file, or recovery key was leaked, standard fast-forward commits still leave the previous encrypted `vault.json` and `objects/` reachable in the remote vault's Git commit history. Use `--purge-history` to force-push a single orphan commit containing **only** the newly encrypted vault:

```bash
githidecrypt rekey --new-key-file ~/.secrets/fresh.key --purge-history
```

After running `--purge-history`:
1. If you control the bare remote host, prune unreachable old objects: `git -C /path/to/remote.git gc --prune=now`.
2. Any previous `recovery-key` is automatically invalidated by `rekey`. Issue a new one only if needed (`githidecrypt recovery-key create`).
3. Every other authorized machine must refresh its local cached key:

   ```bash
   githidecrypt unlock --key-file ~/.secrets/fresh.key
   ```

---

## 4. Integrity Auditing

- **Quick check** (`githidecrypt verify`): Verifies `vault.json`, decrypts `refs.enc`, and confirms each ref's tip object exists on the remote.
- **Full audit** (`githidecrypt verify --full`): Decrypts and AEAD-authenticates every encrypted object in `objects/`, recomputes each object's SHA-1/SHA-256 Git OID to verify its opaque path, and walks the entire dependency graph from every branch and tag.

Run `githidecrypt verify --full` periodically and immediately after any key rotation or suspected tampering.
