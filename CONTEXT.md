# Syptic — Domain Glossary

A local secrets (env) manager CLI tool. Encrypts and manages API keys, detects and syncs env files across projects.

## Core Concepts

### Vault

The system-wide encrypted store. Holds all secrets. The **source of truth** — changes propagate outward to projects.

### Profile

A value namespace within the vault (e.g. `work`, `personal`). Allows the same key to hold different values in different contexts. A tool-wide default profile is user-configurable; individual projects can override it. Value syncing across profiles is a planned feature (share the same value between two profiles).

### Secret

A single key-value pair stored encrypted in the vault. Uniquely identified by **(Key + Profile + Project + Environment)** — the same key can hold different values across different environments of the same project (e.g. `DATABASE_URL` in `.env.development` vs `.env.production`). Metadata: key (required), value (required), profile (required), project (required), environment (required), created/updated timestamps, and source (manual vs detected). Values are plaintext in memory and encrypted only at rest (whole-file encryption).

### Project

A directory on disk (typically a git repo) tracked by Syptic. Contains one or more env files. A project is associated with a profile (default or explicit).

### Environment

A named collection of secrets scoped to a single project, represented by a `.env`-style file (e.g. `.env`, `.env.development`, `.env.local`). Each environment is independent — Project A's "development" is completely separate from Project B's "development." Environments live within a project and are part of a Secret's identity.

### Sync

One-directional: vault → env files. The vault is the source of truth. If an env file drifts, the tool warns and offers to overwrite with vault values. When a conflict is found during detection, the tool shows a diff view (similar to a git merge conflict) for the user to resolve. Single-machine only — no cross-machine transport.

### Drop-in

A non-destructive write operation: takes all secrets in the vault that match the project's active profile and fills them into the project's `.env` file, but only for keys that are currently empty or missing. Keys that already have a value are left untouched, with a warning shown for each skipped key. A `--force` flag overrides this behavior and overwrites all keys with vault values.

### Detection

Scanning a project's `.env`-family files for `KEY=VALUE` pairs. Detected secrets are pulled into the vault. Narrow scope: only `.env` files (broader scanning is deferred).

### Template

A system-wide scaffold of key *names* (no values) — e.g. a "Laravel" template lists `DB_HOST`, `REDIS_URL`, `APP_KEY`. When applied to a project, the tool generates a `.env` skeleton and auto-fills any keys whose values already exist in the vault for the active profile. Sources: imported from `awesome-env` repo (fetched live on demand), or user-defined.

## Open Questions

- **Key masking in CLI output:** Visual hiding of values — toggle? Default-masked with reveal? Undecided.

## Design Decisions

- Vault is always the source of truth. Two-way sync is explicitly avoided.
- Vault encryption is whole-file envelope encryption: the vault serializes all secrets and encrypts the entire body with AES-256-GCM under a random 32-byte master key. The master key is wrapped by an Argon2id-derived KEK from the user's passphrase. Values are plaintext in memory and encrypted only at rest on disk.
- Vault path is `$XDG_DATA_HOME/syptic/vault` (default `~/.local/share/syptic/vault`). Directory permissions are owner read/write/enter only (`rwx------`, 0700); vault file permissions are owner read/write only (`rw-------`, 0600). Settings later go in `$XDG_CONFIG_HOME`.
- Envelope format v1 is a versioned JSON document with plaintext KDF salt/params, wrapped master key, and encrypted body. Version and KDF fields are bound as AES-GCM AAD when wrapping the master key. Stored KDF params are validated and capped on load.
- Argon2id defaults: 32 MiB memory, time 3, threads 2; stored per-vault in header and tunable. Changing passphrase re-wraps master key only; body untouched.
- Passphrases require at least 8 characters; init prompts twice, unlock prompts once, hidden input via `golang.org/x/term`; no env var or CLI flag in v0. An embedded top-10k common-password list is checked case-insensitively on init and passphrase change only (never unlock). No plaintext keyfile beside the vault.
- Unlock UX v0 prompts per command/TUI session. Long-term: an agent daemon holds the master key in RAM over a local unix socket, prompts once per TTL (e.g. 15m), and `syptic lock` clears it. Same-uid processes can query while unlocked (same trust model as ssh-agent).
- Threat model: protects stolen disk, backups, other local users, and accidental repo/dotfiles leaks. Does not protect against same-user malware or root (while the agent is unlocked, same-uid processes can query it).
- Top-level structure is command dispatch: parse args → one of three operations (`detect`/`add`, `sync`, `drop-in`), each decomposed separately. Shared primitives (read env files, load/save vault, encrypt/decrypt) are used by multiple operations.
- Low-level body crypto takes the 32-byte master key as an opaque `[32]byte`; the envelope layer handles passphrase → Argon2id KEK → wrapped master key.
- Serialization is JSON via `encoding/json` — the vault serializes `[]Secret` to JSON bytes before encrypting.
- Error handling for v0.0.1 uses sentinel errors (`ErrDecrypt`, `ErrCorrupt`, `ErrVaultExists`, `ErrWeakPassphrase`) with `%w` wrapping.
- Secret uniqueness is (Key + Profile + Project + Environment). This allows `DATABASE_URL` to hold different values in `.env.development` vs `.env.production` within the same project without requiring the user to rename their env vars.
- Project registration is explicit (`syptic project add`) with a convenience auto-detect when invoked from within a project directory. (`syptic launch`) type of idea.
- Detection is scoped to `.env`-family files only. Broader secret scanning (entire repo, config files) is deferred.
- Templates are system-wide, reusable across projects.
- Profiles have a tool-wide user-configurable default, overridable per-project.
- The tool is TUI-first (think `lazygit` style). CLI subcommands exist for scripting and user preference.
- The tool stores per-project metadata (profile assignment, tracked env files). If a project directory is deleted from disk, Syptic marks it as "missing" rather than silently dropping it — the user must explicitly remove it. (decision may change to dropping silently)
- Init and profile creation are implicit/defaulted where possible — if no profile exists, a default is shipped.
