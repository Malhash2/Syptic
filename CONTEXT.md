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

- **Key derivation:** How is the 32-byte vault key derived/stored? (Password + KDF? OS keychain? Keyfile?) Needs research.
- **Vault location on disk:** Default path vs. configurable. Security implications.
- **Key masking in CLI output:** Visual hiding of values — toggle? Default-masked with reveal? Undecided.

## Design Decisions

- Vault is always the source of truth. Two-way sync is explicitly avoided.
- Vault encryption is whole-file: the vault serializes all secrets and encrypts the entire blob with AES-256-GCM. Values are plaintext in memory and encrypted only at rest on disk.
- Top-level structure is command dispatch: parse args → one of three operations (`detect`/`add`, `sync`, `drop-in`), each decomposed separately. Shared primitives (read env files, load/save vault, encrypt/decrypt) are used by multiple operations.
- The vault is built first. The 32-byte key is passed in as an opaque blob, so key derivation (an open question) can be decided later without touching vault logic.
- Serialization is JSON via serde + serde_json — the vault serializes `Vec<Secret>` to JSON bytes before encrypting.
- Error handling for v0.0.1 is `Box<dyn std::error::Error>` (provisional). A custom `VaultError` enum is the eventual refinement.
- Secret uniqueness is (Key + Profile + Project + Environment). This allows `DATABASE_URL` to hold different values in `.env.development` vs `.env.production` within the same project without requiring the user to rename their env vars.
- Project registration is explicit (`syptic project add`) with a convenience auto-detect when invoked from within a project directory.
- Detection is scoped to `.env`-family files only. Broader secret scanning (entire repo, config files) is deferred.
- Templates are system-wide, reusable across projects.
- Profiles have a tool-wide user-configurable default, overridable per-project.
- The tool is TUI-first (think `lazygit` style). CLI subcommands exist for scripting and user preference.
- The tool stores per-project metadata (profile assignment, tracked env files). If a project directory is deleted from disk, Syptic marks it as "missing" rather than silently dropping it — the user must explicitly remove it.
- Init and profile creation are implicit/defaulted where possible — if no profile exists, a default is shipped.

## Current Status

Locked this session:
- Top level = command dispatch (`detect`/`add`, `sync`, `drop-in`).
- Vault built first; the 32-byte key is an opaque blob (key derivation deferred — see Open Questions).
- Whole-file encryption (AES-256-GCM); `Secret.value` is plaintext in memory.
- `Secret` (provisional): `key`, `value`, `profile`, `project`, `environment`, `created_at`, `updated_at`, `source` (Manual | Detected). Vault = `Vec<Secret>`.
- Serialization: serde + serde_json.
- Error handling: `Box<dyn std::error::Error>` for v0.0.1 (custom `VaultError` later).

Vault spec (ready to implement):
- `save_vault(secrets: &[Secret], key: &[u8; 32], path: &Path) -> Result<(), Box<dyn std::error::Error>>`
- `load_vault(key: &[u8; 32], path: &Path) -> Result<Vec<Secret>, Box<dyn std::error::Error>>`
- On-disk layout: `[nonce: 12 bytes][ciphertext + auth tag]`.
- Dependencies: add `serde` (derive feature) and `serde_json`. `aes-gcm` already present; no `rand` needed.

Next steps:
1. Know the vault contract: fresh nonce per save; `encrypt` returns ciphertext with the 16-byte tag already appended; decrypt failure is opaque (wrong key vs corrupt file are indistinguishable); key must be exactly 32 bytes.
2. Implement `save_vault` / `load_vault` (try-first).
3. Then decompose **Detection** the same way (grilling → decisions → implement).
