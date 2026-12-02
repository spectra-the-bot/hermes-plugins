# Changelog

## Unreleased

## 2.0.0

Aligns the source with Hermes's bundled Bitwarden and 1Password sources.

- **Breaking:** the PAT now comes from `PROTON_PASS_ACCESS_TOKEN`, configurable
  through `secrets.proton_pass.access_token_env`, read from the profile's own
  fetch environment. `PROTON_PASS_PERSONAL_ACCESS_TOKEN` is no longer read; it
  is set only on the isolated `pass-cli login` child. Rename the `.env` entry
  when upgrading.
- Unset the PAT variables in agent shells through Hermes's session-env API
  (on Hermes releases that provide it), so a standalone `pass-cli` in an agent
  terminal is never logged in as the runtime PAT.
- Check a two-layer (in-process and on-disk) cache keyed by the PAT fingerprint
  before running any `pass-cli` command. Warm starts spawn no `pass-cli`
  process; previously every start missed the cache because `pass-cli info`
  changed the session data the key was derived from.
- Stop refreshing secrets from `register()`; Hermes re-applies plugin sources
  after discovery, so each start fetches once instead of twice. This also drops
  the private plugin-loader imports.
- The cache file is wherever Hermes's shared secret cache keeps it
  (`<HERMES_HOME>/proton_pass_cache.json` on current Hermes).
- Retry `pass-cli login` and the bulk read on cold-boot timeouts or failures
  (`retry_attempts`, `retry_backoff_seconds`).
- Accept `HERMES_LANGFUSE_PUBLIC_KEY`, `HERMES_LANGFUSE_SECRET_KEY`, and
  `HERMES_LANGFUSE_BASE_URL` as destinations despite the `HERMES_` reservation.

## 1.1.0

- Refresh Hermes's supported secret loader immediately after directory-plugin
  registration so a freshly launched gateway receives runtime secrets in the
  discovering process.
- Tolerate mixed-use vaults by ignoring ordinary Login titles and empty or
  invalid optional metadata, and by omitting ambiguous duplicate destinations
  without discarding unrelated secrets.
- Add exact `exclude_names` filtering for protected interactive credentials and
  bind the exclusion set into the plaintext-cache key.
- Bound each command timeout to 300 seconds, the derived host fetch budget to
  1,815 seconds, plaintext cache TTL to 30 days, and isolated session-tree
  inspection to 1,024 entries and 64 MiB of regular files.
- Validate the lossless raw cache JSON before Hermes `DiskCache.read`, reject
  duplicate/extra/malformed/nonfinite/future/mismatched entries, and bind
  `fetched_at` into the SHA-256 integrity envelope.
- Expand case-normalized runtime-control destination rejection across process,
  shell, loader, Git/SSH, proxy/trust, config/temp, runtime, package-manager,
  Windows, and common developer-tool controls while preserving ordinary API
  secret mappings.
- Reject Make and interactive-shell command controls, and fail safely when an
  oversized inherited host timeout cannot be converted to a float.

## 1.0.0

- Add the runtime-only Proton Pass bulk secret source with plain-PAT identity
  enforcement and profile-isolated session state.
- Fail closed on malformed, partial, oversized, unknown-state, duplicate, or
  runtime-control environment mappings.
- Add trusted fixed-location CLI discovery, executable/path validation,
  session-tree binding, symlink-resistant state handling, and atomic reset.
- Add opt-in plaintext caching with a context-bound integrity envelope and
  eager stale-cache cleanup; caching remains disabled by default.