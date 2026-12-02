# Proton Pass runtime secret source

A standalone Hermes Agent plugin that loads environment variables from Proton
Pass at startup. It follows the conventions of Hermes's bundled Bitwarden and
1Password secret sources and is deliberately **runtime-only and read-only**:

- reads its PAT from `PROTON_PASS_ACCESS_TOKEN` (configurable through
  `access_token_env`, like Bitwarden's `BWS_ACCESS_TOKEN`) and hands it to
  `pass-cli` only on the isolated `pass-cli login` child;
- requires a plain PAT with access limited to the selected vault (Viewer role is recommended);
- explicitly rejects structured Agent identities and normal human sessions;
- uses exactly one `pass-cli item list <vault> --output json --show-secrets` bulk read;
- never uses `item view`, Agent reasons, interactive login, or write operations;
- gives `pass-cli` an isolated, profile-scoped home/session and a minimal child environment;
- keeps the PAT out of argv, output, logs, cache files, and session fingerprints.

## Requirements

- Hermes Agent with secret-source plugin API v1.
- [Proton Pass CLI](https://github.com/protonpass/pass-cli) **2.1.0 or newer**.
- A dedicated plain Proton Pass PAT, narrowly scoped to the configured vault.
  Assign Viewer access where Proton Pass account administration permits it.

## Install

This repository contains multiple plugins. Install the subdirectory with the
Hermes-supported identifier syntax:

```sh
hermes plugins install spectra-the-bot/hermes-plugins/proton-pass
```

Enable `proton-pass` when prompted (or use `hermes plugins enable proton-pass`),
then configure Hermes:

```yaml
plugins:
  enabled:
    - proton-pass

secrets:
  sources:
    - proton_pass
  proton_pass:
    enabled: true
    vault: "Hermes Runtime"
    access_token_env: PROTON_PASS_ACCESS_TOKEN  # env var holding the PAT (default)
    binary_path: ""              # empty: fixed standard-location discovery
    command_timeout_seconds: 30   # finite, positive, maximum 300 seconds
    cache_ttl_seconds: 0          # 0 disables caching; maximum 2,592,000 seconds
    override_existing: false      # opt in only if vault values should overwrite env
    exclude_names:                # exact environment destinations to ignore
      - PROTON_PASS_AGENT_TOKEN   # keep interactive credentials out of runtime
```

Store the PAT through the installer prompt or in the active profile's Hermes
`.env`:

```text
PROTON_PASS_ACCESS_TOKEN=<plain-PAT>
```

Do not place Agent tokens in this variable. Do not put
`PROTON_PASS_PERSONAL_ACCESS_TOKEN` or `PROTON_PASS_KEY_PROVIDER` in Hermes's
`.env`: `pass-cli` reads both, so they would take over (or break) standalone
`pass-cli` use in agent shells, and the plugin sets them itself on its own
isolated children. Do not configure a shared `PROTON_PASS_SESSION_DIR`; the
plugin always supplies its own state path under the active `HERMES_HOME`. Vault
names beginning with `-` are rejected because the public CLI contract takes the
vault name as a positional argument.

Agent shells never inherit the PAT. Hermes strips the bundled sources'
bootstrap tokens from every spawned child but builds that list before plugin
sources register
([NousResearch/hermes-agent#161034](https://github.com/NousResearch/hermes-agent/issues/161034)),
so the plugin unsets `PROTON_PASS_ACCESS_TOKEN`,
`PROTON_PASS_PERSONAL_ACCESS_TOKEN`, and a configured `access_token_env` in
session terminals through Hermes's session-env API, on Hermes releases that
provide it. A configured name starting with `HERMES_` is reserved by Hermes and
is not unset this way.

With an empty `binary_path`, inherited `PATH` is deliberately ignored. On
POSIX systems the plugin checks `~/.local/bin/pass-cli`,
`/opt/homebrew/bin/pass-cli`, `/usr/local/bin/pass-cli`, and
`/usr/bin/pass-cli`, in that order. The resolved executable must be a regular,
executable file whose target and ancestors are owned by the current user or
root and are not group/world-writable. Explicit paths receive the same checks;
safe package-manager symlinks are resolved before validation. Windows users
must set an absolute `binary_path` because Proton does not document one stable
system-wide installation location.

Restart Hermes after installation/configuration. Hermes applies enabled plugin
secret sources right after plugin discovery, so the discovering gateway process
receives vault values, as do its later cron sessions and subagents. Commands
that resolve a model provider before discovering plugins (`hermes chat`,
`hermes model`, `hermes doctor`, the TUI/Desktop runtime check, cron preflight,
ACP) do not see plugin-sourced values yet, so keep provider API keys in `.env`.

## Supported item mapping

Only documented public `pass-cli item list --output json --show-secrets`
shapes are mapped:

| Proton Pass shape | Environment mapping |
|---|---|
| Active `Login` item | item `content.title` → `Login.password` |
| `content.extra_fields` | field `name` → `Hidden` or `Text` value |
| Active `Custom.sections[].section_fields` | field `name` → `Hidden` or `Text` value |

Exactly `Trashed` items are ignored. Exactly `Active` items are parsed; every
other or missing state rejects the fetch. Unknown item types and unsupported
field variants are ignored. Login titles that are not environment names are
treated as ordinary vault records and ignored. Invalid or empty optional custom
metadata is also ignored. If several supported fields target the same name,
that ambiguous destination is omitted while unrelated destinations remain.
An empty or non-string password on an otherwise exportable Login item,
malformed active item structure, malformed JSON, partial output, or configured
structural-size limit rejects the **entire** fetch. `exclude_names` is applied
before runtime-control validation and is included in the plaintext-cache key,
so changing exclusions cannot reuse stale cached values. Values are never
logged.

Runtime-control destinations are compared case-insensitively against a
conservative denylist and reject the entire fetch. Categories include process
and shell controls (`PATH`, `SHELL`, `COMSPEC`, `PATHEXT`), loader and language
runtime controls (`LD_*`, `DYLD_*`, `PYTHON*`, `NODE_*`, `RUBY*`, `PERL*`, Java
option variables), VCS/SSH controls (`GIT_*`, `HG*`, `SVN_*`, `P4*`, `SSH_*`),
proxies and network trust, config/home/temp paths (`XDG_*`, `HOME`, `TMP*`),
package managers, and OpenSSL, curl, wget, Docker, Kubernetes, Hermes, and
Proton Pass controls.
Examples rejected in any letter case include `GIT_SSH_COMMAND`, `SSH_ASKPASS`,
`JAVA_TOOL_OPTIONS`, `ALL_PROXY`, `XDG_CONFIG_HOME`, `NPM_CONFIG_PREFIX`,
`OPENSSL_CONF`, `DOCKER_HOST`, `KUBECONFIG`, `MAKEFLAGS`, and
`PROMPT_COMMAND`. This is a defense-in-depth
control list, not a claim to enumerate every environment variable interpreted
by every executable. Ordinary secret destinations such as `AWS_ACCESS_KEY_ID`,
`OPENAI_API_KEY`, and `DATABASE_URL` remain supported.

## Session and cache security

The plugin creates profile-specific state below
`<HERMES_HOME>/state/proton-pass/`. A SHA-256 binding covers the PAT, verified
plain-PAT identity name, parser mode, privilege class, and a deterministic
digest of the isolated session tree; raw PAT material is never persisted. The
binding decides whether a cache miss can reuse the owned session.
Token rotation, a different account, or replacement session data causes a
fresh login in the owned session. Agent and human identity structures fail
closed. Existing profile, state, session, lock, fingerprint, and cache path
components are checked without following symlinks. Session reset first
atomically renames the owned session directory before deleting the retired
tree. Session binding inspects at most 1,024 tree entries and 64 MiB of regular
file data; exceeding either limit fails the fetch before an unbounded walk or
file read.

`cache_ttl_seconds: 0` disables secret-value caching. A positive value opts in
to Hermes's two-layer secret cache, the one the bundled Bitwarden source uses:
an in-process layer plus a plaintext file in Hermes's shared cache location
(`<HERMES_HOME>/proton_pass_cache.json`; `<HERMES_HOME>/cache/` on older
releases) with the framework's atomic-write and
POSIX permission semantics. The cache key is a fingerprint of the PAT, the
vault, and the exclusion set, and it is checked before any `pass-cli` process
runs, so a warm start spawns none. Like Bitwarden's cache, a fresh entry is
served until it expires even if the PAT was revoked meanwhile; lower the TTL or
delete the file after revoking. Before calling `DiskCache.read`, the plugin
opens the raw cache without following a final symlink where the platform
supports `O_NOFOLLOW` and strictly validates JSON structure, duplicate keys, all
secret member types, the exact serialized cache key, and a finite positive
timestamp no more than five seconds in the future and still within the
configured TTL. The integrity envelope binds all returned names, values, and
`fetched_at` to the cache context. A missing, malformed, altered, expired,
future-dated, or mismatched entry is a total miss and the old cache file is
removed before one fresh bulk read. TTL zero also removes this plugin's
existing cache before every fetch. Treat that cache as a secret store on every
platform.

When disabling or uninstalling the plugin, revoke its PAT and manually remove
`proton_pass_cache.json` (see above) and
`<HERMES_HOME>/state/proton-pass/` if retained state is not wanted. Atomic
unlink/replace is not guaranteed secure deletion on SSDs, snapshots, backups,
or copy-on-write filesystems.

## Threat-model boundary

This source cannot verify the vault role because `pass-cli info --output json`
does not expose PAT vault grants. Creating a dedicated PAT and limiting it to
Viewer access on only the runtime vault is an operator provisioning step.

Hermes' required `run_secret_cli` helper captures command output before it
returns, so this plugin cannot enforce a true streaming output cap. It applies
a conservative post-capture byte limit and decoded item, field, name, and value
limits before parsing results into the cache. `command_timeout_seconds` is
explicitly bounded at 300 seconds, so the host fetch budget is finite and at
most 1,815 seconds; `cache_ttl_seconds` is bounded at 2,592,000 seconds (30
days). Values above either limit, including huge finite values, are rejected
before CLI execution. Filesystem checks use `lstat`,
`O_NOFOLLOW` where available, canonical executable targets, and atomic rename,
but cannot eliminate all check/use races. Windows reparse points and ACLs do
not receive a publisher/DACL guarantee here; Windows operators should install
the official CLI in an access-controlled location and configure that absolute
path. The plugin intentionally does not attempt brittle platform code-signing
or publisher validation.
