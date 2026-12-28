# Matrix E2EE for macOS

Hermes only installs its Matrix packages on Linux: the `matrix` and `matrix-e2ee` extras are
marked `sys_platform == 'linux'` because python-olm's vendored libolm does not compile with
current Apple Clang. On macOS the Matrix adapter therefore loses its dependencies every time
Hermes builds a new dependency environment (each `hermes update` that changes dependencies,
plugin updates), and encrypted rooms stop working until the packages are reinstalled by hand.

This plugin registers nothing. It declares `mautrix[encryption]`, `python-olm`, `aiosqlite`,
`asyncpg` and `aiohttp-socks` as plugin dependencies, so Hermes installs them into every
environment it builds, and it ships a prebuilt python-olm wheel for Apple silicon.

- **Platforms:** macOS 11+ on Apple silicon (arm64). Intel Macs are not covered by the wheel.
- **Python:** CPython 3.11 or newer. The wheel uses only the stable ABI (`cp311-abi3`), so a
  Python upgrade in Hermes does not invalidate it.
- **Versions:** requirements are unpinned on purpose. Hermes pins these packages itself, and the
  resolver lands on Hermes' versions. A pin in the plugin would conflict with the next Hermes
  bump and `hermes update` would disable the plugin.

## Install

1. Make `UV_FIND_LINKS` point at the plugin's `wheels/` directory in every context that can
   rebuild Hermes' dependencies. Hermes forwards this variable to uv, and uv then installs the
   bundled wheel instead of trying to compile python-olm from PyPI.

   - Your shell, for `hermes update` and `hermes plugins` (e.g. `~/.zshenv`):

     ```sh
     export UV_FIND_LINKS="$HOME/.hermes/plugins/matrix-e2ee-macos/wheels"
     ```

   - The gateway service. Hermes regenerates `ai.hermes.gateway.plist` on every start, so set
     the variable for all launchd jobs with a LaunchAgent of your own, e.g.
     `~/Library/LaunchAgents/local.hermes-uv-find-links.plist` (replace `YOU`):

     ```xml
     <?xml version="1.0" encoding="UTF-8"?>
     <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
     <plist version="1.0">
     <dict>
         <key>Label</key>
         <string>local.hermes-uv-find-links</string>
         <key>ProgramArguments</key>
         <array>
             <string>/bin/launchctl</string>
             <string>setenv</string>
             <string>UV_FIND_LINKS</string>
             <string>/Users/YOU/.hermes/plugins/matrix-e2ee-macos/wheels</string>
         </array>
         <key>RunAtLoad</key>
         <true/>
     </dict>
     </plist>
     ```

     Load it once with `launchctl bootstrap gui/$(id -u) <path>`; it runs again at every login.

   - Optionally also `UV_FIND_LINKS=...` in `~/.hermes/.env`.

2. Install and enable:

   ```sh
   hermes plugins install spectra-the-bot/hermes-plugins/matrix-e2ee-macos
   hermes plugins enable matrix-e2ee-macos
   ```

3. Turn encryption on for each Matrix profile (`MATRIX_E2EE_MODE=required` or
   `e2ee_mode: required` in the Matrix platform config) and run `hermes gateway restart`. The
   gateway log should show `Matrix: E2EE enabled`.

If `hermes update` ever disables the plugin, the reason is recorded under
`plugins.disabled_by_update` in `config.yaml` and reported by `hermes doctor`. The usual cause is
a missing `UV_FIND_LINKS` in the process that ran the build.

## Security note

libolm, which python-olm wraps, was [deprecated by Matrix.org in August 2024](https://matrix.org/blog/2024/08/libolm-deprecation)
in favour of vodozemac and has known, unfixed issues (cache-timing side channels and Ed25519
signature malleability: CVE-2024-45191, CVE-2024-45192, CVE-2024-45193). This plugin installs
the same python-olm 3.2.16 that Hermes uses on Linux; it does not add exposure beyond what
Hermes' own Matrix E2EE support has there.

## Rebuilding the wheel

`build-wheel.sh` reproduces `wheels/python_olm-3.2.16-cp311-abi3-macosx_11_0_arm64.whl` from
the hash-checked PyPI sdist on an Apple silicon Mac with the Xcode command line tools and uv.
The only source change is `patches/libolm-list-copy-assignment.patch`: libolm's
`List<T>::operator=` assigns through a `T * const` and dereferences the list instead of the
element pointer, which current Clang rejects (`cannot assign to variable 'other_pos' with
const-qualified type 'T *const'`).

## Licenses

The plugin's own files are MIT, like the rest of this repository. The bundled wheel contains:

| Component | License |
|---|---|
| python-olm 3.2.16, libolm 3.2.16 | Apache-2.0 ([text](LICENSES/Apache-2.0.txt)); modified by the patch above |
| curve25519-donna (in libolm) | BSD-3-Clause ([notice](LICENSES/curve25519-donna.txt)) |
| ed25519, crypto-algorithms (in libolm) | Public domain |
