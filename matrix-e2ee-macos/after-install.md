# Matrix E2EE for macOS installed

1. Point uv at the bundled python-olm wheel **before** enabling the plugin, in
   every context that can rebuild Hermes' dependencies (see the plugin README
   for a LaunchAgent that covers the gateway service):

   ```sh
   export UV_FIND_LINKS="$HOME/.hermes/plugins/matrix-e2ee-macos/wheels"
   ```

   Without it uv tries to compile python-olm from PyPI, which fails on macOS,
   and Hermes disables the plugin.
2. Enable it: `hermes plugins enable matrix-e2ee-macos`.
3. Set `MATRIX_E2EE_MODE=required` (or `e2ee_mode: required` under the Matrix
   platform in `config.yaml`), then `hermes gateway restart`. The gateway log
   should show `Matrix: E2EE enabled`.
