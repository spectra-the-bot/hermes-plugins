# hermes-plugins

Production-ready standalone plugins for [Hermes Agent](https://github.com/NousResearch/hermes-agent).

## Plugins

| Plugin | Description | Install identifier |
|---|---|---|
| [Proton Pass](proton-pass/) | Runtime-only bulk secret source using a plain read-only PAT; Agent identities are rejected. | `spectra-the-bot/hermes-plugins/proton-pass` |
| [Discord Provisioning](discord-provisioning/) | Safely create Discord channels and roles and manage channel permission overwrites without replacing `discord_admin`. | `spectra-the-bot/hermes-plugins/discord-provisioning` |
| [Progress Narrator](progress-narrator/) | Brief LLM-generated progress updates through shared gateway adapters, with a separate auxiliary model and bounded activity windows. | `spectra-the-bot/hermes-plugins/progress-narrator` |
| [Discord Own Threads](discord-own-threads/) | Answer the bot's own Discord posts by opening a thread on them, without an @mention and with the post in context. | `spectra-the-bot/hermes-plugins/discord-own-threads` |
| [Matrix E2EE for macOS](matrix-e2ee-macos/) | Keeps Matrix end-to-end encryption packages installed on macOS across Hermes updates, with a prebuilt python-olm wheel for Apple silicon. | `spectra-the-bot/hermes-plugins/matrix-e2ee-macos` |

Install a plugin subdirectory with:

```sh
hermes plugins install spectra-the-bot/hermes-plugins/<plugin-directory>
```

Each plugin directory is a self-contained Hermes directory-plugin artifact.
