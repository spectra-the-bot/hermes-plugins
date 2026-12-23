# Discord Own Threads

Open a thread on something Hermes posted in Discord and just start typing.

With `discord.require_mention: true`, Hermes skips the @mention only in threads it has
already taken part in. A thread you open on one of its posts, such as a scheduled job's
result, does not count, so your message there is dropped without a log line. This plugin
makes such a thread count, and gives the agent the post you are answering.

## Behavior

- The first message in an unknown thread triggers one lookup of the message the thread was
  opened on. If the bot wrote it, the thread joins Hermes' saved list of joined threads.
- The post is recorded in the thread's session as the bot's own message, unless that session
  already has history.
- Threads opened on anyone else's message still need an @mention.
- Threads that were opened before the plugin was installed work from their next message.
- `allowed_channels`, `ignored_channels`, user allowlists and `thread_require_mention` still apply.
- If a lookup fails, the message is handled as if the plugin were not installed, and the next
  message tries again.

There is nothing to configure.

## Limits

- Only the post the thread was opened on is recorded. If Hermes split a long answer over
  several messages, the other parts are not included.
- Forum posts are not covered.
- Messages Hermes recovers after being offline skip the lookup.

## Install

```sh
hermes plugins install spectra-the-bot/hermes-plugins/discord-own-threads --enable
```

A running gateway loads it without a restart. The bot needs **Read Message History** in the
parent channel.

## Compatibility

The plugin wraps the Discord client's `on_message` through `ctx.register_platform_handler` and
restores it on unload. It also uses these Hermes internals: `DiscordAdapter._threads`,
`gateway.mirror.mirror_to_session`, and the session store's `get_or_create_session` and
`load_transcript`.
