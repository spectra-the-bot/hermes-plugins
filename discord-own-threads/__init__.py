"""Let people answer the bot's own Discord posts by opening a thread, without an @mention.

A thread opened on a Discord message has that message's id. When the first message arrives in a
thread Hermes does not know, look up the message it was opened on. If the bot wrote it, add the
thread to the adapter's joined threads (which skip the mention check) and record the post in the
thread's session as the bot's own message, so the agent knows what is being answered.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

LOG = logging.getLogger(__name__)
NAME = "discord-own-threads"
FETCH_TIMEOUT = 10
MAX_FOREIGN = 1000


class OwnThreads:
    def __init__(self) -> None:
        self._wired: list[tuple[Any, Any, Any]] = []
        self._foreign: set[str] = set()  # threads opened on someone else's message
        self._posts: dict[str, str] = {}  # claimed thread id -> post still to be recorded
        # shortcut: one lookup at a time, use a lock per thread if lookups ever queue up.
        self._lock = asyncio.Lock()

    def wire(self, native: Any, adapter: Any) -> None:
        """Run the lookup before the adapter's own message handler applies its mention check."""
        inner = native.on_message

        async def on_message(message: Any) -> None:
            try:
                await self._claim(message, native, adapter)
            except Exception as exc:
                LOG.warning("%s: thread lookup failed: %s", NAME, type(exc).__name__)
            await inner(message)

        native.on_message = on_message
        self._wired.append((native, on_message, inner))

    def unwire(self) -> None:
        for native, ours, inner in self._wired:
            if native.on_message is ours:
                native.on_message = inner
        self._wired.clear()

    async def _claim(self, message: Any, native: Any, adapter: Any) -> None:
        import discord

        thread = message.channel
        if not isinstance(thread, discord.Thread) or message.author.bot:
            return
        thread_id = str(thread.id)
        if thread_id in adapter._threads or thread_id in self._foreign:
            return
        async with self._lock:
            # A message that waited here may find the thread already looked up.
            if thread_id in adapter._threads or thread_id in self._foreign:
                return
            post = await self._opening_post(thread)
            if post is None or post.author.id != native.user.id:
                if len(self._foreign) >= MAX_FOREIGN:
                    self._foreign.clear()
                self._foreign.add(thread_id)
                return
            if post.content:
                self._posts[thread_id] = post.content
            await asyncio.to_thread(adapter._threads.mark, thread_id)
            LOG.info("%s: joined thread %s, opened on the bot's own post", NAME, thread_id)

    @staticmethod
    async def _opening_post(thread: Any) -> Any:
        import discord

        if thread.starter_message is not None:
            return thread.starter_message
        fetch = getattr(thread.parent, "fetch_message", None)
        if fetch is None:  # forum posts are not opened on a channel message
            return None
        try:
            return await asyncio.wait_for(fetch(thread.id), FETCH_TIMEOUT)
        except discord.NotFound:  # opened without a message, or the message was deleted
            return None

    async def on_dispatch(self, event: Any = None, session_store: Any = None, **_: Any) -> None:
        source: Any = getattr(event, "source", None)
        if getattr(getattr(source, "platform", None), "value", None) != "discord":
            return
        text = self._posts.pop(str(source.thread_id), None)
        if text is None or session_store is None:
            return
        try:
            await asyncio.to_thread(self._record, session_store, source, text)
        except Exception as exc:
            LOG.warning("%s: could not record the post: %s", NAME, type(exc).__name__)

    @staticmethod
    def _record(session_store: Any, source: Any, text: str) -> None:
        from gateway.mirror import mirror_to_session

        session_id = session_store.get_or_create_session(source).session_id
        if session_store.load_transcript(session_id):
            return  # the conversation already has history
        mirror_to_session(
            "discord",
            str(source.chat_id),
            text,
            source_label=NAME,
            thread_id=str(source.thread_id),
            role="assistant",
            session_id=session_id,
        )


def register(ctx: Any) -> None:
    plugin = OwnThreads()
    ctx.register_platform_handler("discord", plugin.wire)
    ctx.register_hook("pre_gateway_dispatch", plugin.on_dispatch)
    ctx.on_unload(plugin.unwire)
