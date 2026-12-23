from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BOT = SimpleNamespace(id=99, bot=True)
HUMAN = SimpleNamespace(id=42, bot=False)


class Thread:
    def __init__(self, thread_id, fetch, cached=None):
        self.id = thread_id
        self.parent = SimpleNamespace(fetch_message=fetch)
        self.starter_message = cached


class NotFound(Exception):
    pass


class Joined(set):
    mark = set.add


@pytest.fixture
def module(monkeypatch):
    monkeypatch.setitem(sys.modules, "discord", SimpleNamespace(Thread=Thread, NotFound=NotFound))
    path = ROOT / "discord-own-threads" / "__init__.py"
    spec = importlib.util.spec_from_file_location("tested_discord_own_threads", path)
    assert spec and spec.loader
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


@pytest.fixture
def host(module):
    """A wired client whose own handler records whether the thread was joined when it ran."""
    joined = Joined()
    seen = []

    async def core(message):
        seen.append((message.content, str(message.channel.id) in joined))

    native = SimpleNamespace(user=BOT, on_message=core)
    plugin = module.OwnThreads()
    plugin.wire(native, SimpleNamespace(_threads=joined))
    return SimpleNamespace(plugin=plugin, native=native, core=core, joined=joined, seen=seen)


def post(author, content="PR #884 is ready"):
    return SimpleNamespace(author=author, content=content)


def say(channel, content="fix the conflicts", author=HUMAN):
    return SimpleNamespace(channel=channel, content=content, author=author)


def test_thread_on_own_post_is_joined_before_the_mention_check(host):
    fetch = AsyncMock(return_value=post(BOT))
    asyncio.run(host.native.on_message(say(Thread(7, fetch))))
    assert host.seen == [("fix the conflicts", True)]
    fetch.assert_awaited_once_with(7)


def test_thread_on_someone_elses_post_still_needs_a_mention(host):
    fetch = AsyncMock(return_value=post(HUMAN))
    thread = Thread(7, fetch)

    async def scenario():
        await host.native.on_message(say(thread, "one"))
        await host.native.on_message(say(thread, "two"))

    asyncio.run(scenario())
    assert host.seen == [("one", False), ("two", False)]
    fetch.assert_awaited_once()


def test_quick_first_messages_share_one_lookup_and_keep_their_order(host):
    async def slow(_):
        await asyncio.sleep(0.02)
        return post(BOT)

    fetch = AsyncMock(side_effect=slow)
    thread = Thread(7, fetch)

    async def scenario():
        await asyncio.gather(*(host.native.on_message(say(thread, str(i))) for i in range(4)))

    asyncio.run(scenario())
    assert host.seen == [(str(i), True) for i in range(4)]
    fetch.assert_awaited_once()


def test_failed_lookup_still_delivers_and_is_retried(host):
    fetch = AsyncMock(side_effect=[RuntimeError("discord 503"), post(BOT)])
    thread = Thread(7, fetch)

    async def scenario():
        await host.native.on_message(say(thread, "one"))
        await host.native.on_message(say(thread, "two"))

    asyncio.run(scenario())
    assert host.seen == [("one", False), ("two", True)]


def test_deleted_or_missing_opening_post_is_not_claimed(host):
    asyncio.run(host.native.on_message(say(Thread(7, AsyncMock(side_effect=NotFound())))))
    assert host.seen == [("fix the conflicts", False)]


def test_bots_and_plain_channels_trigger_no_lookup(host):
    fetch = AsyncMock(return_value=post(BOT))

    async def scenario():
        await host.native.on_message(say(Thread(7, fetch), author=BOT))
        await host.native.on_message(say(SimpleNamespace(id=8)))

    asyncio.run(scenario())
    fetch.assert_not_awaited()
    assert not host.joined


def test_unwire_restores_the_core_handler(host):
    host.plugin.unwire()
    assert host.native.on_message is host.core


@pytest.mark.parametrize("history, recorded", [([], True), ([{"role": "user"}], False)])
def test_post_is_recorded_once_and_only_in_a_new_session(host, monkeypatch, history, recorded):
    mirror = Mock(return_value=True)
    monkeypatch.setattr("gateway.mirror.mirror_to_session", mirror)
    source = SimpleNamespace(platform=SimpleNamespace(value="discord"), chat_id="7", thread_id="7")
    store = Mock()
    store.get_or_create_session.return_value = SimpleNamespace(session_id="s1")
    store.load_transcript.return_value = history

    async def scenario():
        await host.native.on_message(say(Thread(7, AsyncMock(return_value=post(BOT)))))
        for _ in range(2):
            await host.plugin.on_dispatch(
                event=SimpleNamespace(source=source), session_store=store, gateway=None
            )

    asyncio.run(scenario())
    store.get_or_create_session.assert_called_once_with(source)
    assert mirror.call_count == int(recorded)
    if recorded:
        assert mirror.call_args.args == ("discord", "7", "PR #884 is ready")
        assert mirror.call_args.kwargs["role"] == "assistant"
        assert mirror.call_args.kwargs["session_id"] == "s1"


def test_host_loads_wires_and_unloads_the_plugin(tmp_path, monkeypatch, module):
    import shutil

    from hermes_cli.plugins import PluginManager

    home = tmp_path / "home"
    shutil.copytree(
        ROOT / "discord-own-threads",
        home / "plugins" / "discord-own-threads",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    (home / "config.yaml").write_text(
        yaml.safe_dump({"plugins": {"enabled": ["discord-own-threads"]}}), encoding="utf-8"
    )
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.delenv("HERMES_SAFE_MODE", raising=False)
    manager = PluginManager()
    manager.discover_and_load()
    entry = next(p for p in manager.list_plugins() if p["name"] == "discord-own-threads")
    assert entry["enabled"] is True
    assert entry["error"] is None

    async def core(message):
        return None

    native = SimpleNamespace(user=BOT, on_message=core)
    [(factory, _)] = manager.get_platform_handler_factories("discord")
    factory(native, SimpleNamespace(_threads=Joined()))
    assert native.on_message is not core
    manager.unload("discord-own-threads")
    assert native.on_message is core
