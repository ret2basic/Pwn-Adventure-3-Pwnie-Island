#!/usr/bin/env python3
"""Offline smoke tests for the Bear/Unbearable helper tools."""

from __future__ import annotations

import argparse
import io
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for directory in (
    ROOT / "challenges" / "03-unbearable-revenge",
    ROOT / "challenges" / "04-egg-hunter",
    ROOT / "tools" / "01-network-protocol",
):
    sys.path.insert(0, str(directory))

import analyze_bear_run
import analyze_tree_throws
import analyze_tree_scout
import bear_mv_proxy
import generate_bear_tree_candidates
import live_gameplay_logger
import plan_bear_experiment
import sync_teleport_proxy
import write_bear_experiment_note


class MemoryLog:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, message: str) -> None:
        self.lines.append(message)


def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def make_mv(x: float, y: float, z: float, tail: bytes = b"\x11\x22\x33\x44\x55\x66\x7f\x81") -> bytes:
    assert len(tail) == 8
    return b"mv" + struct.pack("<fff", x, y, z) + tail


def make_chat(text: str) -> bytes:
    data = text.encode("ascii")
    return b"#*" + struct.pack("<H", len(data)) + data


def make_use(target_id: int) -> bytes:
    return b"ee" + struct.pack("<I", target_id)


def make_spawn(actor_id: int, blueprint: str, x: float, y: float, z: float, health: int = 100) -> bytes:
    name = blueprint.encode("ascii")
    return (
        b"mk"
        + struct.pack("<I", actor_id)
        + struct.pack("<I", 0)
        + bytes([0])
        + struct.pack("<H", len(name))
        + name
        + struct.pack("<fff", x, y, z)
        + struct.pack("<HHH", 0, 0, 0)
        + struct.pack("<I", health)
    )


def make_s2c_string_event(tag: bytes, text: str) -> bytes:
    data = text.encode("ascii")
    return tag + struct.pack("<H", len(data)) + data


def make_add_item_event(name: str, count: int) -> bytes:
    data = name.encode("ascii")
    return b"cp" + struct.pack("<H", len(data)) + data + struct.pack("<I", count)


def read_mv_pos(packet: bytes) -> tuple[float, float, float]:
    return struct.unpack_from("<fff", packet, 2)


def read_use_target(packet: bytes) -> int:
    return struct.unpack_from("<I", packet, 2)[0]


def read_mv_move_bytes(packet: bytes) -> bytes:
    return packet[20:22]


def make_state(actor_id: int, name: bytes, enabled: bool) -> bytes:
    return b"st" + struct.pack("<I", actor_id) + struct.pack("<H", len(name)) + name + bytes([1 if enabled else 0])


def test_proxy_rewriter() -> None:
    state = bear_mv_proxy.SharedState(
        force_pos=(1.0, 2.0, 3.0),
        active=False,
        auto_enable_target=3,
    )
    log = MemoryLog()
    rewriter = bear_mv_proxy.C2SRewriter(state, log, show_move_every=1)
    original = make_mv(10.0, 20.0, 30.0)

    unchanged = rewriter.feed(original[:7])
    unchanged += rewriter.feed(original[7:])
    assert_true(unchanged == original, "inactive mv should pass unchanged")

    use_bear_chest = b"ee" + struct.pack("<I", 3)
    assert_true(rewriter.feed(use_bear_chest) == use_bear_chest, "use target should pass through")
    assert_true(any("auto-enabled" in line for line in log.lines), "auto-enable log missing")

    patched = rewriter.feed(original)
    patched_pos = read_mv_pos(patched)
    assert_true(tuple(round(value, 4) for value in patched_pos) == (1.0, 2.0, 3.0), "mv position not patched")
    assert_true(patched[14:] == original[14:], "mv tail bytes should stay unchanged")


def test_livelogger_initial_spawn_alignment() -> None:
    initial = struct.pack("<IfffH", 2089, -13880.1, 38332.9, 1522.8, 0)
    state_msg = make_state(2090, b"Run", False)
    parser = live_gameplay_logger.StreamParser("S->C")
    messages = parser.append(initial + state_msg)
    assert_true(len(messages) == 2, f"expected initial+state messages, got {len(messages)}")
    assert_true(messages[0].kind == "initial_spawn_response", "first message should be initial spawn")
    assert_true(messages[0].length == 18, f"initial spawn should consume 18 bytes, got {messages[0].length}")
    assert_true(messages[1].kind == "state_event", "second message should remain aligned as state_event")
    assert_true(messages[1].fields["actor_id"] == 2090, "state actor id should be preserved")


def test_shared_state_controls() -> None:
    state = bear_mv_proxy.SharedState(
        force_pos=(10.0, 20.0, 30.0),
        active=True,
        auto_enable_target=3,
    )
    assert_true(state.mark_home() == (10.0, 20.0, 30.0), "mark_home failed")
    assert_true(state.nudge_pos((1.0, -2.0, 3.0)) == (11.0, 18.0, 33.0), "nudge_pos failed")
    assert_true(state.restore_home() == (10.0, 20.0, 30.0), "restore_home failed")


def test_proxy_control_commands() -> None:
    state = bear_mv_proxy.SharedState(
        force_pos=(10.0, 20.0, 30.0),
        active=False,
        auto_enable_target=3,
    )
    log = MemoryLog()
    assert_true(bear_mv_proxy.run_control_command("pos 1 2 3", state, log), "pos command failed")
    assert_true(bear_mv_proxy.run_control_command("mark", state, log), "mark command failed")
    assert_true(bear_mv_proxy.run_control_command("nudge 1 0 -1", state, log), "nudge command failed")
    assert_true(bear_mv_proxy.run_control_command("back", state, log), "back command failed")
    assert_true(bear_mv_proxy.run_control_command("sleep 0", state, log), "sleep command failed")
    assert_true(bear_mv_proxy.run_control_command("wait-active 0", state, log), "wait-active command failed")
    assert_true(any("wait-active timeout" in line for line in log.lines), "wait-active timeout log missing")

    waiter = threading.Thread(target=bear_mv_proxy.wait_for_active, args=(state, 1.0, log))
    waiter.start()
    time.sleep(0.05)
    state.set_active(True)
    waiter.join(timeout=2.0)
    assert_true(not waiter.is_alive(), "wait_for_active did not return")
    assert_true(any("wait-active done" in line for line in log.lines), "wait-active done log missing")

    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "controls.txt"
        script.write_text("note script smoke\npos 4 5 6\nsleep 0\n", encoding="utf-8")
        bear_mv_proxy.control_script_loop([script], state, log)
    assert_true(any("control script start" in line for line in log.lines), "script start log missing")
    assert_true(any("script smoke" in line for line in log.lines), "script note log missing")


def test_proxy_chat_controls() -> None:
    state = bear_mv_proxy.SharedState(
        force_pos=(-7273.5, 64578.2, 2688.7),
        active=False,
        auto_enable_target=3,
    )
    log = MemoryLog()
    rewriter = bear_mv_proxy.C2SRewriter(state, log, show_move_every=1)

    normal_chat = make_chat("hello")
    assert_true(rewriter.feed(normal_chat) == normal_chat, "normal chat should pass through")

    tree_chat = make_chat("!bear tree")
    assert_true(rewriter.feed(tree_chat) == b"", "chat control should be swallowed")
    force_pos, active, _, _, _ = state.snapshot()
    assert_true(active, "tree chat control should enable rewrite")
    assert_true(force_pos == (-7273.5, 64578.2, 2688.7), "tree chat control should preserve force_pos")
    assert_true(any("chat control tree enabled" in line for line in log.lines), "tree chat control log missing")

    patched = rewriter.feed(make_mv(10.0, 20.0, 30.0))
    patched_pos = tuple(round(value, 1) for value in read_mv_pos(patched))
    assert_true(patched_pos == (-7273.5, 64578.2, 2688.7), "tree chat control should patch mv")

    assert_true(rewriter.feed(make_chat("!bear off")) == b"", "off chat control should be swallowed")
    assert_true(not state.is_active(), "off chat control should disable rewrite")

    assert_true(
        rewriter.feed(make_chat("!bear tree -1 -2 -3")) == b"",
        "tree coordinate chat control should be swallowed",
    )
    force_pos, active, _, _, home_pos = state.snapshot()
    assert_true(active, "tree coordinate chat control should enable rewrite")
    assert_true(force_pos == (-1.0, -2.0, -3.0), "tree coordinate chat control should set force_pos")
    assert_true(home_pos == (-1.0, -2.0, -3.0), "tree coordinate chat control should mark home_pos")

    assert_true(rewriter.feed(make_chat("!bear off")) == b"", "off before sampling should be swallowed")
    rewriter.feed(make_mv(100.0, 0.0, 10.0))
    assert_true(rewriter.feed(make_chat("!bear sample east")) == b"", "sample east should be swallowed")
    rewriter.feed(make_mv(-100.0, 0.0, 20.0))
    assert_true(rewriter.feed(make_chat("!bear sample west")) == b"", "sample west should be swallowed")
    rewriter.feed(make_mv(0.0, 100.0, 30.0))
    assert_true(rewriter.feed(make_chat("!bear sample north")) == b"", "sample north should be swallowed")
    rewriter.feed(make_mv(0.0, -100.0, 40.0))
    assert_true(rewriter.feed(make_chat("!bear sample south")) == b"", "sample south should be swallowed")
    assert_true(rewriter.feed(make_chat("!bear center")) == b"", "sample center should be swallowed")
    force_pos, active, _, _, home_pos = state.snapshot()
    assert_true(not active, "sample center should not enable rewrite")
    assert_true(force_pos == (0.0, 0.0, 25.0), "sample center should set midpoint force_pos")
    assert_true(home_pos == (0.0, 0.0, 25.0), "sample center should mark home_pos")
    assert_true(any("sample center set force_pos=(0.0, 0.0, 25.0)" in line for line in log.lines), "sample center log missing")


def test_sync_teleport_proxy_chat_controls() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("hello")) == make_chat("hello"), "normal sync proxy chat should pass")
    assert_true(rewriter.feed(make_chat("!pa3 tp 1.5 -2.5 3.25")) == b"", "sync tp command should be swallowed")

    force_pos, active, _, _, home_pos = state.snapshot()
    assert_true(active, "sync tp command should enable rewrite")
    assert_true(force_pos == (1.5, -2.5, 3.25), "sync tp command should set force_pos")
    assert_true(home_pos == (1.5, -2.5, 3.25), "sync tp command should mark home_pos")
    assert_true(any("sync teleport armed follow rewrite" in line for line in log.lines), "sync tp arm log missing")

    patched = rewriter.feed(make_mv(10.0, 20.0, 30.0))
    patched_pos = tuple(round(value, 2) for value in read_mv_pos(patched))
    assert_true(patched_pos == (1.5, -2.5, 3.25), "sync tp command should patch mv")

    followed = rewriter.feed(make_mv(11.0, 22.0, 33.0))
    followed_pos = tuple(round(value, 2) for value in read_mv_pos(followed))
    assert_true(followed_pos == (2.5, -0.5, 6.25), "sync tp command should preserve later movement delta")

    assert_true(rewriter.feed(make_chat("!pa3 tp-off")) == b"", "sync tp-off should be swallowed")
    assert_true(not state.is_active(), "sync tp-off should disable rewrite")

    forward_rewriter = sync_teleport_proxy.SyncTeleportRewriter(
        state,
        log,
        show_move_every=1,
        chat_control_prefix="!pa3",
        forward_chat_controls=True,
    )
    forwarded = make_chat("!pa3 egg 4 5 6")
    assert_true(forward_rewriter.feed(forwarded) == forwarded, "forward mode should forward sync command")
    force_pos, active, _, _, _ = state.snapshot()
    assert_true(active and force_pos == (4.0, 5.0, 6.0), "forwarded sync command should still arm rewrite")


def test_sync_teleport_proxy_connection_reset_clears_offset() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=(1.0, 2.0, 3.0),
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()

    state.set_active(True)
    first_rewriter = sync_teleport_proxy.SyncTeleportRewriter(
        state,
        log,
        show_move_every=1,
        chat_control_prefix="!pa3",
    )
    first_rewriter.feed(make_mv(10.0, 20.0, 30.0))
    assert_true(state.get_last_client_pos() == (10.0, 20.0, 30.0), "first connection mv was not tracked")
    _, _, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor == (10.0, 20.0, 30.0), "first connection should establish anchor")
    assert_true(offset == (-9.0, -18.0, -27.0), "first connection should establish offset")

    state.reset_connection_state()
    assert_true(state.get_last_client_pos() is None, "connection reset should clear last client position")
    _, active, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(not active, "connection reset should restore requested active state")
    assert_true(anchor is None and offset is None, "connection reset should clear follow anchor and offset")

    second_rewriter = sync_teleport_proxy.SyncTeleportRewriter(
        state,
        log,
        show_move_every=1,
        chat_control_prefix="!pa3",
    )
    passed = second_rewriter.feed(make_mv(100.0, 200.0, 300.0))
    passed_pos = tuple(round(value, 1) for value in read_mv_pos(passed))
    assert_true(passed_pos == (100.0, 200.0, 300.0), "inactive new connection should not reuse old offset")
    client_pos, server_pos = state.get_last_positions()
    assert_true(client_pos == (100.0, 200.0, 300.0), "new connection should track latest client position")
    assert_true(server_pos == (100.0, 200.0, 300.0), "inactive new connection should track pass-through server position")


def test_sync_teleport_proxy_waits_for_nearby_follow_anchor() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp 100 200 300")) == b"", "sync tp command should be swallowed")

    stale_payload = rewriter.feed(make_mv(5000.0, 6000.0, 7000.0))
    stale_pos = tuple(round(value, 1) for value in read_mv_pos(stale_payload))
    assert_true(stale_pos == (100.0, 200.0, 300.0), "stale pre-teleport mv should be pinned to target")
    _, _, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor is None and offset is None, "stale pre-teleport mv should not lock follow offset")
    assert_true(
        any("patched-follow-wait-anchor" in line for line in log.lines),
        "stale pre-teleport mv should be logged as wait-anchor",
    )

    near_payload = rewriter.feed(make_mv(105.0, 205.0, 305.0))
    near_pos = tuple(round(value, 1) for value in read_mv_pos(near_payload))
    assert_true(near_pos == (100.0, 200.0, 300.0), "near post-teleport mv should align to target")
    _, _, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor == (105.0, 205.0, 305.0), "near post-teleport mv should lock follow anchor")
    assert_true(offset == (-5.0, -5.0, -5.0), "near post-teleport mv should compute follow offset")

    follow_payload = rewriter.feed(make_mv(115.0, 225.0, 335.0))
    follow_pos = tuple(round(value, 1) for value in read_mv_pos(follow_payload))
    assert_true(follow_pos == (110.0, 220.0, 330.0), "locked follow offset should preserve later movement")


def test_sync_teleport_proxy_reanchor_command() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp 100 200 300")) == b"", "sync tp command should be swallowed")
    rewriter.feed(make_mv(100.0, 200.0, 300.0))
    moved = rewriter.feed(make_mv(110.0, 220.0, 330.0))
    moved_pos = tuple(round(value, 1) for value in read_mv_pos(moved))
    assert_true(moved_pos == (110.0, 220.0, 330.0), "zero-offset follow should preserve local movement")

    assert_true(rewriter.feed(make_chat("!pa3 reanchor")) == b"", "reanchor command should be swallowed")
    _, _, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor is None and offset is None, "reanchor should clear the old follow anchor")

    stale = rewriter.feed(make_mv(5000.0, 6000.0, 7000.0))
    stale_pos = tuple(round(value, 1) for value in read_mv_pos(stale))
    assert_true(stale_pos == (100.0, 200.0, 300.0), "stale mv after reanchor should be pinned to target")
    _, _, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor is None and offset is None, "stale mv after reanchor should not lock offset")

    near = rewriter.feed(make_mv(95.0, 205.0, 295.0))
    near_pos = tuple(round(value, 1) for value in read_mv_pos(near))
    assert_true(near_pos == (100.0, 200.0, 300.0), "near mv after reanchor should align to target")
    _, _, _, _, _, _, anchor, offset, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor == (95.0, 205.0, 295.0), "near mv after reanchor should become the new anchor")
    assert_true(offset == (5.0, -5.0, 5.0), "near mv after reanchor should compute a new offset")
    assert_true(
        any("sync teleport mode set to follow; next active mv will re-anchor offset" in line for line in log.lines),
        "reanchor log missing",
    )


def test_sync_teleport_proxy_trust_anchor_command() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp 100 200 300")) == b"", "sync tp command should be swallowed")

    stale = rewriter.feed(make_mv(5000.0, 6000.0, 7000.0))
    stale_pos = tuple(round(value, 1) for value in read_mv_pos(stale))
    assert_true(stale_pos == (100.0, 200.0, 300.0), "default far mv should be pinned while waiting")
    _, _, _, _, _, _, anchor, offset, trust_next_anchor, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor is None and offset is None, "default far mv should not lock anchor")
    assert_true(not trust_next_anchor, "trust-next flag should be false before command")

    assert_true(rewriter.feed(make_chat("!pa3 trust-anchor")) == b"", "trust-anchor command should be swallowed")
    _, _, _, _, _, _, anchor, offset, trust_next_anchor, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor is None and offset is None and trust_next_anchor, "trust-anchor should arm next mv")

    trusted = rewriter.feed(make_mv(5000.0, 6000.0, 7000.0))
    trusted_pos = tuple(round(value, 1) for value in read_mv_pos(trusted))
    assert_true(trusted_pos == (100.0, 200.0, 300.0), "trusted anchor mv should align to target")
    _, _, _, _, _, _, anchor, offset, trust_next_anchor, _, _, _, _, _, _, _, _, _, _, _, _, _ = state.sync_snapshot()
    assert_true(anchor == (5000.0, 6000.0, 7000.0), "trusted far mv should lock anchor")
    assert_true(offset == (-4900.0, -5800.0, -6700.0), "trusted far mv should compute follow offset")
    assert_true(not trust_next_anchor, "trust-next flag should clear after locking")

    followed = rewriter.feed(make_mv(5010.0, 6020.0, 7030.0))
    followed_pos = tuple(round(value, 1) for value in read_mv_pos(followed))
    assert_true(followed_pos == (110.0, 220.0, 330.0), "trusted offset should preserve later movement")
    assert_true(
        any("sync teleport will trust the next active mv as the follow anchor" in line for line in log.lines),
        "trust-anchor log missing",
    )


def test_sync_teleport_proxy_where_reports_server_position() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp 100 200 300")) == b"", "sync tp command should be swallowed")
    rewriter.feed(make_mv(10.0, 20.0, 30.0))
    rewriter.feed(make_mv(11.0, 22.0, 33.0))
    assert_true(rewriter.feed(make_chat("!pa3 where")) == b"", "sync where should be swallowed")
    assert_true(
        any(
            "where active=True mode=follow" in line
            and "client_pos=(11.0, 22.0, 33.0)" in line
            and "server_pos=(101.0, 202.0, 303.0)" in line
            and "nearest_egg=" in line
            for line in log.lines
        ),
        "sync where should report last client and rewritten server positions",
    )


def test_sync_teleport_proxy_egg_command_is_movement_only_by_default() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg -25045 18085 260")) == b"",
        "sync egg command should be swallowed",
    )
    assert_true(
        any("egg movement-only sync armed near target=11 blueprint=GoldenEgg1" in line for line in log.lines),
        "egg movement-only arm log missing",
    )

    rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    unchanged_use = rewriter.feed(make_use(680))
    assert_true(unchanged_use == make_use(680), "egg command should not rewrite natural client use by default")
    assert_true(
        any("C->S use target=680; forwarded unchanged" in line for line in log.lines),
        "natural client use should be logged as forwarded unchanged",
    )

    next_mv = rewriter.feed(make_mv(-25044.0, 18086.0, 261.0))
    next_pos = tuple(round(value, 1) for value in read_mv_pos(next_mv))
    assert_true(next_pos == (-25044.0, 18086.0, 261.0), "egg command should still offset-follow mv")

    assert_true(rewriter.feed(make_chat("!pa3 tp -51570 -61215 5020")) == b"", "sync tp command should be swallowed")
    far_use = rewriter.feed(make_use(680))
    assert_true(read_use_target(far_use) == 680, "plain tp should not arm egg use rewrite when no egg is nearby")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg -6101 -10956 10636")) == b"",
        "poster setup command should be swallowed",
    )
    assert_true(
        any("egg movement-only sync armed near BallmerPeakPoster" in line for line in log.lines),
        "poster setup should use movement-only sync",
    )
    assert_true(read_use_target(rewriter.feed(make_use(680))) == 680, "poster setup should not rewrite use")


def test_sync_teleport_proxy_egg_command_does_not_auto_insert_use() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg -25045 18085 260")) == b"",
        "sync egg command should be swallowed",
    )
    for i in range(sync_teleport_proxy.DEFAULT_EGG_AUTO_USE_MOVES + 3):
        wait_payload = rewriter.feed(make_mv(-25045.0 + i, 18085.0, 260.0))
        assert_true(len(wait_payload) == 22, "egg command should only emit rewritten movement")
    assert_true(
        not any("egg auto use armed" in line for line in log.lines),
        "egg command should not arm automatic use",
    )
    assert_true(
        not any("C->S auto use inserted egg target=" in line for line in log.lines),
        "egg command should not insert automatic use",
    )


def test_sync_teleport_proxy_manual_egg_use_command() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg -25045 18085 260")) == b"",
        "sync egg command should be swallowed",
    )
    # Consume the automatically armed use first.
    rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    assert_true(rewriter.feed(make_chat("!pa3 egg-use")) == b"", "manual egg-use command should be swallowed")
    manual_payload = rewriter.feed(make_mv(-25040.0, 18082.0, 260.0))
    assert_true(len(manual_payload) == 116, "manual egg-use should append mv,mv,ee,mv,mv")
    assert_true(read_use_target(manual_payload[66:72]) == 11, "manual inserted use should target GoldenEgg1")
    assert_true(
        any("egg auto use requested on next mv target=11 blueprint=GoldenEgg1" in line for line in log.lines),
        "manual egg-use request log missing",
    )


def test_sync_teleport_proxy_manual_egg_use_named_target() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-use GoldenEgg2 2")) == b"",
        "named manual egg-use command should be swallowed",
    )
    payload = rewriter.feed(make_mv(-51570.0, -61215.0, 5020.0))
    assert_true(len(payload) == 116, "named manual egg-use should append mv,mv,ee,mv,mv")
    assert_true(read_use_target(payload[66:72]) == 12, "named manual egg-use should target GoldenEgg2")
    assert_true(
        any("source=manual" in line and "target=12 blueprint=GoldenEgg2" in line for line in log.lines),
        "named manual egg-use should log explicit target",
    )

    wait_payload = rewriter.feed(make_mv(-51569.0, -61215.0, 5020.0))
    assert_true(len(wait_payload) == 22, "named manual retry should wait for interval")
    wait_payload = rewriter.feed(make_mv(-51568.0, -61215.0, 5020.0))
    assert_true(len(wait_payload) == 22, "named manual retry should wait for interval")
    retry_payload = rewriter.feed(make_mv(-51567.0, -61215.0, 5020.0))
    assert_true(len(retry_payload) == 116, "named manual egg-use should retry requested number of times")
    assert_true(read_use_target(retry_payload[66:72]) == 12, "named manual retry should target GoldenEgg2")

    exhausted = rewriter.feed(make_mv(-51566.0, -61215.0, 5020.0))
    assert_true(len(exhausted) == 22, "named manual egg-use should stop after requested retries")


def test_sync_teleport_proxy_egg_use_prefers_current_server_position() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-use GoldenEgg1 1")) == b"",
        "named manual egg-use command should be swallowed",
    )
    payload = rewriter.feed(make_mv(-24725.0, 18100.0, 310.0))
    assert_true(len(payload) == 116, "manual egg-use should append mv,mv,ee,mv,mv")
    forced_pos = tuple(round(value, 1) for value in read_mv_pos(payload[22:44]))
    assert_true(
        forced_pos == (-24725.0, 18100.0, 310.0),
        "manual egg-use should keep the current server position when it is inside pickup radius",
    )
    assert_true(read_use_target(payload[66:72]) == 11, "manual inserted use should target GoldenEgg1")
    assert_true(
        any(
            "force_source=current-server-pos" in line
            and "force_pos=(-24725.0, 18100.0, 310.0)" in line
            for line in log.lines
        ),
        "manual egg-use should log current-server-pos force source",
    )


def test_sync_teleport_proxy_egg_use_falls_back_to_spawn_position_when_far() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-use GoldenEgg1 1")) == b"",
        "named manual egg-use command should be swallowed",
    )
    payload = rewriter.feed(make_mv(0.0, 0.0, 0.0))
    assert_true(len(payload) == 116, "manual egg-use should append mv,mv,ee,mv,mv")
    forced_pos = tuple(round(value, 1) for value in read_mv_pos(payload[22:44]))
    assert_true(
        forced_pos == (-25045.0, 18085.0, 260.0),
        "manual egg-use should fall back to egg spawn position when current server position is far away",
    )
    assert_true(
        any(
            "force_source=egg-spawn-pos" in line
            and "force_pos=(-25045.0, 18085.0, 260.0)" in line
            for line in log.lines
        ),
        "manual egg-use should log egg-spawn-pos fallback",
    )


def test_sync_teleport_proxy_egg_focus_rewrites_client_use() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-focus GoldenEgg1 2 10")) == b"",
        "egg-focus command should be swallowed",
    )
    rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    rewritten_use = rewriter.feed(make_use(3))
    assert_true(len(rewritten_use) == 94, "egg-focus should rewrite client use with forced movement")
    assert_true(read_use_target(rewritten_use[44:50]) == 11, "egg-focus should target GoldenEgg1")
    assert_true(
        any("egg focus armed target=11 blueprint=GoldenEgg1 uses=2 moves=10" in line for line in log.lines),
        "egg-focus arm log missing",
    )
    assert_true(
        any("C->S use target=3; rewritten to egg target=11 blueprint=GoldenEgg1" in line for line in log.lines),
        "egg-focus rewrite log missing",
    )


def test_sync_teleport_proxy_nearby_egg_does_not_rewrite_client_use_by_default() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    rewriter.feed(make_mv(-25040.0, 18080.0, 260.0))
    fallback_use = rewriter.feed(make_use(680))
    assert_true(
        fallback_use == make_use(680),
        "nearby egg position should not rewrite natural client use by default",
    )
    assert_true(
        not any("nearby egg fallback selected target=11 blueprint=GoldenEgg1" in line for line in log.lines),
        "nearby egg fallback should be disabled by default",
    )


def test_sync_teleport_proxy_manual_egg_at_position() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-at GoldenEgg1 -25000 18100 320 2")) == b"",
        "manual egg-at command should be swallowed",
    )
    payload = rewriter.feed(make_mv(-25020.0, 18120.0, 300.0))
    assert_true(len(payload) == 116, "manual egg-at should append mv,mv,ee,mv,mv")
    forced_pos = tuple(round(value, 1) for value in read_mv_pos(payload[22:44]))
    assert_true(forced_pos == (-25000.0, 18100.0, 320.0), "egg-at should force mv to explicit position")
    assert_true(read_use_target(payload[66:72]) == 11, "egg-at use should target GoldenEgg1")
    assert_true(
        any("source=manual-at" in line and "force_pos=(-25000.0, 18100.0, 320.0)" in line for line in log.lines),
        "manual egg-at should log explicit forced position",
    )


def test_sync_teleport_proxy_manual_egg_at_current_position() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp -25045 18085 260")) == b"", "sync tp command should be swallowed")
    rewriter.feed(make_mv(-25050.0, 18080.0, 270.0))
    rewriter.feed(make_mv(-25040.0, 18090.0, 275.0))
    assert_true(
        rewriter.feed(make_chat("!pa3 egg-at-current GoldenEgg1 2")) == b"",
        "manual egg-at-current command should be swallowed",
    )
    payload = rewriter.feed(make_mv(-25039.0, 18091.0, 276.0))
    assert_true(len(payload) == 116, "manual egg-at-current should append mv,mv,ee,mv,mv")
    forced_pos = tuple(round(value, 1) for value in read_mv_pos(payload[22:44]))
    assert_true(forced_pos == (-25035.0, 18095.0, 265.0), "egg-at-current should force last server position")
    assert_true(read_use_target(payload[66:72]) == 11, "egg-at-current use should target GoldenEgg1")
    assert_true(
        any(
            "source=current-server-pos" in line
            and "force_pos=(-25035.0, 18095.0, 265.0)" in line
            for line in log.lines
        ),
        "manual egg-at-current should log current server forced position",
    )


def test_sync_teleport_proxy_egg_pick_sweep() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp -25045 18085 260")) == b"", "sync tp command should be swallowed")
    rewriter.feed(make_mv(-25050.0, 18080.0, 270.0))
    rewriter.feed(make_mv(-25040.0, 18090.0, 275.0))
    assert_true(
        rewriter.feed(make_chat("!pa3 egg-pick GoldenEgg1 250")) == b"",
        "egg-pick command should be swallowed",
    )
    first_payload = rewriter.feed(make_mv(-25039.0, 18091.0, 276.0))
    assert_true(len(first_payload) == 116, "egg-pick should append first mv,mv,ee,mv,mv sequence")
    first_forced_pos = tuple(round(value, 1) for value in read_mv_pos(first_payload[22:44]))
    assert_true(first_forced_pos == (-25035.0, 18095.0, 265.0), "egg-pick should try current server position first")
    assert_true(read_use_target(first_payload[66:72]) == 11, "egg-pick should target GoldenEgg1")
    second_payload = rewriter.feed(make_mv(-25038.0, 18092.0, 276.0))
    assert_true(len(second_payload) == 22, "egg-pick queue should wait one tick between candidates")
    third_payload = rewriter.feed(make_mv(-25037.0, 18093.0, 276.0))
    assert_true(len(third_payload) == 116, "egg-pick should try another sweep candidate")
    second_forced_pos = tuple(round(value, 1) for value in read_mv_pos(third_payload[22:44]))
    assert_true(second_forced_pos == (-25045.0, 18085.0, 260.0), "egg-pick should include exact egg actor position")
    assert_true(
        any("egg-pick sweep armed target=11 blueprint=GoldenEgg1" in line for line in log.lines),
        "egg-pick arm log missing",
    )
    assert_true(
        any("egg-pick candidate #1" in line and "dist_to_actor=" in line for line in log.lines),
        "egg-pick candidate distance log missing",
    )


def test_sync_teleport_proxy_egg_pick_slow_uses_single_stationary_mv() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp -25045 18085 260")) == b"", "sync tp command should be swallowed")
    rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    assert_true(
        rewriter.feed(make_chat("!pa3 egg-pick-slow GoldenEgg1 250 4")) == b"",
        "egg-pick-slow command should be swallowed",
    )
    first_payload = rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    assert_true(len(first_payload) == 50, "egg-pick-slow should append one mv plus ee")
    assert_true(read_mv_move_bytes(first_payload[22:44]) == b"\x00\x00", "slow forced mv should be stationary")
    assert_true(read_use_target(first_payload[44:50]) == 11, "egg-pick-slow should target GoldenEgg1")
    for i in range(4):
        wait_payload = rewriter.feed(make_mv(-25044.0 + i, 18085.0, 260.0))
        assert_true(len(wait_payload) == 22, "egg-pick-slow should wait configured interval between candidates")
    retry_payload = rewriter.feed(make_mv(-25040.0, 18085.0, 260.0))
    assert_true(len(retry_payload) == 50, "egg-pick-slow should try next candidate after interval")
    assert_true(
        any(
            "egg-pick-slow sweep armed" in line
            and "packet_shape=single-stationary-mv+ee" in line
            and "interval_moves=4" in line
            for line in log.lines
        ),
        "egg-pick-slow arm log missing",
    )


def test_sync_teleport_proxy_egg_replay_uses_historical_mv_ee_shape() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-replay GoldenEgg1 2 4")) == b"",
        "egg-replay command should be swallowed",
    )
    first_payload = rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    assert_true(len(first_payload) == 50, "egg-replay should append one stationary mv plus ee")
    assert_true(read_mv_move_bytes(first_payload[22:44]) == b"\x00\x00", "replay forced mv should be stationary")
    assert_true(read_use_target(first_payload[44:50]) == 11, "egg-replay should target GoldenEgg1")
    assert_true(
        any(
            "egg-replay armed target=11 blueprint=GoldenEgg1" in line
            and "retries=2" in line
            and "interval_moves=4" in line
            and "packet_shape=historical-mv+ee" in line
            for line in log.lines
        ),
        "egg-replay arm log missing",
    )
    assert_true(
        any(
            "C->S egg use sequence" in line
            and "packet_shape=historical-mv+ee" in line
            and "layout=mv*1, ee(11), no-post-mv" in line
            and "reason=replay" in line
            for line in log.lines
        ),
        "egg-replay packet-shape log missing",
    )

    for i in range(4):
        wait_payload = rewriter.feed(make_mv(-25044.0 + i, 18085.0, 260.0))
        assert_true(len(wait_payload) == 22, "egg-replay should wait configured interval between retries")
    retry_payload = rewriter.feed(make_mv(-25040.0, 18085.0, 260.0))
    assert_true(len(retry_payload) == 50, "egg-replay should retry after the configured interval")
    assert_true(read_use_target(retry_payload[44:50]) == 11, "egg-replay retry should target GoldenEgg1")


def test_sync_teleport_proxy_egg_replay_reason_does_not_leak_to_normal_auto_use() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(
        rewriter.feed(make_chat("!pa3 egg-replay GoldenEgg1 2 4")) == b"",
        "egg-replay command should be swallowed",
    )
    assert_true(
        rewriter.feed(make_chat("!pa3 egg-use GoldenEgg1 1")) == b"",
        "egg-use command should replace the pending replay queue",
    )
    payload = rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    assert_true(len(payload) == 116, "normal egg-use should append mv,mv,ee,mv,mv")
    assert_true(read_use_target(payload[66:72]) == 11, "normal egg-use should target GoldenEgg1")
    sequence_lines = [line for line in log.lines if "C->S egg use sequence" in line]
    assert_true(sequence_lines, "normal egg-use should log an egg use sequence")
    assert_true("reason=auto" in sequence_lines[-1], "normal egg-use should reset queued reason to auto")
    assert_true("reason=replay" not in sequence_lines[-1], "replay reason should not leak into normal egg-use")


def test_sync_teleport_proxy_egg_debug_command() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")

    assert_true(rewriter.feed(make_chat("!pa3 tp -25045 18085 260")) == b"", "sync tp command should be swallowed")
    rewriter.feed(make_mv(-25050.0, 18080.0, 270.0))
    rewriter.feed(make_mv(-25040.0, 18090.0, 275.0))
    assert_true(
        rewriter.feed(make_chat("!pa3 egg-debug GoldenEgg1")) == b"",
        "egg-debug command should be swallowed",
    )
    assert_true(
        any(
            "egg-debug target=GoldenEgg1/11" in line
            and "anchor_state=locked" in line
            and "dist_server_to_target=" in line
            and "pickup_radius=1000.0" in line
            for line in log.lines
        ),
        "egg-debug should report target, anchor state, and server distance",
    )


def test_sync_teleport_proxy_learns_dynamic_egg_spawn() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    observer = sync_teleport_proxy.S2CSpawnObserver(state, log)
    observer.feed(make_spawn(3, "Chest", -25100.0, 18100.0, 255.0))
    observer.feed(make_spawn(42, "GoldenEgg1", -25045.0, 18085.0, 260.0))
    assert_true(
        any("S->C learned egg spawn actor=42 blueprint=GoldenEgg1" in line for line in log.lines),
        "dynamic GoldenEgg1 spawn learn log missing",
    )
    actor = state.lookup_actor(3)
    assert_true(actor is not None and actor.blueprint == "Chest", "actor table should remember non-egg spawns")

    rewriter = sync_teleport_proxy.SyncTeleportRewriter(state, log, show_move_every=1, chat_control_prefix="!pa3")
    assert_true(
        rewriter.feed(make_chat("!pa3 egg -25045 18085 260")) == b"",
        "sync egg command should be swallowed after dynamic learn",
    )
    rewriter.feed(make_mv(-25045.0, 18085.0, 260.0))
    natural_use = rewriter.feed(make_use(3))
    assert_true(natural_use == make_use(3), "movement-only egg command should not rewrite dynamic egg use")
    assert_true(
        rewriter.feed(make_chat("!pa3 egg-focus GoldenEgg1 1 10")) == b"",
        "explicit egg-focus command should be swallowed after dynamic learn",
    )
    rewritten_use = rewriter.feed(make_use(3))
    assert_true(read_use_target(rewritten_use[44:50]) == 42, "dynamic egg actor id should override fallback id")
    assert_true(
        any("original_actor=3/Chest" in line and "egg_actor=42/GoldenEgg1" in line for line in log.lines),
        "egg rewrite should log original and rewritten actor metadata",
    )


def test_sync_teleport_proxy_observes_pickup_success_events() -> None:
    state = sync_teleport_proxy.SyncTeleportState(
        force_pos=None,
        active=False,
        auto_enable_target=None,
    )
    log = MemoryLog()
    observer = sync_teleport_proxy.S2CSpawnObserver(state, log)
    observer.feed(make_s2c_string_event(b"pu", "GoldenEgg1"))
    observer.feed(make_add_item_event("GoldenEgg", 1))
    assert_true(
        any('S->C picked up event name="GoldenEgg1"' in line for line in log.lines),
        "observer should log GoldenEgg picked_up_event",
    )
    assert_true(
        any('S->C add item event name="GoldenEgg" count=1' in line for line in log.lines),
        "observer should log GoldenEgg add_item_event",
    )


def test_candidate_generator() -> None:
    args = argparse.Namespace(
        center=(-7894.0, 64482.0, 2663.0),
        radius_x=50.0,
        radius_y=50.0,
        radius_z=30.0,
        step_x=50.0,
        step_y=50.0,
        step_z=30.0,
        axis="xyz",
        within_radius=80.0,
        order="nearest",
        format="commands",
        label="smoke",
        digits=1,
        mark_first=True,
        include_status=True,
        wait_active=30.0,
        pause_seconds=2.0,
    )
    candidates = generate_bear_tree_candidates.make_candidates(args)
    assert_true(len(candidates) == 27, f"unexpected candidate count: {len(candidates)}")
    assert_true(candidates[0].distance == 0, "nearest candidate should be center")
    out = io.StringIO()
    generate_bear_tree_candidates.write_commands(candidates[:2], args, out)
    text = out.getvalue()
    assert_true("note candidate sweep start: smoke" in text, "candidate sweep start missing")
    assert_true("wait-active 30" in text, "wait-active command missing")
    assert_true("mark" in text, "mark-first command missing")
    assert_true("pos -7894 64482 2663" in text, "center pos command missing")
    assert_true("sleep 2" in text, "candidate pause command missing")


def test_analyzer_and_note_writer() -> None:
    sample = "\n".join(
        [
            "[2026-06-30 10:00:00] control set force_pos=(-7894.0, 64482.0, 2663.0)",
            "[2026-06-30 10:00:00] control script start: notes/proxy-smoke-controls.txt",
            "[2026-06-30 10:00:00] control wait-active begin timeout=180.0s",
            "[2026-06-30 10:00:00] control wait-active done elapsed=1.0s",
            "[2026-06-30 10:00:01] control marked home_pos=(-7894.0, 64482.0, 2663.0)",
            "[2026-06-30 10:00:02] control note: candidate 1 tree center",
            "[2026-06-30 10:00:03] control nudged force_pos by (0.0, 50.0, 20.0) -> (-7894.0, 64532.0, 2683.0)",
            "[2026-06-30 10:00:04] control restored force_pos=(-7894.0, 64482.0, 2663.0)",
            "[2026-06-30 10:00:05] control sleep 8.0s",
            "[2026-06-30 10:00:06] control script done: notes/proxy-smoke-controls.txt",
            "",
        ]
    )
    run = analyze_bear_run.parse_run("proxy-smoke.log", sample.splitlines())
    assert_true(run.counters["proxy-note"] == 1, "proxy note counter missing")
    assert_true(run.counters["proxy-mark"] == 1, "proxy mark counter missing")
    assert_true(run.counters["proxy-back"] == 1, "proxy back counter missing")
    assert_true(run.counters["proxy-sleep"] == 1, "proxy sleep counter missing")
    assert_true(run.counters["proxy-wait-active-done"] == 1, "proxy wait-active done counter missing")
    assert_true(run.counters["proxy-script-start"] == 1, "proxy script counter missing")

    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "proxy-smoke.log"
        log_path.write_text(sample, encoding="utf-8")
        args = argparse.Namespace(
            logs=[str(log_path)],
            title="proxy smoke",
            slug="proxy-smoke",
            description="offline proxy control smoke",
            hypothesis=None,
            coordinates=[],
            proxy_command=None,
            logger_command=None,
            control_command=[],
            thresholds=[120, 100, 90, 89, 30, 0],
            out=None,
        )
        note = write_bear_experiment_note.build_note(args)
        assert_true("proxy counters" in note, "note missing proxy counters")
        assert_true("note=`1`" in note, "note missing proxy note count")


def test_tree_scout_analyzer() -> None:
    sample = "\n".join(
        [
            "[logger] interface: 11",
            "[   0.100] S->C initial spawn actor=1 pos=(0.0, 0.0, 0.0)",
            "[   0.200] S->C spawn actor=3 blueprint=BearChest pos=(-7894.0, 64482.0, 2663.0) health=100",
            "[   1.000] C->S move #1 pos=(-8000.0, 64400.0, 2650.0) fwd=0 strafe=0",
            "[   3.000] C->S move #2 pos=(-8001.0, 64401.0, 2650.0) fwd=0 strafe=0",
            "[   5.000] C->S move #3 pos=(-7800.0, 64600.0, 2660.0) fwd=0 strafe=0",
            "[   7.000] C->S move #4 pos=(-7802.0, 64602.0, 2660.0) fwd=0 strafe=0",
            "",
        ]
    )
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "tree-scout.log"
        log_path.write_text(sample, encoding="utf-8")
        log = analyze_tree_scout.read_log(log_path)
    assert_true(len(log.moves) == 4, "tree scout move parsing failed")
    assert_true(log.bear_chest is not None and log.bear_chest[0] == 3, "tree scout BearChest parse failed")
    segments = analyze_tree_scout.stable_segments(
        analyze_tree_scout.idle_segments(log.moves, idle_threshold=0, segment_radius=10),
        min_samples=2,
        min_duration=0,
    )
    assert_true(len(segments) == 2, f"unexpected tree scout segment count: {len(segments)}")


def test_tree_throw_analyzer() -> None:
    sample = "\n".join(
        [
            "[   1.000] C->S move #1 pos=(0.0, -100.0, 10.0) fwd=0 strafe=0",
            "[   1.100] C->S activate \"ZeroCool\" look=(0.0, 90.0, 0.0)",
            "[   1.200] S->C spawn actor=100 blueprint=ZeroCool pos=(0.0, 0.0, 20.0) health=100",
            "[   2.000] C->S move #2 pos=(-100.0, 0.0, 10.0) fwd=0 strafe=0",
            "[   2.100] C->S activate \"ZeroCool\" look=(0.0, 0.0, 0.0)",
            "[   2.200] S->C spawn actor=101 blueprint=ZeroCool pos=(0.0, 0.0, 20.0) health=100",
            "[   3.000] C->S move #3 pos=(100.0, 0.0, 10.0) fwd=0 strafe=0",
            "[   3.100] C->S activate \"ZeroCool\" look=(0.0, 180.0, 0.0)",
            "[   3.200] S->C spawn actor=102 blueprint=ZeroCool pos=(0.0, 0.0, 20.0) health=100",
            "",
        ]
    )
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "tree-throws.log"
        log_path.write_text(sample, encoding="utf-8")
        pairs = analyze_tree_throws.read_throw_pairs(log_path, max_spawn_delay=0.5)
    selected = analyze_tree_throws.filter_pairs(
        pairs,
        argparse.Namespace(
            from_time=None,
            to_time=None,
            stationary_only=True,
            min_offset_xy=80.0,
            max_offset_xy=130.0,
        ),
    )
    clusters = analyze_tree_throws.make_clusters(selected, cluster_radius=3.0)
    fit = analyze_tree_throws.build_fit(clusters)
    assert_true(len(pairs) == 3, "tree throw pair parsing failed")
    assert_true(len(clusters) == 3, f"unexpected throw cluster count: {len(clusters)}")
    assert_true(abs(fit.center_xy[0]) < 1e-6 and abs(fit.center_xy[1]) < 1e-6, "throw ray fit changed")


def test_experiment_planner() -> None:
    args = argparse.Namespace(
        slug="bear-tree-smoke",
        center=(-7894.0, 64482.0, 2663.0),
        interface="9",
        title="Bear tree smoke",
        description="Run Bear mv proxy with tree candidate sweep.",
        hypothesis="Tree interior blocks AK line-of-sight.",
        listen_host="0.0.0.0",
        listen_port=3002,
        remote_host="149.62.44.202",
        remote_port=3002,
        auto_enable_target=None,
        active=False,
        proxy_show_move_every=30,
        logger_show_move_every=5,
        quiet_tshark=False,
        control_script=False,
        radius_x=100.0,
        radius_y=100.0,
        radius_z=60.0,
        step_x=50.0,
        step_y=50.0,
        step_z=30.0,
        axis="xyz",
        within_radius=130.0,
        wait_active=None,
        pause_seconds=8.0,
        format="markdown",
        out=None,
    )
    plan = plan_bear_experiment.write_markdown(args)
    assert_true("logs/bear-tree-smoke-proxy.log" in plan, "planner proxy log missing")
    assert_true("logs/bear-tree-smoke-livelogger.log" in plan, "planner livelogger log missing")
    assert_true("--auto-enable-target" not in plan, "planner should not auto-enable by default")
    assert_true("--control-script" not in plan, "planner should not use a control script by default")
    assert_true("!bear tree" in plan, "planner manual chat guidance missing")
    assert_true("--pause-seconds 8" in plan, "planner pause missing")
    assert_true("generate_bear_tree_candidates.py" in plan, "planner candidate command missing")
    assert_true("analyze_bear_run.py" in plan, "planner analyze command missing")
    assert_true("write_bear_experiment_note.py" in plan, "planner note command missing")

    args.auto_enable_target = 3
    args.control_script = True
    args.wait_active = 180.0
    auto_plan = plan_bear_experiment.write_markdown(args)
    assert_true("notes/bear-tree-smoke-controls.txt" in auto_plan, "planner control script missing")
    assert_true("--control-script notes/bear-tree-smoke-controls.txt" in auto_plan, "planner proxy control script flag missing")
    assert_true("--auto-enable-target 3" in auto_plan, "planner explicit auto-enable missing")
    assert_true("--wait-active 180" in auto_plan, "planner explicit wait-active missing")


def test_known_logs() -> None:
    bear_log = ROOT / "logs" / "bear_with_ak.log"
    if not bear_log.exists():
        return
    run = analyze_bear_run.read_runs([str(bear_log)])[0]
    assert_true(
        analyze_bear_run.verdict(run) == "failed after AK phase: player killed by AKRifle",
        "bear_with_ak verdict changed",
    )


def test_fire_ice_conversion_estimator() -> None:
    observer = sync_teleport_proxy.S2CTelemetryObserver(None, MemoryLog())
    _expression, converted, overflow = observer._fire_heal_conversion_at(520_574)
    assert_true(converted == 14_107_414 and not overflow, "in-range float32 heal estimate changed")

    expression, converted, overflow = observer._fire_heal_conversion_at(14_627_988)
    assert_true(expression > sync_teleport_proxy.INT32_MAX, "conversion input should exceed int32")
    assert_true(converted == sync_teleport_proxy.INT32_MIN and overflow, "cvttss2si overflow must yield INT_MIN")

    hits, pre_conversion_health, _expression = observer._estimate_fire_hits_to_conversion_overflow(10_040)
    assert_true(hits == 56, "successful health chain should need 56 fire conversions after 10040")
    assert_true(pre_conversion_health == 14_627_988, "conversion-overflow pre-health changed")


def main() -> int:
    tests = [
        test_livelogger_initial_spawn_alignment,
        test_proxy_rewriter,
        test_shared_state_controls,
        test_proxy_control_commands,
        test_proxy_chat_controls,
        test_sync_teleport_proxy_chat_controls,
        test_sync_teleport_proxy_connection_reset_clears_offset,
        test_sync_teleport_proxy_waits_for_nearby_follow_anchor,
        test_sync_teleport_proxy_reanchor_command,
        test_sync_teleport_proxy_trust_anchor_command,
        test_sync_teleport_proxy_where_reports_server_position,
        test_sync_teleport_proxy_egg_command_is_movement_only_by_default,
        test_sync_teleport_proxy_egg_command_does_not_auto_insert_use,
        test_sync_teleport_proxy_manual_egg_use_command,
        test_sync_teleport_proxy_manual_egg_use_named_target,
        test_sync_teleport_proxy_egg_use_prefers_current_server_position,
        test_sync_teleport_proxy_egg_use_falls_back_to_spawn_position_when_far,
        test_sync_teleport_proxy_egg_focus_rewrites_client_use,
        test_sync_teleport_proxy_nearby_egg_does_not_rewrite_client_use_by_default,
        test_sync_teleport_proxy_manual_egg_at_position,
        test_sync_teleport_proxy_manual_egg_at_current_position,
        test_sync_teleport_proxy_egg_pick_sweep,
        test_sync_teleport_proxy_egg_pick_slow_uses_single_stationary_mv,
        test_sync_teleport_proxy_egg_replay_uses_historical_mv_ee_shape,
        test_sync_teleport_proxy_egg_replay_reason_does_not_leak_to_normal_auto_use,
        test_sync_teleport_proxy_egg_debug_command,
        test_sync_teleport_proxy_learns_dynamic_egg_spawn,
        test_sync_teleport_proxy_observes_pickup_success_events,
        test_candidate_generator,
        test_analyzer_and_note_writer,
        test_tree_scout_analyzer,
        test_tree_throw_analyzer,
        test_experiment_planner,
        test_known_logs,
        test_fire_ice_conversion_estimator,
    ]
    for test in tests:
        test()
        print(f"ok {test.__name__}")

    print("all bear helper smoke tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
