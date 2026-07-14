#!/usr/bin/env python3
"""LEGACY DIAGNOSTIC TOOL for synchronized teleport experiments.

The documented Egg Hunter route is DLL-only and does not require this proxy.
This file preserves earlier offset-follow/use-rewrite experiments and the later
Fire and Ice telemetry helpers. In the historical design, the companion DLL
called ``Actor::SetPosition`` while this proxy watched the same chat command and
rewrote subsequent C->S ``mv`` packets.
"""

from __future__ import annotations

import argparse
import importlib.util
import math
import struct
import sys
import threading
from dataclasses import dataclass
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
BEAR_PROXY_PATH = REPO_ROOT / "challenges" / "03-unbearable-revenge" / "bear_mv_proxy.py"

if "bear_mv_proxy" in sys.modules:
    bear_mv_proxy = sys.modules["bear_mv_proxy"]
else:
    spec = importlib.util.spec_from_file_location("bear_mv_proxy", BEAR_PROXY_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {BEAR_PROXY_PATH}")
    bear_mv_proxy = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = bear_mv_proxy
    spec.loader.exec_module(bear_mv_proxy)


DEFAULT_REMOTE_HOST = bear_mv_proxy.DEFAULT_REMOTE_HOST
DEFAULT_PORT = bear_mv_proxy.DEFAULT_PORT
DEFAULT_LOG_DIR = REPO_ROOT / "logs"
MAX_EGG_TARGET_DISTANCE = 5000.0
DEFAULT_EGG_USE_REWRITE_COUNT = 5
DEFAULT_EGG_USE_HOLD_MOVES = 20
EGG_USE_FORCED_MV_BEFORE = 2
EGG_USE_FORCED_MV_AFTER = 2
DEFAULT_EGG_AUTO_USE_MOVES = 8
DEFAULT_EGG_AUTO_USE_RETRIES = 8
DEFAULT_EGG_MANUAL_USE_RETRIES = 5
DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES = 2
DEFAULT_EGG_SLOW_PICK_INTERVAL_MOVES = 8
DEFAULT_EGG_REPLAY_RETRIES = 1
DEFAULT_EGG_REPLAY_INTERVAL_MOVES = 8
DEFAULT_EGG_FOCUS_USES = 30
DEFAULT_EGG_FOCUS_MOVES = 180
DEFAULT_EGG_PICK_SWEEP_RADIUS = 350.0
MAX_EGG_PICK_SWEEP_CANDIDATES = 20
DEFAULT_FOLLOW_ANCHOR_MAX_DISTANCE = 2500.0
EGG_PICKUP_RADIUS = 1000.0
INT32_MAX = 2_147_483_647
INT32_MIN = -2_147_483_648
MAGMAROK_MAX_HEALTH = 10_000
MAGMAROK_HEAL_TRIGGER_HEALTH = 5_000
MAGMAROK_SELF_HEAL_AMOUNT = 4_975
MAGMAROK_PRE_SELF_HEAL_TARGET = MAGMAROK_MAX_HEALTH - MAGMAROK_SELF_HEAL_AMOUNT + 1
MAGMAROK_SELF_HEAL_MIN_DELTA = 4_000
MAGMAROK_DEFAULT_WINDOW_FIRE_HEAL = 12
MAGMAROK_DEFAULT_FULL_FIRE_HEAL = 24
MAGMAROK_FIRE_DAMAGE = 25
MAGMAROK_FIRE_HEAL_SCALE = MAGMAROK_FIRE_DAMAGE * 4
MAGMAROK_TRIGGER_HINT_HEALTH = 5_500
MAGMAROK_DAMAGE_SAMPLE_LIMIT = 8
MAGMAROK_FIRE_SAMPLE_LIMIT = 8


class BossOnlyLog:
    """Filter a shared proxy log down to Fire/Ice boss health lines."""

    def __init__(self, inner: bear_mv_proxy.Log):
        self.inner = inner
        self.path = inner.path

    def write(self, message: str) -> None:
        if message.startswith("fire-ice boss "):
            self.inner.write(message)

    def close(self) -> None:
        self.inner.close()


@dataclass(frozen=True)
class EggTarget:
    blueprint: str
    actor_id: int
    pos: tuple[float, float, float]
    use_rewrite: bool = True
    explicit_force: bool = False


@dataclass(frozen=True)
class ActorInfo:
    actor_id: int
    blueprint: str
    pos: tuple[float, float, float]


# Observed from our own S->C actor_spawn logs at connection startup. A more
# general future proxy could learn these from mk events on the live S->C stream.
EGG_TARGETS = (
    EggTarget("GoldenEgg1", 11, (-25045.0, 18085.0, 260.0)),
    EggTarget("GoldenEgg2", 12, (-51570.0, -61215.0, 5020.0)),
    EggTarget("GoldenEgg3", 13, (24512.0, 69682.0, 2659.0)),
    EggTarget("GoldenEgg4", 14, (60453.0, -17409.0, 2939.0)),
    EggTarget("GoldenEgg5", 15, (1522.0, 14966.0, 7022.0)),
    EggTarget("GoldenEgg6", 16, (11604.0, -13131.0, 411.0)),
    EggTarget("GoldenEgg7", 17, (-72667.0, -53567.0, 1645.0)),
    EggTarget("GoldenEgg8", 18, (48404.0, 28117.0, 704.0)),
    EggTarget("GoldenEgg9", 19, (65225.0, -5740.0, 4928.0)),
    EggTarget("BallmerPeakEgg", 20, (-2778.0, -11035.0, 10504.0)),
    EggTarget("BallmerPeakPoster", 21, (-6101.0, -10956.0, 10636.0), use_rewrite=False),
)


def nearest_egg_target(
    pos: tuple[float, float, float],
    max_distance: float = MAX_EGG_TARGET_DISTANCE,
    targets: tuple[EggTarget, ...] = EGG_TARGETS,
) -> tuple[EggTarget | None, float]:
    best = min(
        targets,
        key=lambda target: (
            (target.pos[0] - pos[0]) ** 2
            + (target.pos[1] - pos[1]) ** 2
            + (target.pos[2] - pos[2]) ** 2
        ),
    )
    distance = math.sqrt(
        (best.pos[0] - pos[0]) ** 2 + (best.pos[1] - pos[1]) ** 2 + (best.pos[2] - pos[2]) ** 2
    )
    if distance > max_distance:
        return None, distance
    return best, distance


def distance3(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2)


def unique_positions(
    positions: list[tuple[float, float, float]],
    limit: int = MAX_EGG_PICK_SWEEP_CANDIDATES,
) -> list[tuple[float, float, float]]:
    seen: set[tuple[float, float, float]] = set()
    out: list[tuple[float, float, float]] = []
    for pos in positions:
        key = (round(pos[0], 1), round(pos[1], 1), round(pos[2], 1))
        if key in seen:
            continue
        seen.add(key)
        out.append(pos)
        if len(out) >= limit:
            break
    return out


def anchor_state_text(active: bool, follow: bool, offset: tuple[float, float, float] | None) -> str:
    if active and follow:
        return "locked" if offset is not None else "waiting"
    if active:
        return "fixed"
    return "inactive"


def choose_pickup_force_pos(
    egg_target: EggTarget,
    server_pos: tuple[float, float, float] | None,
) -> tuple[tuple[float, float, float], str, float | None]:
    """Prefer the current server-side standing point when it is already usable."""
    if egg_target.explicit_force:
        server_distance = distance3(server_pos, egg_target.pos) if server_pos is not None else None
        return egg_target.pos, "explicit-force-pos", server_distance
    if server_pos is not None:
        server_distance = distance3(server_pos, egg_target.pos)
        if server_distance <= EGG_PICKUP_RADIUS:
            return server_pos, "current-server-pos", server_distance
        return egg_target.pos, "egg-spawn-pos", server_distance
    return egg_target.pos, "egg-spawn-pos", None


def make_pick_sweep_targets(
    target: EggTarget,
    server_pos: tuple[float, float, float] | None,
    radius: float = DEFAULT_EGG_PICK_SWEEP_RADIUS,
) -> list[EggTarget]:
    radius = max(0.0, radius)
    offsets = [
        (0.0, 0.0),
        (radius, 0.0),
        (-radius, 0.0),
        (0.0, radius),
        (0.0, -radius),
        (radius, radius),
        (radius, -radius),
        (-radius, radius),
        (-radius, -radius),
    ]
    z_values = [target.pos[2]]
    if server_pos is not None and abs(server_pos[2] - target.pos[2]) > 1.0:
        z_values.append(server_pos[2])

    raw_positions: list[tuple[float, float, float]] = []
    if server_pos is not None:
        raw_positions.append(server_pos)
    for dx, dy in offsets:
        for z in z_values:
            raw_positions.append((target.pos[0] + dx, target.pos[1] + dy, z))

    return [
        EggTarget(target.blueprint, target.actor_id, pos, target.use_rewrite, explicit_force=True)
        for pos in unique_positions(raw_positions)
    ]


def target_queue_text(
    pending_auto_use_target: EggTarget | None,
    pending_auto_use_queue: tuple[EggTarget, ...],
    pending_auto_use_after_moves: int,
    pending_auto_use_retries: int,
    pending_auto_use_interval_moves: int,
) -> str:
    if pending_auto_use_queue:
        first = pending_auto_use_queue[0]
        return (
            f"queue[{len(pending_auto_use_queue)}] next={first.blueprint}/{first.actor_id} "
            f"pos={bear_mv_proxy.fmt_pos(first.pos)} "
            f"after_moves={pending_auto_use_after_moves} retries={pending_auto_use_retries} "
            f"interval={pending_auto_use_interval_moves}"
        )
    if pending_auto_use_target is not None:
        return (
            f"{pending_auto_use_target.blueprint}/{pending_auto_use_target.actor_id} "
            f"after_moves={pending_auto_use_after_moves} retries={pending_auto_use_retries} "
            f"interval={pending_auto_use_interval_moves}"
        )
    return "(none)"


def actor_info_text(actor: ActorInfo | None, server_pos: tuple[float, float, float] | None = None) -> str:
    if actor is None:
        return "(unknown)"
    distance_text = ""
    if server_pos is not None:
        distance_text = f" dist_server={distance3(server_pos, actor.pos):.1f}"
    return f"{actor.actor_id}/{actor.blueprint} pos={bear_mv_proxy.fmt_pos(actor.pos)}{distance_text}"


def log_egg_debug(state: SyncTeleportState, log: bear_mv_proxy.Log, target: EggTarget) -> None:
    if not hasattr(state, "egg_debug_snapshot"):
        log.write("egg-debug ignored: current state does not support debug snapshots")
        return

    (
        client_pos,
        server_pos,
        active,
        follow,
        anchor,
        offset,
        pending_egg_target,
        pending_egg_uses,
        focus_egg_target,
        focus_egg_uses,
        focus_egg_moves,
        pending_auto_use_target,
        pending_auto_use_queue,
        pending_auto_use_after_moves,
        pending_auto_use_retries,
        pending_auto_use_interval_moves,
        egg_hold_pos,
        egg_hold_moves,
        egg_hold_label,
        anchor_state,
        server_distance,
        hold_distance,
    ) = state.egg_debug_snapshot(target)

    client_text = bear_mv_proxy.fmt_pos(client_pos) if client_pos is not None else "(none)"
    server_text = bear_mv_proxy.fmt_pos(server_pos) if server_pos is not None else "(none)"
    anchor_text = bear_mv_proxy.fmt_pos(anchor) if anchor is not None else "(none)"
    offset_text = bear_mv_proxy.fmt_pos(offset) if offset is not None else "(none)"
    server_distance_text = f"{server_distance:.1f}" if server_distance is not None else "(none)"
    hold_distance_text = f"{hold_distance:.1f}" if hold_distance is not None else "(none)"
    pending_text = (
        f"{pending_egg_target.blueprint}/{pending_egg_target.actor_id} remaining={pending_egg_uses}"
        if pending_egg_target is not None
        else "(none)"
    )
    focus_text = (
        f"{focus_egg_target.blueprint}/{focus_egg_target.actor_id} "
        f"uses={focus_egg_uses} moves={focus_egg_moves}"
        if focus_egg_target is not None
        else "(none)"
    )
    auto_text = target_queue_text(
        pending_auto_use_target,
        pending_auto_use_queue,
        pending_auto_use_after_moves,
        pending_auto_use_retries,
        pending_auto_use_interval_moves,
    )
    hold_text = (
        f"{egg_hold_label} remaining_mv={egg_hold_moves} pos={bear_mv_proxy.fmt_pos(egg_hold_pos)}"
        if egg_hold_pos is not None and egg_hold_label is not None
        else "(none)"
    )

    target_actor = state.lookup_actor(target.actor_id) if hasattr(state, "lookup_actor") else None
    target_actor_text = actor_info_text(target_actor, server_pos)

    log.write(
        f"egg-debug target={target.blueprint}/{target.actor_id} "
        f"target_pos={bear_mv_proxy.fmt_pos(target.pos)} "
        f"target_actor={target_actor_text} "
        f"active={active} mode={'follow' if follow else 'fixed'} anchor_state={anchor_state} "
        f"client_pos={client_text} server_pos={server_text} "
        f"anchor={anchor_text} offset={offset_text} "
        f"dist_server_to_target={server_distance_text} pickup_radius={EGG_PICKUP_RADIUS:.1f} "
        f"pending_egg_use={pending_text} focus_egg={focus_text} "
        f"pending_auto_use={auto_text} egg_hold={hold_text} "
        f"dist_hold_to_target={hold_distance_text}"
    )


class S2CTelemetryObserver:
    """Best-effort S->C scanner for pickup evidence and Magmarok health telemetry."""

    def __init__(
        self,
        state: "SyncTeleportState",
        log: bear_mv_proxy.Log,
        *,
        fire_ice: bool = True,
    ):
        self.state = state
        self.log = log
        self.buf = bytearray()
        self.logged: set[tuple[str, int]] = set()
        self.fire_ice = fire_ice
        self.magmarok_actor_id: int | None = None
        self.magmarok_wire_health: int | None = None
        self.magmarok_internal_est_health: int | None = None
        self.magmarok_damage_samples: list[int] = []
        self.magmarok_fire_heal_samples: list[int] = []
        self.magmarok_fire_full_base_samples: list[int] = []
        self.magmarok_visible_cap_repeats = 0
        self.magmarok_seen_overmax = False

    def feed(self, chunk: bytes) -> None:
        self.buf.extend(chunk)
        while self.buf:
            next_idx = self._find_next_relevant_tag()
            if next_idx < 0:
                if len(self.buf) > 1:
                    del self.buf[:-1]
                return
            if next_idx:
                del self.buf[:next_idx]
            parsed = self._parse_one_relevant()
            if parsed is None:
                return
            if parsed <= 0:
                del self.buf[:1]
            else:
                del self.buf[:parsed]

    def _find_next_relevant_tag(self) -> int:
        tags = [b"mk", b"pu", b"cp", b"ev"]
        if self.fire_ice:
            tags.append(b"++")
        candidates = [idx for tag in tags if (idx := self.buf.find(tag)) >= 0]
        return min(candidates) if candidates else -1

    def _parse_one_relevant(self) -> int | None:
        if len(self.buf) < 2:
            return None
        tag = bytes(self.buf[:2])
        if tag == b"mk":
            return self._parse_spawn()
        if tag == b"pu":
            return self._parse_picked_up()
        if tag == b"cp":
            return self._parse_add_item()
        if tag == b"ev":
            return self._parse_display_event()
        if self.fire_ice and tag == b"++":
            return self._parse_health_update()
        return 0

    def _parse_spawn(self) -> int | None:
        if len(self.buf) < 13:
            return None

        name_len = bear_mv_proxy.le16(self.buf, 11)
        if name_len <= 0 or name_len > 256:
            return 0
        length = 35 + name_len
        if len(self.buf) < length:
            return None

        blueprint_bytes = bytes(self.buf[13 : 13 + name_len])
        if any(value < 32 or value >= 127 for value in blueprint_bytes):
            return 0

        blueprint = blueprint_bytes.decode("ascii", errors="replace")
        actor_id = bear_mv_proxy.le32(self.buf, 2)
        pos = (
            bear_mv_proxy.f32(self.buf, 13 + name_len),
            bear_mv_proxy.f32(self.buf, 17 + name_len),
            bear_mv_proxy.f32(self.buf, 21 + name_len),
        )
        health = bear_mv_proxy.le32(self.buf, 31 + name_len)
        if hasattr(self.state, "learn_actor_spawn"):
            self.state.learn_actor_spawn(blueprint, actor_id, pos)
        target = self.state.learn_egg_spawn(blueprint, actor_id, pos)
        if target is not None and (target.blueprint, target.actor_id) not in self.logged:
            self.logged.add((target.blueprint, target.actor_id))
            self.log.write(
                f"S->C learned egg spawn actor={target.actor_id} "
                f"blueprint={target.blueprint} pos={bear_mv_proxy.fmt_pos(target.pos)}"
            )
        if self.fire_ice and blueprint == "Magmarok":
            previous_actor_id = self.magmarok_actor_id
            previous_seen_overmax = self.magmarok_seen_overmax
            if previous_actor_id is not None and previous_actor_id != actor_id:
                self.log.write(
                    f"fire-ice boss actor-reset previous_actor={previous_actor_id} "
                    f"new_actor={actor_id} reason=new-magmarok-spawn "
                    f"previous_overmax={'yes' if previous_seen_overmax else 'no'}"
                )
            self.magmarok_actor_id = actor_id
            self.magmarok_wire_health = health
            self.magmarok_internal_est_health = health
            self.magmarok_damage_samples.clear()
            self.magmarok_fire_heal_samples.clear()
            self.magmarok_fire_full_base_samples.clear()
            self.magmarok_visible_cap_repeats = 0
            self.magmarok_seen_overmax = health > MAGMAROK_MAX_HEALTH
            self.log.write(
                f"fire-ice boss detected actor={actor_id} blueprint=Magmarok "
                f"pos={bear_mv_proxy.fmt_pos(pos)} max_health={health} "
                f"self_heal_trigger=<{MAGMAROK_HEAL_TRIGGER_HEALTH} "
                f"self_heal=+{MAGMAROK_SELF_HEAL_AMOUNT} "
                f"need_pre_self_heal>={MAGMAROK_PRE_SELF_HEAL_TARGET} "
                "mode=health-only"
            )
        return length

    def _parse_health_update(self) -> int | None:
        if len(self.buf) < 10:
            return None
        actor_id = bear_mv_proxy.le32(self.buf, 2)
        raw_health = bear_mv_proxy.le32(self.buf, 6)
        signed_health = raw_health if raw_health < 0x80000000 else raw_health - 0x100000000
        if self.fire_ice and actor_id == self.magmarok_actor_id:
            self._log_magmarok_health(raw_health, signed_health)
        return 10

    def _parse_picked_up(self) -> int | None:
        parsed = self._read_string(2)
        if parsed is None:
            return None
        text, used = parsed
        if self._is_interesting_pickup_name(text):
            self.log.write(f'S->C picked up event name="{text}"')
        return 2 + used

    def _parse_add_item(self) -> int | None:
        parsed = self._read_string(2)
        if parsed is None:
            return None
        name, used = parsed
        length = 2 + used + 4
        if len(self.buf) < length:
            return None
        count = bear_mv_proxy.le32(self.buf, 2 + used)
        if self._is_interesting_pickup_name(name) or "Egg" in name or "Flag" in name:
            self.log.write(f'S->C add item event name="{name}" count={count}')
        return length

    def _parse_display_event(self) -> int | None:
        title_parsed = self._read_string(2)
        if title_parsed is None:
            return None
        title, used1 = title_parsed
        msg_parsed = self._read_string(2 + used1)
        if msg_parsed is None:
            return None
        msg, used2 = msg_parsed
        if (
            self._is_interesting_pickup_name(title)
            or self._is_interesting_pickup_name(msg)
            or "Achievement" in title
            or "Achievement" in msg
            or "Flag" in title
            or "Flag" in msg
        ):
            self.log.write(f'S->C display event title="{title}" message="{msg}"')
        return 2 + used1 + used2

    def _read_string(self, off: int, max_len: int = 4096) -> tuple[str, int] | None:
        if len(self.buf) < off + 2:
            return None
        n = bear_mv_proxy.le16(self.buf, off)
        if n > max_len:
            return ("", 0)
        length = 2 + n
        if len(self.buf) < off + length:
            return None
        text = bytes(self.buf[off + 2 : off + 2 + n]).decode("ascii", errors="replace")
        return text, length

    @staticmethod
    def _is_interesting_pickup_name(text: str) -> bool:
        return any(token in text for token in ("GoldenEgg", "BallmerPeak", "AllGoldenEggs", "EggHunter"))

    def _log_magmarok_health(self, raw_health: int, signed_health: int) -> None:
        previous = self.magmarok_wire_health
        self.magmarok_wire_health = raw_health
        delta = raw_health - previous if previous is not None else 0

        if delta < 0:
            self._remember_sample(self.magmarok_damage_samples, -delta, MAGMAROK_DAMAGE_SAMPLE_LIMIT)

        if raw_health < MAGMAROK_HEAL_TRIGGER_HEALTH:
            phase = "below-half/self-heal-window"
        elif raw_health < MAGMAROK_PRE_SELF_HEAL_TARGET:
            phase = "short-of-pre-self-heal-target"
        elif raw_health <= MAGMAROK_MAX_HEALTH:
            phase = "ready-for-self-heal" if raw_health < MAGMAROK_MAX_HEALTH else "visible-cap-on-wire"
        else:
            phase = "above-max-on-wire"

        if raw_health > MAGMAROK_MAX_HEALTH:
            self.magmarok_seen_overmax = True

        if delta == MAGMAROK_SELF_HEAL_AMOUNT:
            over_after_self_heal = max(0, raw_health - MAGMAROK_MAX_HEALTH)
            pre_self_heal = previous if previous is not None else raw_health - delta
            short_by = max(0, MAGMAROK_PRE_SELF_HEAL_TARGET - pre_self_heal)
            self.magmarok_internal_est_health = raw_health
            self.log.write(
                f"fire-ice boss self-heal actor={self.magmarok_actor_id} "
                f"pre={pre_self_heal} post={signed_health} raw={raw_health} "
                f"delta={delta:+d} target_pre>={MAGMAROK_PRE_SELF_HEAL_TARGET} "
                f"short_by={short_by} over_max={over_after_self_heal} phase={phase} "
                f"{self._overflow_hint()}"
            )
            return

        if delta > 0 and (raw_health > MAGMAROK_MAX_HEALTH or (previous or 0) > MAGMAROK_MAX_HEALTH):
            expected = self._fire_heal_amount_at(previous) if previous is not None else 0
            self.magmarok_internal_est_health = raw_health
            self.log.write(
                f"fire-ice boss fire-heal-overmax actor={self.magmarok_actor_id} "
                f"pre={previous} post={signed_health} raw={raw_health} "
                f"delta={delta:+d} expected_delta~={expected} phase={phase} "
                f"{self._overflow_hint()}"
            )
            return

        if 0 < delta < MAGMAROK_SELF_HEAL_MIN_DELTA:
            if previous is not None and previous > 0:
                full_base = max(1, round(delta * MAGMAROK_MAX_HEALTH / previous))
                self._remember_sample(
                    self.magmarok_fire_full_base_samples,
                    full_base,
                    MAGMAROK_FIRE_SAMPLE_LIMIT,
                )
            if raw_health > MAGMAROK_MAX_HEALTH:
                self.magmarok_seen_overmax = True

        if 0 < delta < MAGMAROK_SELF_HEAL_MIN_DELTA and raw_health < MAGMAROK_MAX_HEALTH:
            self._remember_sample(self.magmarok_fire_heal_samples, delta, MAGMAROK_FIRE_SAMPLE_LIMIT)
            self.magmarok_internal_est_health = raw_health
            short_by = max(0, MAGMAROK_PRE_SELF_HEAL_TARGET - raw_health)
            fire_hits_needed = self._ceil_div(short_by, self._window_fire_heal_estimate()) if short_by else 0
            self.log.write(
                f"fire-ice boss fire-heal-candidate actor={self.magmarok_actor_id} "
                f"pre={previous} post={signed_health} raw={raw_health} delta={delta:+d} "
                f"target_pre>={MAGMAROK_PRE_SELF_HEAL_TARGET} short_by={short_by} "
                f"fire_hits_to_target~={fire_hits_needed} phase={phase} {self._overflow_hint()}"
            )
            return

        if raw_health == MAGMAROK_MAX_HEALTH and previous == MAGMAROK_MAX_HEALTH:
            self.magmarok_visible_cap_repeats += 1
            if self.magmarok_visible_cap_repeats <= 5 or self.magmarok_visible_cap_repeats % 10 == 0:
                if self.magmarok_seen_overmax:
                    if self.magmarok_internal_est_health is None:
                        self.magmarok_internal_est_health = MAGMAROK_MAX_HEALTH
                    _expression, estimated_heal, conversion_overflow = self._fire_heal_conversion_at(
                        self.magmarok_internal_est_health
                    )
                    if not conversion_overflow:
                        self.magmarok_internal_est_health += estimated_heal
                    self.log.write(
                        f"fire-ice boss visible-cap actor={self.magmarok_actor_id} "
                        f"wire={signed_health} raw={raw_health} repeat={self.magmarok_visible_cap_repeats} "
                        f"{self._overflow_hint()}"
                    )
                else:
                    self.log.write(
                        f"fire-ice boss repeated-max actor={self.magmarok_actor_id} "
                        f"wire={signed_health} raw={raw_health} repeat={self.magmarok_visible_cap_repeats} "
                        "conversion-estimate=pending-overmax"
                    )
            return

        if raw_health >= MAGMAROK_PRE_SELF_HEAL_TARGET and previous is not None and previous < MAGMAROK_PRE_SELF_HEAL_TARGET:
            self.magmarok_internal_est_health = raw_health
            self.log.write(
                f"fire-ice boss crossed pre-self-heal target actor={self.magmarok_actor_id} "
                f"wire={signed_health} raw={raw_health} target>={MAGMAROK_PRE_SELF_HEAL_TARGET} "
                f"delta={delta:+d} fire_hits_to_target~=0 phase={phase} {self._overflow_hint()}"
            )
        elif (
            previous is None
            or delta
            or raw_health < MAGMAROK_PRE_SELF_HEAL_TARGET
            or raw_health > MAGMAROK_MAX_HEALTH
        ):
            self.magmarok_internal_est_health = raw_health
            damage_hint = ""
            if MAGMAROK_HEAL_TRIGGER_HEALTH <= raw_health <= MAGMAROK_TRIGGER_HINT_HEALTH:
                damage_hint = f" {self._damage_hint(raw_health)}"
            self.log.write(
                f"fire-ice boss health actor={self.magmarok_actor_id} "
                f"wire={signed_health} raw={raw_health} delta={delta:+d} "
                f"pct={raw_health / MAGMAROK_MAX_HEALTH:.2%} phase={phase}{damage_hint} "
                f"{self._overflow_hint()}"
            )

    @staticmethod
    def _remember_sample(samples: list[int], value: int, limit: int) -> None:
        if value <= 0:
            return
        samples.append(value)
        if len(samples) > limit:
            del samples[:-limit]

    @staticmethod
    def _ceil_div(numerator: int, denominator: int) -> int:
        if numerator <= 0:
            return 0
        return math.ceil(numerator / max(1, denominator))

    @staticmethod
    def _median_int(samples: list[int], default: int) -> int:
        if not samples:
            return default
        ordered = sorted(samples)
        return max(1, ordered[len(ordered) // 2])

    def _damage_estimate(self) -> int:
        return self._median_int(self.magmarok_damage_samples, MAGMAROK_DEFAULT_FULL_FIRE_HEAL)

    def _window_fire_heal_estimate(self) -> int:
        return self._median_int(self.magmarok_fire_heal_samples, MAGMAROK_DEFAULT_WINDOW_FIRE_HEAL)

    def _full_fire_heal_estimate(self) -> int:
        return max(
            MAGMAROK_DEFAULT_FULL_FIRE_HEAL,
            self._median_int(self.magmarok_fire_full_base_samples, MAGMAROK_DEFAULT_FULL_FIRE_HEAL),
        )

    @staticmethod
    def _float32(value: float) -> float:
        return struct.unpack("<f", struct.pack("<f", value))[0]

    def _fire_heal_conversion_at(self, health: int) -> tuple[float, int, bool]:
        """Model the binary32 expression and 32-bit ``cvttss2si`` conversion."""

        health_f = self._float32(max(0.0, float(health)))
        ratio = self._float32(health_f / self._float32(float(MAGMAROK_MAX_HEALTH)))
        cubic = self._float32(self._float32(ratio * ratio) * ratio)
        expression = self._float32(
            self._float32(cubic * self._float32(float(MAGMAROK_FIRE_DAMAGE)))
            * self._float32(4.0)
        )
        if not math.isfinite(expression) or expression < INT32_MIN or expression >= 2_147_483_648:
            return expression, INT32_MIN, True
        return expression, int(expression), False

    def _fire_heal_amount_at(self, health: int) -> int:
        _expression, converted, _conversion_overflow = self._fire_heal_conversion_at(health)
        return converted

    def _damage_hint(self, raw_health: int) -> str:
        damage = self._damage_estimate()
        to_trigger = max(0, raw_health - (MAGMAROK_HEAL_TRIGGER_HEALTH - 1))
        hits_to_trigger = self._ceil_div(to_trigger, damage)
        predicted_after = raw_health - hits_to_trigger * damage if hits_to_trigger else raw_health
        return (
            f"damage_hint threshold<5000 dmg_est={damage} "
            f"damage_hits_to_healing~={hits_to_trigger} predicted_after~={predicted_after}"
        )

    def _overflow_hint(self) -> str:
        estimate = self.magmarok_internal_est_health
        if estimate is None:
            estimate = self.magmarok_wire_health
        if estimate is None:
            return "conversion-estimate unavailable"
        if not self.magmarok_seen_overmax and estimate <= MAGMAROK_MAX_HEALTH:
            return (
                "conversion-estimate pending-overmax "
                f"fire_model=float32-cubic-cvttss2si damage={MAGMAROK_FIRE_DAMAGE} "
                f"scale={MAGMAROK_FIRE_HEAL_SCALE}"
            )
        hits, pre_conversion_health, expression = self._estimate_fire_hits_to_conversion_overflow(estimate)
        return (
            f"conversion-estimate est_health~={estimate} "
            f"fire_model=float32-cubic-cvttss2si damage={MAGMAROK_FIRE_DAMAGE} "
            f"scale={MAGMAROK_FIRE_HEAL_SCALE} "
            f"fire_hits_to_cvttss2si_overflow~={hits} "
            f"pre_conversion_health~={pre_conversion_health} heal_float32~={expression:.9g}"
        )

    def _estimate_fire_hits_to_conversion_overflow(self, start_health: int) -> tuple[int, int, float]:
        health = max(0, start_health)
        hits = 0
        while hits < 10_000_000:
            expression, converted, conversion_overflow = self._fire_heal_conversion_at(health)
            hits += 1
            if conversion_overflow:
                return hits, health, expression
            health += converted
        return hits, health, float("nan")


S2CSpawnObserver = S2CTelemetryObserver


class SyncTeleportState:
    """State for offset-follow teleport rewriting.

    Bear uses a fixed server-side position. Egg Hunter needs different behavior:
    after the local client teleports, future local movement should still matter.
    We therefore anchor the first movement tick after a chat command and rewrite
    each later C->S mv as:

        server_pos = client_pos + (target_pos - anchor_client_pos)
    """

    def __init__(
        self,
        force_pos: tuple[float, float, float] | None = None,
        active: bool = False,
        auto_enable_target: int | None = None,
        follow: bool = True,
        follow_anchor_max_distance: float = DEFAULT_FOLLOW_ANCHOR_MAX_DISTANCE,
    ):
        self.lock = threading.Lock()
        self.force_pos = force_pos
        self.active = active
        self.auto_enable_target = auto_enable_target
        self.stop = False
        self.home_pos = force_pos
        self.last_client_pos: tuple[float, float, float] | None = None
        self.last_server_pos: tuple[float, float, float] | None = None
        self.samples: dict[str, tuple[float, float, float]] = {}
        self.follow = follow
        self.follow_anchor_max_distance = max(0.0, follow_anchor_max_distance)
        self.anchor_client_pos: tuple[float, float, float] | None = None
        self.offset: tuple[float, float, float] | None = None
        self.trust_next_anchor = False
        self.pending_egg_target: EggTarget | None = None
        self.pending_egg_uses = 0
        self.focus_egg_target: EggTarget | None = None
        self.focus_egg_uses = 0
        self.focus_egg_moves = 0
        self.pending_auto_use_target: EggTarget | None = None
        self.pending_auto_use_queue: list[EggTarget] = []
        self.pending_auto_use_after_moves = 0
        self.pending_auto_use_retries = 0
        self.pending_auto_use_interval_moves = DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES
        self.pending_auto_use_single_mv = False
        self.pending_auto_use_reason = "auto"
        self.egg_hold_pos: tuple[float, float, float] | None = None
        self.egg_hold_moves = 0
        self.egg_hold_label: str | None = None
        self.egg_targets: dict[str, EggTarget] = {target.blueprint: target for target in EGG_TARGETS}
        self.actors_by_id: dict[int, ActorInfo] = {}

    def snapshot(
        self,
    ) -> tuple[tuple[float, float, float] | None, bool, int | None, bool, tuple[float, float, float] | None]:
        with self.lock:
            return self.force_pos, self.active, self.auto_enable_target, self.stop, self.home_pos

    def sync_snapshot(
        self,
    ) -> tuple[
        tuple[float, float, float] | None,
        bool,
        int | None,
        bool,
        tuple[float, float, float] | None,
        bool,
        tuple[float, float, float] | None,
        tuple[float, float, float] | None,
        bool,
        EggTarget | None,
        int,
        EggTarget | None,
        int,
        int,
        EggTarget | None,
        tuple[EggTarget, ...],
        int,
        int,
        int,
        tuple[float, float, float] | None,
        int,
        str | None,
    ]:
        with self.lock:
            return (
                self.force_pos,
                self.active,
                self.auto_enable_target,
                self.stop,
                self.home_pos,
                self.follow,
                self.anchor_client_pos,
                self.offset,
                self.trust_next_anchor,
                self.pending_egg_target,
                self.pending_egg_uses,
                self.focus_egg_target,
                self.focus_egg_uses,
                self.focus_egg_moves,
                self.pending_auto_use_target,
                tuple(self.pending_auto_use_queue),
                self.pending_auto_use_after_moves,
                self.pending_auto_use_retries,
                self.pending_auto_use_interval_moves,
                self.egg_hold_pos,
                self.egg_hold_moves,
                self.egg_hold_label,
            )

    def set_pos(self, pos: tuple[float, float, float]) -> None:
        with self.lock:
            self.force_pos = pos
            self.last_client_pos = None
            self.last_server_pos = None
            if self.follow:
                self.anchor_client_pos = None
                self.offset = None

    def reset_connection_state(self) -> None:
        with self.lock:
            self.active = False
            self.force_pos = None
            self.home_pos = None
            self.last_client_pos = None
            self.last_server_pos = None
            self.anchor_client_pos = None
            self.offset = None
            self.trust_next_anchor = False
            self.pending_egg_target = None
            self.pending_egg_uses = 0
            self.focus_egg_target = None
            self.focus_egg_uses = 0
            self.focus_egg_moves = 0
            self.pending_auto_use_target = None
            self.pending_auto_use_queue.clear()
            self.pending_auto_use_after_moves = 0
            self.pending_auto_use_retries = 0
            self.pending_auto_use_interval_moves = DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES
            self.pending_auto_use_single_mv = False
            self.pending_auto_use_reason = "auto"
            self.egg_hold_pos = None
            self.egg_hold_moves = 0
            self.egg_hold_label = None

    def arm_egg_target(self, target: EggTarget | None, uses: int = DEFAULT_EGG_USE_REWRITE_COUNT) -> None:
        with self.lock:
            self.pending_egg_target = target if target and target.use_rewrite else None
            self.pending_egg_uses = max(0, uses) if self.pending_egg_target is not None else 0

    def arm_egg_focus(
        self,
        target: EggTarget | None,
        uses: int = DEFAULT_EGG_FOCUS_USES,
        moves: int = DEFAULT_EGG_FOCUS_MOVES,
    ) -> None:
        with self.lock:
            self.focus_egg_target = target if target and target.use_rewrite else None
            self.focus_egg_uses = max(0, uses) if self.focus_egg_target is not None else 0
            self.focus_egg_moves = max(0, moves) if self.focus_egg_target is not None else 0

    def clear_egg_focus(self) -> None:
        with self.lock:
            self.focus_egg_target = None
            self.focus_egg_uses = 0
            self.focus_egg_moves = 0

    def arm_auto_egg_use(
        self,
        target: EggTarget | None,
        after_moves: int = DEFAULT_EGG_AUTO_USE_MOVES,
        retries: int = DEFAULT_EGG_AUTO_USE_RETRIES,
        interval_moves: int = DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES,
    ) -> None:
        with self.lock:
            self.pending_auto_use_target = target if target and target.use_rewrite else None
            self.pending_auto_use_queue.clear()
            self.pending_auto_use_after_moves = (
                max(0, after_moves) if self.pending_auto_use_target is not None else 0
            )
            self.pending_auto_use_retries = (
                max(0, retries) if self.pending_auto_use_target is not None else 0
            )
            self.pending_auto_use_interval_moves = max(1, interval_moves)
            self.pending_auto_use_single_mv = False
            self.pending_auto_use_reason = "auto"

    def clear_egg_target(self) -> None:
        with self.lock:
            self.pending_egg_target = None
            self.pending_egg_uses = 0
            self.focus_egg_target = None
            self.focus_egg_uses = 0
            self.focus_egg_moves = 0
            self.pending_auto_use_target = None
            self.pending_auto_use_queue.clear()
            self.pending_auto_use_after_moves = 0
            self.pending_auto_use_retries = 0
            self.pending_auto_use_interval_moves = DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES
            self.pending_auto_use_single_mv = False
            self.pending_auto_use_reason = "auto"
            self.egg_hold_pos = None
            self.egg_hold_moves = 0
            self.egg_hold_label = None

    def consume_egg_target(self) -> EggTarget | None:
        with self.lock:
            target = self.pending_egg_target
            if target is not None:
                self.pending_egg_uses -= 1
                if self.pending_egg_uses <= 0:
                    self.pending_egg_target = None
                    self.pending_egg_uses = 0
            elif self.focus_egg_target is not None and self.focus_egg_uses > 0:
                target = self.focus_egg_target
                self.focus_egg_uses -= 1
                if self.focus_egg_uses <= 0 or self.focus_egg_moves <= 0:
                    self.focus_egg_target = None
                    self.focus_egg_uses = 0
                    self.focus_egg_moves = 0
            return target

    def request_auto_egg_use_now(self) -> EggTarget | None:
        with self.lock:
            if self.pending_egg_target is not None:
                target = self.pending_egg_target
            elif self.pending_auto_use_target is not None:
                target = self.pending_auto_use_target
            else:
                force_pos = self.force_pos
                if force_pos is None:
                    return None
                target, _ = nearest_egg_target(force_pos, targets=tuple(self.egg_targets.values()))
                if target is None or not target.use_rewrite:
                    return None
            self.pending_auto_use_target = target
            self.pending_auto_use_queue.clear()
            self.pending_auto_use_after_moves = 0
            self.pending_auto_use_retries = max(1, DEFAULT_EGG_MANUAL_USE_RETRIES)
            self.pending_auto_use_interval_moves = DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES
            self.pending_auto_use_single_mv = False
            self.pending_auto_use_reason = "auto"
            return target

    def arm_auto_egg_use_queue(
        self,
        targets: list[EggTarget],
        after_moves: int = 0,
        interval_moves: int = 1,
        reason: str = "auto",
    ) -> int:
        usable = [target for target in targets if target.use_rewrite]
        with self.lock:
            self.pending_auto_use_queue = usable
            self.pending_auto_use_target = None
            self.pending_auto_use_after_moves = max(0, after_moves) if usable else 0
            self.pending_auto_use_retries = len(usable)
            self.pending_auto_use_interval_moves = max(1, interval_moves)
            self.pending_auto_use_single_mv = False
            self.pending_auto_use_reason = reason if usable else "auto"
            return len(usable)

    def arm_single_mv_egg_use_queue(
        self,
        targets: list[EggTarget],
        after_moves: int = 0,
        interval_moves: int = DEFAULT_EGG_SLOW_PICK_INTERVAL_MOVES,
        reason: str = "auto",
    ) -> int:
        usable = [target for target in targets if target.use_rewrite]
        with self.lock:
            self.pending_auto_use_queue = usable
            self.pending_auto_use_target = None
            self.pending_auto_use_after_moves = max(0, after_moves) if usable else 0
            self.pending_auto_use_retries = len(usable)
            self.pending_auto_use_interval_moves = max(1, interval_moves)
            self.pending_auto_use_single_mv = True
            self.pending_auto_use_reason = reason if usable else "auto"
            return len(usable)

    def pop_due_auto_egg_use(self) -> tuple[EggTarget, bool, str] | None:
        with self.lock:
            if self.pending_auto_use_queue:
                target = self.pending_auto_use_queue[0]
            else:
                target = self.pending_auto_use_target
            if target is None:
                return None
            single_mv = self.pending_auto_use_single_mv
            reason = self.pending_auto_use_reason
            if self.pending_auto_use_after_moves > 0:
                self.pending_auto_use_after_moves -= 1
                return None
            if self.pending_auto_use_retries <= 0:
                self.pending_auto_use_target = None
                self.pending_auto_use_queue.clear()
                self.pending_auto_use_after_moves = 0
                self.pending_auto_use_single_mv = False
                self.pending_auto_use_reason = "auto"
                return None
            self.pending_auto_use_retries -= 1
            if self.pending_auto_use_queue:
                self.pending_auto_use_queue.pop(0)
            if self.pending_auto_use_retries <= 0:
                self.pending_auto_use_target = None
                self.pending_auto_use_queue.clear()
                self.pending_auto_use_after_moves = 0
                self.pending_auto_use_single_mv = False
                self.pending_auto_use_reason = "auto"
            else:
                self.pending_auto_use_after_moves = self.pending_auto_use_interval_moves
            return target, single_mv, reason

    def start_egg_position_hold(self, target: EggTarget, moves: int = DEFAULT_EGG_USE_HOLD_MOVES) -> None:
        with self.lock:
            self.egg_hold_pos = target.pos
            self.egg_hold_moves = max(0, moves)
            self.egg_hold_label = f"{target.blueprint}/{target.actor_id}"

    def learn_egg_spawn(
        self, blueprint: str, actor_id: int, pos: tuple[float, float, float]
    ) -> EggTarget | None:
        with self.lock:
            self.actors_by_id[actor_id] = ActorInfo(actor_id, blueprint, pos)
            base = self.egg_targets.get(blueprint)
            if base is None:
                return None
            target = EggTarget(blueprint, actor_id, pos, use_rewrite=base.use_rewrite)
            self.egg_targets[blueprint] = target
            return target

    def lookup_actor(self, actor_id: int) -> ActorInfo | None:
        with self.lock:
            return self.actors_by_id.get(actor_id)

    def learn_actor_spawn(
        self, blueprint: str, actor_id: int, pos: tuple[float, float, float]
    ) -> ActorInfo:
        with self.lock:
            actor = ActorInfo(actor_id, blueprint, pos)
            self.actors_by_id[actor_id] = actor
            return actor

    def resolve_egg_target(self, ref: str) -> EggTarget | None:
        normalized = ref.strip().lower()
        if not normalized:
            return None
        if normalized.startswith("actor:"):
            normalized = normalized.split(":", 1)[1]
        if normalized.startswith("#"):
            normalized = normalized[1:]

        with self.lock:
            targets = tuple(self.egg_targets.values())
            by_name = {target.blueprint.lower(): target for target in targets}
            if normalized in by_name:
                return by_name[normalized]
            if normalized.startswith("egg") and normalized[3:].isdigit():
                return by_name.get(f"goldenegg{normalized[3:]}")
            if normalized.isdigit():
                value = int(normalized, 10)
                for target in targets:
                    if target.actor_id == value:
                        return target
                if 1 <= value <= 9:
                    return by_name.get(f"goldenegg{value}")
                if value == 10:
                    return by_name.get("ballmerpeakegg")
        return None

    def nearest_egg_target(
        self, pos: tuple[float, float, float], max_distance: float = MAX_EGG_TARGET_DISTANCE
    ) -> tuple[EggTarget | None, float]:
        with self.lock:
            targets = tuple(self.egg_targets.values())
        return nearest_egg_target(pos, max_distance=max_distance, targets=targets)

    def nearest_known_egg_target(self, pos: tuple[float, float, float]) -> tuple[EggTarget | None, float]:
        return self.nearest_egg_target(pos, max_distance=math.inf)

    def egg_debug_snapshot(
        self, target: EggTarget | None = None
    ) -> tuple[
        tuple[float, float, float] | None,
        tuple[float, float, float] | None,
        bool,
        bool,
        tuple[float, float, float] | None,
        tuple[float, float, float] | None,
        EggTarget | None,
        int,
        EggTarget | None,
        int,
        int,
        EggTarget | None,
        tuple[EggTarget, ...],
        int,
        int,
        int,
        tuple[float, float, float] | None,
        int,
        str | None,
        str,
        float | None,
        float | None,
    ]:
        with self.lock:
            client_pos = self.last_client_pos
            server_pos = self.last_server_pos
            active = self.active
            follow = self.follow
            anchor = self.anchor_client_pos
            offset = self.offset
            pending_egg_target = self.pending_egg_target
            pending_egg_uses = self.pending_egg_uses
            focus_egg_target = self.focus_egg_target
            focus_egg_uses = self.focus_egg_uses
            focus_egg_moves = self.focus_egg_moves
            pending_auto_use_target = self.pending_auto_use_target
            pending_auto_use_queue = tuple(self.pending_auto_use_queue)
            pending_auto_use_after_moves = self.pending_auto_use_after_moves
            pending_auto_use_retries = self.pending_auto_use_retries
            pending_auto_use_interval_moves = self.pending_auto_use_interval_moves
            egg_hold_pos = self.egg_hold_pos
            egg_hold_moves = self.egg_hold_moves
            egg_hold_label = self.egg_hold_label

        anchor_state = anchor_state_text(active, follow, offset)
        server_distance = distance3(server_pos, target.pos) if server_pos is not None and target is not None else None
        hold_distance = distance3(egg_hold_pos, target.pos) if egg_hold_pos is not None and target is not None else None
        return (
            client_pos,
            server_pos,
            active,
            follow,
            anchor,
            offset,
            pending_egg_target,
            pending_egg_uses,
            focus_egg_target,
            focus_egg_uses,
            focus_egg_moves,
            pending_auto_use_target,
            pending_auto_use_queue,
            pending_auto_use_after_moves,
            pending_auto_use_retries,
            pending_auto_use_interval_moves,
            egg_hold_pos,
            egg_hold_moves,
            egg_hold_label,
            anchor_state,
            server_distance,
            hold_distance,
        )

    def set_last_client_pos(self, pos: tuple[float, float, float]) -> None:
        with self.lock:
            self.last_client_pos = pos

    def get_last_client_pos(self) -> tuple[float, float, float] | None:
        with self.lock:
            return self.last_client_pos

    def get_last_positions(
        self,
    ) -> tuple[tuple[float, float, float] | None, tuple[float, float, float] | None]:
        with self.lock:
            return self.last_client_pos, self.last_server_pos

    def sample_current_pos(self, label: str) -> tuple[float, float, float] | None:
        with self.lock:
            if self.last_client_pos is None:
                return None
            self.samples[label] = self.last_client_pos
            return self.last_client_pos

    def clear_samples(self) -> None:
        with self.lock:
            self.samples.clear()

    def sample_snapshot(self) -> dict[str, tuple[float, float, float]]:
        with self.lock:
            return dict(self.samples)

    def nudge_pos(self, delta: tuple[float, float, float]) -> tuple[float, float, float] | None:
        with self.lock:
            if self.force_pos is None:
                return None
            self.force_pos = (
                self.force_pos[0] + delta[0],
                self.force_pos[1] + delta[1],
                self.force_pos[2] + delta[2],
            )
            if self.follow:
                self.anchor_client_pos = None
                self.offset = None
            return self.force_pos

    def mark_home(self) -> tuple[float, float, float] | None:
        with self.lock:
            if self.force_pos is None:
                return None
            self.home_pos = self.force_pos
            return self.home_pos

    def restore_home(self) -> tuple[float, float, float] | None:
        with self.lock:
            if self.home_pos is None:
                return None
            self.force_pos = self.home_pos
            if self.follow:
                self.anchor_client_pos = None
                self.offset = None
            return self.force_pos

    def set_active(self, active: bool) -> None:
        with self.lock:
            self.active = active
            if not active:
                self.anchor_client_pos = None
                self.offset = None
                self.trust_next_anchor = False
                self.egg_hold_pos = None
                self.egg_hold_moves = 0
                self.egg_hold_label = None
                self.focus_egg_target = None
                self.focus_egg_uses = 0
                self.focus_egg_moves = 0
                self.pending_auto_use_target = None
                self.pending_auto_use_queue.clear()
                self.pending_auto_use_after_moves = 0
                self.pending_auto_use_retries = 0
                self.pending_auto_use_interval_moves = DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES
                self.pending_auto_use_single_mv = False
                self.pending_auto_use_reason = "auto"

    def is_active(self) -> bool:
        with self.lock:
            return self.active

    def request_stop(self) -> None:
        with self.lock:
            self.stop = True

    def maybe_auto_enable(self, target_id: int) -> bool:
        with self.lock:
            if self.auto_enable_target is None or target_id != self.auto_enable_target:
                return False
            if self.force_pos is None or self.active:
                return False
            self.active = True
            if self.follow:
                self.anchor_client_pos = None
                self.offset = None
                self.trust_next_anchor = False
            return True

    def set_follow(self, follow: bool) -> None:
        with self.lock:
            self.follow = follow
            self.anchor_client_pos = None
            self.offset = None
            self.trust_next_anchor = False

    def arm_trust_next_anchor(self) -> bool:
        with self.lock:
            if self.force_pos is None or not self.active:
                return False
            self.follow = True
            self.anchor_client_pos = None
            self.offset = None
            self.trust_next_anchor = True
            return True

    def rewrite_position(
        self, original: tuple[float, float, float]
    ) -> tuple[tuple[float, float, float] | None, bool, bool, tuple[float, float, float] | None]:
        """Return rewritten position plus active/follow/offset for logging."""
        with self.lock:
            self.last_client_pos = original
            if self.focus_egg_target is not None and self.focus_egg_moves > 0:
                self.focus_egg_moves -= 1
                if self.focus_egg_moves <= 0:
                    self.focus_egg_target = None
                    self.focus_egg_uses = 0
            if self.egg_hold_pos is not None and self.egg_hold_moves > 0:
                rewritten = self.egg_hold_pos
                self.last_server_pos = rewritten
                self.egg_hold_moves -= 1
                if self.egg_hold_moves <= 0:
                    self.egg_hold_pos = None
                    self.egg_hold_label = None
                return rewritten, True, False, self.offset

            if not self.active or self.force_pos is None:
                self.last_server_pos = original
                return None, self.active, self.follow, self.offset

            if not self.follow:
                self.last_server_pos = self.force_pos
                return self.force_pos, self.active, self.follow, self.offset

            if self.anchor_client_pos is None or self.offset is None:
                distance_to_target = distance3(original, self.force_pos)
                trust_anchor = self.trust_next_anchor
                if trust_anchor:
                    self.trust_next_anchor = False
                if (
                    not trust_anchor
                    and
                    self.follow_anchor_max_distance > 0.0
                    and distance_to_target > self.follow_anchor_max_distance
                ):
                    self.last_server_pos = self.force_pos
                    return self.force_pos, self.active, self.follow, None
                self.anchor_client_pos = original
                self.offset = (
                    self.force_pos[0] - original[0],
                    self.force_pos[1] - original[1],
                    self.force_pos[2] - original[2],
                )

            rewritten = (
                original[0] + self.offset[0],
                original[1] + self.offset[1],
                original[2] + self.offset[2],
            )
            self.last_server_pos = rewritten
            return rewritten, self.active, self.follow, self.offset


class SyncTeleportRewriter(bear_mv_proxy.C2SRewriter):
    """C2S rewriter with generic teleport chat commands."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.last_mv_payload: bytes | None = None

    def _handle_chat_control(self, text: str) -> bool:
        prefix = self.chat_control_prefix
        if not prefix:
            return False
        stripped = text.strip()
        if not stripped.lower().startswith(prefix.lower()):
            return False
        rest = stripped[len(prefix) :]
        if rest and not rest[0].isspace():
            return False

        command = rest.strip() or "status"
        self.log.write(f'chat sync control received: "{text}"')
        run_sync_chat_command(command, self.state, self.log)
        return True

    def _consume_one(self) -> tuple[int, bytes]:
        if len(self.buf) >= 2 and bytes(self.buf[:2]) == b"ft":
            used1 = bear_mv_proxy.parse_string_length(self.buf, 2)
            used2 = bear_mv_proxy.parse_string_length(self.buf, 2 + used1)
            if hasattr(self.state, "reset_connection_state"):
                self.state.reset_connection_state()
            self.last_mv_payload = None
            self.log.write("C->S fast travel forwarded unchanged; sync teleport rewrite reset")
            return self._fixed(2 + used1 + used2)
        if len(self.buf) >= 2 and bytes(self.buf[:2]) == b"*i":
            return self._consume_activate()
        return super()._consume_one()

    def _consume_activate(self) -> tuple[int, bytes]:
        _name, used = bear_mv_proxy.parse_string(self.buf, 2)
        length = 2 + used + 12
        if len(self.buf) < length:
            raise bear_mv_proxy.Incomplete
        return self._fixed(length)

    def _consume_mv(self) -> tuple[int, bytes]:
        if len(self.buf) < 22:
            raise bear_mv_proxy.Incomplete

        self.move_count += 1
        original = (
            bear_mv_proxy.f32(self.buf, 2),
            bear_mv_proxy.f32(self.buf, 6),
            bear_mv_proxy.f32(self.buf, 10),
        )
        payload = bytearray(self.buf[:22])
        self.last_mv_payload = bytes(payload)

        if hasattr(self.state, "rewrite_position"):
            rewritten, active, follow, offset = self.state.rewrite_position(original)
        else:
            self.state.set_last_client_pos(original)
            force_pos, active, _, _, _ = self.state.snapshot()
            follow = False
            offset = None
            rewritten = force_pos if active and force_pos is not None else None

        patched = active and rewritten is not None
        if patched:
            payload[2:6] = bear_mv_proxy.pack_f32(rewritten[0])
            payload[6:10] = bear_mv_proxy.pack_f32(rewritten[1])
            payload[10:14] = bear_mv_proxy.pack_f32(rewritten[2])
            self.patched_count += 1

        should_log = False
        if patched and (
            self.patched_count <= 5
            or (self.show_move_every and self.patched_count % self.show_move_every == 0)
        ):
            should_log = True
        elif not patched and self.show_move_every and self.move_count % self.show_move_every == 0:
            should_log = True

        if should_log:
            if patched and rewritten is not None:
                if follow and offset is None:
                    mode = "follow-wait-anchor"
                else:
                    mode = "follow" if follow else "fixed"
                offset_text = f" offset={bear_mv_proxy.fmt_pos(offset)}" if offset else ""
                self.log.write(
                    f"C->S mv #{self.move_count} patched-{mode} "
                    f"{bear_mv_proxy.fmt_pos(original)} -> {bear_mv_proxy.fmt_pos(rewritten)}{offset_text}"
                )
            else:
                self.log.write(f"C->S mv #{self.move_count} pass {bear_mv_proxy.fmt_pos(original)}")

        extra = b""
        if hasattr(self.state, "pop_due_auto_egg_use"):
            auto_due = self.state.pop_due_auto_egg_use()
        else:
            auto_due = None
        if auto_due is not None:
            auto_target, auto_single_mv, auto_reason = auto_due
            extra = self._build_egg_use_sequence(
                auto_target,
                original_target_id=0,
                reason=auto_reason,
                single_mv=auto_single_mv,
            )

        return 22, bytes(payload) + extra

    def _forced_mv_packet(self, pos: tuple[float, float, float]) -> bytes | None:
        if self.last_mv_payload is None:
            return None
        payload = bytearray(self.last_mv_payload)
        payload[2:6] = bear_mv_proxy.pack_f32(pos[0])
        payload[6:10] = bear_mv_proxy.pack_f32(pos[1])
        payload[10:14] = bear_mv_proxy.pack_f32(pos[2])
        payload[20:22] = b"\x00\x00"
        return bytes(payload)

    def _egg_debug_summary(self, egg_target: EggTarget) -> str:
        if not hasattr(self.state, "egg_debug_snapshot"):
            return "debug=unavailable"
        (
            client_pos,
            server_pos,
            active,
            follow,
            anchor,
            offset,
            _pending_target,
            _pending_uses,
            _focus_target,
            _focus_uses,
            _focus_moves,
            _auto_target,
            _auto_queue,
            _auto_after_moves,
            _auto_retries,
            _auto_interval,
            egg_hold_pos,
            egg_hold_moves,
            egg_hold_label,
            anchor_state,
            server_distance,
            hold_distance,
        ) = self.state.egg_debug_snapshot(egg_target)
        force_pos, force_source, force_server_distance = choose_pickup_force_pos(egg_target, server_pos)
        target_actor = self.state.lookup_actor(egg_target.actor_id) if hasattr(self.state, "lookup_actor") else None
        client_text = bear_mv_proxy.fmt_pos(client_pos) if client_pos is not None else "(none)"
        server_text = bear_mv_proxy.fmt_pos(server_pos) if server_pos is not None else "(none)"
        anchor_text = bear_mv_proxy.fmt_pos(anchor) if anchor is not None else "(none)"
        offset_text = bear_mv_proxy.fmt_pos(offset) if offset is not None else "(none)"
        server_dist_text = f"{server_distance:.1f}" if server_distance is not None else "(none)"
        force_server_dist_text = f"{force_server_distance:.1f}" if force_server_distance is not None else "(none)"
        hold_text = (
            f"{egg_hold_label} remaining_mv={egg_hold_moves} pos={bear_mv_proxy.fmt_pos(egg_hold_pos)}"
            if egg_hold_pos is not None and egg_hold_label is not None
            else "(none)"
        )
        hold_dist_text = f"{hold_distance:.1f}" if hold_distance is not None else "(none)"
        return (
            f"active={active} mode={'follow' if follow else 'fixed'} anchor_state={anchor_state} "
            f"client_pos={client_text} server_pos={server_text} "
            f"anchor={anchor_text} offset={offset_text} "
            f"dist_server_to_target={server_dist_text} egg_hold={hold_text} "
            f"dist_hold_to_target={hold_dist_text} "
            f"target_actor={actor_info_text(target_actor, server_pos)} "
            f"force_source={force_source} force_pos={bear_mv_proxy.fmt_pos(force_pos)} "
            f"force_server_distance={force_server_dist_text}"
        )

    def _build_egg_use_sequence(
        self,
        egg_target: EggTarget,
        original_target_id: int,
        reason: str,
        single_mv: bool = False,
    ) -> bytes:
        payload = b"ee" + struct.pack("<I", egg_target.actor_id)
        base_target = None
        if hasattr(self.state, "resolve_egg_target"):
            base_target = self.state.resolve_egg_target(egg_target.blueprint)
        base_pos = base_target.pos if base_target is not None else egg_target.pos
        debug_summary = self._egg_debug_summary(egg_target)
        _client_pos, server_pos = (
            self.state.get_last_positions() if hasattr(self.state, "get_last_positions") else (None, None)
        )
        force_pos, force_source, server_distance = choose_pickup_force_pos(egg_target, server_pos)
        actor_distance = distance3(force_pos, base_pos)
        server_distance_text = f"{server_distance:.1f}" if server_distance is not None else "(none)"
        egg_actor = self.state.lookup_actor(egg_target.actor_id) if hasattr(self.state, "lookup_actor") else None
        original_actor = (
            self.state.lookup_actor(original_target_id)
            if original_target_id and hasattr(self.state, "lookup_actor")
            else None
        )
        original_actor_text = actor_info_text(original_actor, server_pos)
        egg_actor_text = actor_info_text(egg_actor, server_pos)
        forced_mv = self._forced_mv_packet(force_pos)
        if forced_mv is None:
            prefix = b""
            suffix = b""
            self.log.write(
                f"C->S pre-use mv injection skipped for egg target={egg_target.actor_id}: "
                "no prior mv template observed"
            )
        else:
            if single_mv:
                prefix = forced_mv
                suffix = b""
                self.log.write(
                    f"C->S injected single pre-use stationary mv packet at "
                    f"{bear_mv_proxy.fmt_pos(force_pos)} for egg target={egg_target.actor_id} "
                    f"blueprint={egg_target.blueprint} force_source={force_source} "
                    f"dist_to_actor={actor_distance:.1f} server_distance_before={server_distance_text} "
                    f"reason={reason} {debug_summary}"
                )
            else:
                prefix = forced_mv * EGG_USE_FORCED_MV_BEFORE
                suffix = forced_mv * EGG_USE_FORCED_MV_AFTER
                self.log.write(
                    f"C->S injected {EGG_USE_FORCED_MV_BEFORE} pre-use and "
                    f"{EGG_USE_FORCED_MV_AFTER} post-use mv packets at {bear_mv_proxy.fmt_pos(force_pos)} "
                    f"for egg target={egg_target.actor_id} blueprint={egg_target.blueprint} "
                    f"force_source={force_source} dist_to_actor={actor_distance:.1f} "
                    f"server_distance_before={server_distance_text} reason={reason} {debug_summary}"
                )
        sequence_len = len(prefix) + len(payload) + len(suffix)
        prefix_text = ""
        if prefix:
            prefix_text = "mv*1, " if single_mv else f"mv*{EGG_USE_FORCED_MV_BEFORE}, "
        packet_shape = "historical-mv+ee" if single_mv else "mv*2+ee+mv*2"
        self.log.write(
            f"C->S egg use sequence bytes={sequence_len} layout="
            f"{prefix_text}"
            f"ee({egg_target.actor_id}), "
            f"{'mv*' + str(EGG_USE_FORCED_MV_AFTER) if suffix else 'no-post-mv'} "
            f"packet_shape={packet_shape} "
            f"blueprint={egg_target.blueprint} force_pos={bear_mv_proxy.fmt_pos(force_pos)} "
            f"force_source={force_source} dist_to_actor={actor_distance:.1f} "
            f"original_actor={original_actor_text} egg_actor={egg_actor_text} "
            f"server_distance_before={server_distance_text} reason={reason} {debug_summary}"
        )
        if hasattr(self.state, "start_egg_position_hold") and not single_mv:
            hold_target = EggTarget(
                egg_target.blueprint,
                egg_target.actor_id,
                force_pos,
                egg_target.use_rewrite,
                explicit_force=True,
            )
            self.state.start_egg_position_hold(hold_target)
            self.log.write(
                f"C->S holding next {DEFAULT_EGG_USE_HOLD_MOVES} mv packets at "
                f"{bear_mv_proxy.fmt_pos(force_pos)} for egg target={egg_target.actor_id} "
                f"blueprint={egg_target.blueprint} force_source={force_source} reason={reason}"
            )
        if reason == "rewrite":
            self.log.write(
                f"C->S use target={original_target_id}; rewritten to egg target={egg_target.actor_id} "
                f"blueprint={egg_target.blueprint} original_actor={original_actor_text} "
                f"egg_actor={egg_actor_text} {debug_summary}"
            )
        else:
            self.log.write(
                f"C->S auto use inserted egg target={egg_target.actor_id} "
                f"blueprint={egg_target.blueprint} {debug_summary}"
            )
        return prefix + payload + suffix

    def _consume_use(self) -> tuple[int, bytes]:
        if len(self.buf) < 6:
            raise bear_mv_proxy.Incomplete

        original_target_id = bear_mv_proxy.le32(self.buf, 2)
        if hasattr(self.state, "consume_egg_target"):
            egg_target = self.state.consume_egg_target()
        else:
            egg_target = None

        if egg_target is None:
            if hasattr(self.state, "sync_snapshot"):
                (
                    _force_pos,
                    active,
                    _auto_enable_target,
                    _stop,
                    _home_pos,
                    _follow,
                    _anchor,
                    _offset,
                    _trust_next_anchor,
                    pending_target,
                    pending_uses,
                    focus_target,
                    focus_uses,
                    focus_moves,
                    pending_auto_target,
                    pending_auto_queue,
                    pending_auto_moves,
                    pending_auto_retries,
                    pending_auto_interval,
                    _egg_hold_pos,
                    _egg_hold_moves,
                    _egg_hold_label,
                ) = self.state.sync_snapshot()
                if (
                    active
                    or pending_target is not None
                    or focus_target is not None
                    or pending_auto_target is not None
                    or pending_auto_queue
                ):
                    pending_text = (
                        f"{pending_target.blueprint}/{pending_target.actor_id} remaining={pending_uses}"
                        if pending_target is not None
                        else "(none)"
                    )
                    focus_text = (
                        f"{focus_target.blueprint}/{focus_target.actor_id} "
                        f"uses={focus_uses} moves={focus_moves}"
                        if focus_target is not None
                        else "(none)"
                    )
                    auto_text = (
                        f"{pending_auto_target.blueprint}/{pending_auto_target.actor_id} "
                        f"after_moves={pending_auto_moves} retries={pending_auto_retries} "
                        f"interval={pending_auto_interval}"
                        if pending_auto_target is not None
                        else "(none)"
                    )
                    if pending_auto_queue:
                        first = pending_auto_queue[0]
                        auto_text = (
                            f"queue[{len(pending_auto_queue)}] "
                            f"next={first.blueprint}/{first.actor_id} "
                            f"pos={bear_mv_proxy.fmt_pos(first.pos)} "
                            f"after_moves={pending_auto_moves} retries={pending_auto_retries} "
                            f"interval={pending_auto_interval}"
                        )
                    self.log.write(
                        f"C->S use target={original_target_id}; forwarded unchanged "
                        f"pending_egg_use={pending_text} focus_egg={focus_text} "
                        f"pending_auto_use={auto_text}"
                    )
            return super()._consume_use()

        return 6, self._build_egg_use_sequence(
            egg_target,
            original_target_id=original_target_id,
            reason="rewrite",
        )


def run_sync_chat_command(cmd: str, state: SyncTeleportState, log: bear_mv_proxy.Log) -> bool:
    stripped = cmd.strip()
    if not stripped:
        stripped = "status"

    parts = stripped.split()
    op = parts[0].lower()

    if op in {"tp", "teleport", "egg"}:
        named_target = None
        if len(parts) == 2:
            if not hasattr(state, "resolve_egg_target"):
                log.write(f"bad sync command {stripped!r}: named targets are not supported by this state")
                return True
            named_target = state.resolve_egg_target(parts[1])
            if named_target is None:
                log.write(
                    f"bad sync command {stripped!r}: unknown named target {parts[1]!r}; "
                    "use GoldenEgg1..GoldenEgg9 or BallmerPeakEgg"
                )
                return True
            pos = named_target.pos
        elif len(parts) == 4:
            try:
                pos = (float(parts[1]), float(parts[2]), float(parts[3]))
            except ValueError as exc:
                log.write(f"bad sync command {stripped!r}: {exc}")
                return True
        else:
            log.write(f"bad sync command {stripped!r}: expected '{op} X Y Z' or '{op} GoldenEggN'")
            return True
        state.set_pos(pos)
        state.mark_home()
        state.set_active(True)
        if hasattr(state, "set_follow"):
            state.set_follow(True)
        if hasattr(state, "clear_egg_target"):
            state.clear_egg_target()
        named_text = (
            f" named_target={named_target.blueprint}/{named_target.actor_id}"
            if named_target is not None
            else ""
        )
        log.write(
            f"sync teleport armed follow rewrite target={bear_mv_proxy.fmt_pos(pos)} "
            f"anchor=next-client-mv{named_text}"
        )
        if op == "egg":
            if named_target is not None:
                egg_target, distance = named_target, 0.0
            elif hasattr(state, "nearest_egg_target"):
                egg_target, distance = state.nearest_egg_target(pos)
            else:
                egg_target, distance = nearest_egg_target(pos)
            if egg_target is None:
                log.write(
                    f"egg movement-only sync armed: no known egg target within "
                    f"{MAX_EGG_TARGET_DISTANCE:.0f} units (nearest distance={distance:.1f})"
                )
            elif egg_target.use_rewrite:
                log.write(
                    f"egg movement-only sync armed near target={egg_target.actor_id} "
                    f"blueprint={egg_target.blueprint} distance={distance:.1f}; "
                    "client E/use packets will pass through unchanged"
                )
            else:
                log.write(
                    f"egg movement-only sync armed near {egg_target.blueprint} "
                    f"target={egg_target.actor_id} blueprint={egg_target.blueprint} "
                    f"distance={distance:.1f}; this is a setup object, so use client interaction normally"
                )
        return True

    if op in {"egg-debug", "debug-egg"}:
        if len(parts) not in {1, 2}:
            log.write(f"bad sync command {stripped!r}: expected '{op} [GoldenEggN|actor_id]'")
            return True
        if not hasattr(state, "resolve_egg_target"):
            log.write("egg-debug ignored: current state does not support egg target lookup")
            return True
        target = None
        if len(parts) == 2:
            target = state.resolve_egg_target(parts[1])
            if target is None:
                log.write(f"egg-debug ignored: unknown egg target {parts[1]!r}")
                return True
        else:
            _client_pos, server_pos = (
                state.get_last_positions() if hasattr(state, "get_last_positions") else (None, None)
            )
            if server_pos is not None and hasattr(state, "nearest_known_egg_target"):
                target, _distance = state.nearest_known_egg_target(server_pos)
            if target is None:
                force_pos, _active, _auto_enable_target, _stop, _home_pos = state.snapshot()
                if force_pos is not None and hasattr(state, "nearest_known_egg_target"):
                    target, _distance = state.nearest_known_egg_target(force_pos)
            if target is None:
                log.write("egg-debug ignored: no target specified and no server/target position is known")
                return True
        log_egg_debug(state, log, target)
        return True

    if op in {"egg-use", "use-egg"}:
        if len(parts) > 3:
            log.write(f"bad sync command {stripped!r}: expected '{op} [GoldenEggN|actor_id] [retries]'")
            return True
        retries = DEFAULT_EGG_MANUAL_USE_RETRIES
        if len(parts) == 3:
            try:
                retries = max(1, int(parts[2]))
            except ValueError as exc:
                log.write(f"bad sync command {stripped!r}: invalid retries: {exc}")
                return True

        target = None
        if len(parts) >= 2:
            if hasattr(state, "resolve_egg_target"):
                target = state.resolve_egg_target(parts[1])
            if target is None:
                log.write(f"egg auto use ignored: unknown egg target {parts[1]!r}")
                return True
            if not target.use_rewrite:
                log.write(
                    f"egg auto use ignored for {target.blueprint}: "
                    "this target is a damage/setup object, not a direct pickup"
                )
                return True
            if hasattr(state, "arm_egg_target"):
                state.arm_egg_target(target, DEFAULT_EGG_USE_REWRITE_COUNT)
                log.write(
                    f"egg use rewrite armed next {DEFAULT_EGG_USE_REWRITE_COUNT} uses "
                    f"target={target.actor_id} blueprint={target.blueprint} source=manual"
                )
            if hasattr(state, "arm_auto_egg_use"):
                state.arm_auto_egg_use(target, 0, retries, DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES)
                log.write(
                    f"egg auto use requested on next mv target={target.actor_id} "
                    f"blueprint={target.blueprint} retries={retries} "
                    f"interval={DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES} source=manual"
                )
            else:
                log.write("egg auto use ignored: current state does not support auto use")
            return True

        if hasattr(state, "request_auto_egg_use_now"):
            target = state.request_auto_egg_use_now()
            if target is None:
                log.write("egg auto use ignored: no usable egg target is armed or near current target")
            else:
                log.write(
                    f"egg auto use requested on next mv target={target.actor_id} "
                    f"blueprint={target.blueprint} retries={DEFAULT_EGG_MANUAL_USE_RETRIES} "
                    f"interval={DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES}"
                )
        else:
            log.write("egg auto use ignored: current state does not support auto use")
        return True

    if op in {"egg-replay", "replay-egg", "egg-tap", "tap-egg", "egg-historical"}:
        if len(parts) not in {2, 3, 4}:
            log.write(
                f"bad sync command {stripped!r}: expected "
                f"'{op} GoldenEggN|actor_id [retries] [interval_moves]'"
            )
            return True
        if not hasattr(state, "resolve_egg_target"):
            log.write("egg-replay ignored: current state does not support egg target lookup")
            return True
        target = state.resolve_egg_target(parts[1])
        if target is None:
            log.write(f"egg-replay ignored: unknown egg target {parts[1]!r}")
            return True
        if not target.use_rewrite:
            log.write(
                f"egg-replay ignored for {target.blueprint}: "
                "this target is a damage/setup object, not a direct pickup"
            )
            return True
        try:
            retries = DEFAULT_EGG_REPLAY_RETRIES if len(parts) < 3 else max(1, int(parts[2]))
            interval_moves = (
                DEFAULT_EGG_REPLAY_INTERVAL_MOVES
                if len(parts) < 4
                else max(1, int(parts[3]))
            )
        except ValueError as exc:
            log.write(f"bad sync command {stripped!r}: invalid numeric argument: {exc}")
            return True
        if not hasattr(state, "arm_single_mv_egg_use_queue"):
            log.write("egg-replay ignored: current state does not support single-mv auto use queue")
            return True

        armed = state.arm_single_mv_egg_use_queue([target] * retries, 0, interval_moves, reason="replay")
        _client_pos, server_pos = state.get_last_positions() if hasattr(state, "get_last_positions") else (None, None)
        force_pos, force_source, server_distance = choose_pickup_force_pos(target, server_pos)
        server_text = bear_mv_proxy.fmt_pos(server_pos) if server_pos is not None else "(none)"
        server_distance_text = f"{server_distance:.1f}" if server_distance is not None else "(none)"
        log.write(
            f"egg-replay armed target={target.actor_id} blueprint={target.blueprint} "
            f"retries={armed} interval_moves={interval_moves} packet_shape=historical-mv+ee "
            f"server_pos={server_text} initial_force_source={force_source} "
            f"initial_force_pos={bear_mv_proxy.fmt_pos(force_pos)} "
            f"initial_dist_to_actor={distance3(force_pos, target.pos):.1f} "
            f"server_distance_before={server_distance_text}"
        )
        return True

    if op in {"egg-pick", "pick-egg", "egg-sweep", "egg-pick-slow", "pick-egg-slow", "egg-slow"}:
        slow_pick = op in {"egg-pick-slow", "pick-egg-slow", "egg-slow"}
        if len(parts) not in {2, 3, 4} or (not slow_pick and len(parts) == 4):
            expected = (
                f"'{op} GoldenEggN|actor_id [radius] [interval_moves]'"
                if slow_pick
                else f"'{op} GoldenEggN|actor_id [radius]'"
            )
            log.write(f"bad sync command {stripped!r}: expected {expected}")
            return True
        if not hasattr(state, "resolve_egg_target"):
            log.write("egg-pick ignored: current state does not support egg target lookup")
            return True
        target = state.resolve_egg_target(parts[1])
        if target is None:
            log.write(f"egg-pick ignored: unknown egg target {parts[1]!r}")
            return True
        if not target.use_rewrite:
            log.write(
                f"egg-pick ignored for {target.blueprint}: "
                "this target is a damage/setup object, not a direct pickup"
            )
            return True
        try:
            radius = DEFAULT_EGG_PICK_SWEEP_RADIUS if len(parts) == 2 else max(0.0, float(parts[2]))
            interval_moves = (
                DEFAULT_EGG_SLOW_PICK_INTERVAL_MOVES
                if len(parts) < 4
                else max(1, int(parts[3]))
            )
        except ValueError as exc:
            log.write(f"bad sync command {stripped!r}: invalid numeric argument: {exc}")
            return True
        _client_pos, server_pos = state.get_last_positions() if hasattr(state, "get_last_positions") else (None, None)
        sweep_targets = make_pick_sweep_targets(target, server_pos, radius=radius)
        if slow_pick and hasattr(state, "arm_single_mv_egg_use_queue"):
            armed = state.arm_single_mv_egg_use_queue(sweep_targets, 0, interval_moves, reason="slow-sweep")
        elif hasattr(state, "arm_auto_egg_use_queue"):
            armed = state.arm_auto_egg_use_queue(sweep_targets, 0, 1, reason="sweep")
        else:
            log.write("egg-pick ignored: current state does not support auto use queue")
            return True
        if armed:
            server_text = bear_mv_proxy.fmt_pos(server_pos) if server_pos is not None else "(none)"
            log.write(
                f"egg-pick{'-slow' if slow_pick else ''} sweep armed target={target.actor_id} "
                f"blueprint={target.blueprint} positions={armed} radius={radius:.1f} "
                f"server_pos={server_text} packet_shape="
                f"{'single-stationary-mv+ee' if slow_pick else 'mv*2+ee+mv*2'} "
                f"interval_moves={interval_moves if slow_pick else 1}"
            )
            for idx, pick_target in enumerate(sweep_targets[:MAX_EGG_PICK_SWEEP_CANDIDATES], start=1):
                log.write(
                    f"egg-pick candidate #{idx} force_pos={bear_mv_proxy.fmt_pos(pick_target.pos)} "
                    f"dist_to_actor={distance3(pick_target.pos, target.pos):.1f}"
                )
        return True

    if op in {"egg-focus", "focus-egg"}:
        if len(parts) not in {2, 3, 4}:
            log.write(
                f"bad sync command {stripped!r}: expected "
                f"'{op} GoldenEggN|actor_id [uses] [moves]'"
            )
            return True
        if not hasattr(state, "resolve_egg_target"):
            log.write("egg-focus ignored: current state does not support egg target lookup")
            return True
        target = state.resolve_egg_target(parts[1])
        if target is None:
            log.write(f"egg-focus ignored: unknown egg target {parts[1]!r}")
            return True
        if not target.use_rewrite:
            log.write(
                f"egg-focus ignored for {target.blueprint}: "
                "this target is a damage/setup object, not a direct pickup"
            )
            return True
        try:
            uses = DEFAULT_EGG_FOCUS_USES if len(parts) < 3 else max(1, int(parts[2]))
            moves = DEFAULT_EGG_FOCUS_MOVES if len(parts) < 4 else max(1, int(parts[3]))
        except ValueError as exc:
            log.write(f"bad sync command {stripped!r}: {exc}")
            return True
        if hasattr(state, "arm_egg_focus"):
            state.arm_egg_focus(target, uses, moves)
            log.write(
                f"egg focus armed target={target.actor_id} blueprint={target.blueprint} "
                f"uses={uses} moves={moves}; subsequent client E/use packets will be rewritten"
            )
        else:
            log.write("egg-focus ignored: current state does not support focus mode")
        return True

    if op in {"egg-focus-off", "focus-egg-off"} and len(parts) == 1:
        if hasattr(state, "clear_egg_focus"):
            state.clear_egg_focus()
        log.write("egg focus cleared")
        return True

    if op in {"egg-at", "use-egg-at"}:
        if len(parts) not in {5, 6}:
            log.write(
                f"bad sync command {stripped!r}: expected "
                f"'{op} GoldenEggN|actor_id X Y Z [retries]'"
            )
            return True
        if not hasattr(state, "resolve_egg_target"):
            log.write("egg-at ignored: current state does not support egg target lookup")
            return True
        target = state.resolve_egg_target(parts[1])
        if target is None:
            log.write(f"egg-at ignored: unknown egg target {parts[1]!r}")
            return True
        if not target.use_rewrite:
            log.write(
                f"egg-at ignored for {target.blueprint}: "
                "this target is a damage/setup object, not a direct pickup"
            )
            return True
        try:
            pos = (float(parts[2]), float(parts[3]), float(parts[4]))
            retries = DEFAULT_EGG_MANUAL_USE_RETRIES if len(parts) == 5 else max(1, int(parts[5]))
        except ValueError as exc:
            log.write(f"bad sync command {stripped!r}: {exc}")
            return True

        positioned_target = EggTarget(
            target.blueprint,
            target.actor_id,
            pos,
            target.use_rewrite,
            explicit_force=True,
        )
        if hasattr(state, "arm_egg_target"):
            state.arm_egg_target(positioned_target, DEFAULT_EGG_USE_REWRITE_COUNT)
            log.write(
                f"egg use rewrite armed next {DEFAULT_EGG_USE_REWRITE_COUNT} uses "
                f"target={positioned_target.actor_id} blueprint={positioned_target.blueprint} "
                f"force_pos={bear_mv_proxy.fmt_pos(positioned_target.pos)} source=manual-at"
            )
        if hasattr(state, "arm_auto_egg_use"):
            state.arm_auto_egg_use(positioned_target, 0, retries, DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES)
            log.write(
                f"egg-at auto use requested on next mv target={positioned_target.actor_id} "
                f"blueprint={positioned_target.blueprint} force_pos={bear_mv_proxy.fmt_pos(positioned_target.pos)} "
                f"retries={retries} interval={DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES} source=manual-at"
            )
        else:
            log.write("egg-at ignored: current state does not support auto use")
        return True

    if op in {"egg-at-current", "use-egg-at-current"}:
        if len(parts) not in {2, 3}:
            log.write(
                f"bad sync command {stripped!r}: expected "
                f"'{op} GoldenEggN|actor_id [retries]'"
            )
            return True
        if not hasattr(state, "resolve_egg_target"):
            log.write("egg-at-current ignored: current state does not support egg target lookup")
            return True
        if not hasattr(state, "get_last_positions"):
            log.write("egg-at-current ignored: current state does not track rewritten server position")
            return True

        target = state.resolve_egg_target(parts[1])
        if target is None:
            log.write(f"egg-at-current ignored: unknown egg target {parts[1]!r}")
            return True
        if not target.use_rewrite:
            log.write(
                f"egg-at-current ignored for {target.blueprint}: "
                "this target is a damage/setup object, not a direct pickup"
            )
            return True
        try:
            retries = DEFAULT_EGG_MANUAL_USE_RETRIES if len(parts) == 2 else max(1, int(parts[2]))
        except ValueError as exc:
            log.write(f"bad sync command {stripped!r}: invalid retries: {exc}")
            return True

        client_pos, server_pos = state.get_last_positions()
        if server_pos is None:
            log.write("egg-at-current ignored: no rewritten C->S mv has been observed yet")
            return True

        positioned_target = EggTarget(
            target.blueprint,
            target.actor_id,
            server_pos,
            target.use_rewrite,
            explicit_force=True,
        )
        if hasattr(state, "arm_egg_target"):
            state.arm_egg_target(positioned_target, DEFAULT_EGG_USE_REWRITE_COUNT)
            client_text = bear_mv_proxy.fmt_pos(client_pos) if client_pos is not None else "(none)"
            log.write(
                f"egg use rewrite armed next {DEFAULT_EGG_USE_REWRITE_COUNT} uses "
                f"target={positioned_target.actor_id} blueprint={positioned_target.blueprint} "
                f"force_pos={bear_mv_proxy.fmt_pos(positioned_target.pos)} "
                f"source=current-server-pos client_pos={client_text}"
            )
        if hasattr(state, "arm_auto_egg_use"):
            state.arm_auto_egg_use(positioned_target, 0, retries, DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES)
            log.write(
                f"egg-at-current auto use requested on next mv target={positioned_target.actor_id} "
                f"blueprint={positioned_target.blueprint} "
                f"force_pos={bear_mv_proxy.fmt_pos(positioned_target.pos)} "
                f"retries={retries} interval={DEFAULT_EGG_AUTO_USE_INTERVAL_MOVES} "
                "source=current-server-pos"
            )
        else:
            log.write("egg-at-current ignored: current state does not support auto use")
        return True

    if op in {"fixed", "pin"}:
        if len(parts) != 4:
            log.write(f"bad sync command {stripped!r}: expected '{op} X Y Z'")
            return True
        try:
            pos = (float(parts[1]), float(parts[2]), float(parts[3]))
        except ValueError as exc:
            log.write(f"bad sync command {stripped!r}: {exc}")
            return True
        state.set_pos(pos)
        state.mark_home()
        if hasattr(state, "set_follow"):
            state.set_follow(False)
        if hasattr(state, "clear_egg_target"):
            state.clear_egg_target()
        state.set_active(True)
        log.write(f"sync teleport armed fixed mv rewrite at {bear_mv_proxy.fmt_pos(pos)}")
        return True

    if op in {"sync-off", "tp-off", "egg-off"} and len(parts) == 1:
        state.set_active(False)
        if hasattr(state, "clear_egg_target"):
            state.clear_egg_target()
        if hasattr(state, "clear_egg_focus"):
            state.clear_egg_focus()
        log.write("sync teleport disabled server mv rewrite and cleared pending egg use rewrite")
        return True

    if op in {"sync-on", "tp-on", "egg-on"} and len(parts) == 1:
        force_pos, _, _, _, _ = state.snapshot()
        if force_pos is None:
            log.write("sync teleport enable ignored: no force_pos is set")
        else:
            state.set_active(True)
            log.write(f"sync teleport enabled server mv rewrite at {bear_mv_proxy.fmt_pos(force_pos)}")
        return True

    if op == "sync-status" and len(parts) == 1:
        if hasattr(state, "sync_snapshot"):
            (
                force_pos,
                active,
                auto_enable_target,
                stop,
                home_pos,
                follow,
                anchor,
                offset,
                trust_next_anchor,
                egg_target,
                egg_uses,
                focus_target,
                focus_uses,
                focus_moves,
                auto_use_target,
                auto_use_queue,
                auto_after_moves,
                auto_retries,
                auto_interval,
                egg_hold_pos,
                egg_hold_moves,
                egg_hold_label,
            ) = state.sync_snapshot()
            pos_text = bear_mv_proxy.fmt_pos(force_pos) if force_pos else "(none)"
            home_text = bear_mv_proxy.fmt_pos(home_pos) if home_pos else "(none)"
            anchor_text = bear_mv_proxy.fmt_pos(anchor) if anchor else "(none)"
            offset_text = bear_mv_proxy.fmt_pos(offset) if offset else "(none)"
            egg_text = (
                f"{egg_target.blueprint}/{egg_target.actor_id} remaining={egg_uses}"
                if egg_target is not None
                else "(none)"
            )
            auto_use_text = (
                f"{auto_use_target.blueprint}/{auto_use_target.actor_id} "
                f"after_moves={auto_after_moves} retries={auto_retries} interval={auto_interval}"
                if auto_use_target is not None
                else "(none)"
            )
            if auto_use_queue:
                first = auto_use_queue[0]
                auto_use_text = (
                    f"queue[{len(auto_use_queue)}] next={first.blueprint}/{first.actor_id} "
                    f"pos={bear_mv_proxy.fmt_pos(first.pos)} "
                    f"after_moves={auto_after_moves} retries={auto_retries} interval={auto_interval}"
                )
            focus_text = (
                f"{focus_target.blueprint}/{focus_target.actor_id} uses={focus_uses} moves={focus_moves}"
                if focus_target is not None
                else "(none)"
            )
            hold_text = (
                f"{egg_hold_label} remaining_mv={egg_hold_moves} pos={bear_mv_proxy.fmt_pos(egg_hold_pos)}"
                if egg_hold_pos is not None and egg_hold_label is not None
                else "(none)"
            )
            anchor_state = anchor_state_text(active, follow, offset)
            log.write(
                f"status active={active} mode={'follow' if follow else 'fixed'} "
                f"anchor_state={anchor_state} "
                f"target={pos_text} anchor={anchor_text} offset={offset_text} "
                f"trust_next_anchor={trust_next_anchor} "
                f"home={home_text} pending_egg_use={egg_text} focus_egg={focus_text} "
                f"pending_auto_use={auto_use_text} "
                f"egg_hold={hold_text} "
                f"auto_enable_target={auto_enable_target} stop={stop}"
            )
            return True
        return bear_mv_proxy.run_control_command("status", state, log)

    if op in {"where", "loc", "location"} and len(parts) == 1:
        if hasattr(state, "sync_snapshot") and hasattr(state, "get_last_positions"):
            (
                force_pos,
                active,
                _auto_enable_target,
                _stop,
                _home_pos,
                follow,
                anchor,
                offset,
                trust_next_anchor,
                _egg_target,
                _egg_uses,
                _focus_target,
                _focus_uses,
                _focus_moves,
                _auto_use_target,
                _auto_use_queue,
                _auto_after_moves,
                _auto_retries,
                _auto_interval,
                egg_hold_pos,
                egg_hold_moves,
                egg_hold_label,
            ) = state.sync_snapshot()
            client_pos, server_pos = state.get_last_positions()
            if client_pos is None and server_pos is None:
                log.write("where ignored: no C->S mv has been observed yet")
                return True
            target_text = bear_mv_proxy.fmt_pos(force_pos) if force_pos else "(none)"
            client_text = bear_mv_proxy.fmt_pos(client_pos) if client_pos else "(none)"
            server_text = bear_mv_proxy.fmt_pos(server_pos) if server_pos else "(none)"
            anchor_text = bear_mv_proxy.fmt_pos(anchor) if anchor else "(none)"
            offset_text = bear_mv_proxy.fmt_pos(offset) if offset else "(none)"
            nearest_text = "(none)"
            if server_pos is not None and hasattr(state, "nearest_known_egg_target"):
                nearest_target, nearest_distance = state.nearest_known_egg_target(server_pos)
                if nearest_target is not None:
                    nearest_text = (
                        f"{nearest_target.blueprint}/{nearest_target.actor_id} "
                        f"dist={nearest_distance:.1f}"
                    )
            hold_text = (
                f"{egg_hold_label} remaining_mv={egg_hold_moves} pos={bear_mv_proxy.fmt_pos(egg_hold_pos)}"
                if egg_hold_pos is not None and egg_hold_label is not None
                else "(none)"
            )
            anchor_state = anchor_state_text(active, follow, offset)
            log.write(
                f"where active={active} mode={'follow' if follow else 'fixed'} "
                f"anchor_state={anchor_state} "
                f"target={target_text} client_pos={client_text} server_pos={server_text} "
                f"anchor={anchor_text} offset={offset_text} "
                f"trust_next_anchor={trust_next_anchor} "
                f"nearest_egg={nearest_text} egg_hold={hold_text}"
            )
            return True
        return bear_mv_proxy.run_control_command("where", state, log)

    if op in {"trust-anchor", "trust-next", "force-anchor"} and len(parts) == 1:
        if hasattr(state, "arm_trust_next_anchor") and state.arm_trust_next_anchor():
            log.write(
                "sync teleport will trust the next active mv as the follow anchor; "
                "use only after the client-side screen has visibly teleported"
            )
        else:
            log.write("trust-anchor ignored: no active teleport target is set")
        return True

    if op in {"follow", "reanchor", "resync"} and len(parts) == 1:
        if hasattr(state, "set_follow"):
            state.set_follow(True)
        log.write("sync teleport mode set to follow; next active mv will re-anchor offset")
        return True

    if op == "fixed-mode" and len(parts) == 1:
        if hasattr(state, "set_follow"):
            state.set_follow(False)
        log.write("sync teleport mode set to fixed")
        return True

    return bear_mv_proxy.run_chat_control_command(stripped, state, log)


def relay_c2s(
    client,
    remote,
    state: SyncTeleportState,
    log: bear_mv_proxy.Log,
    show_move_every: int,
    chat_control_prefix: str | None,
    forward_chat_controls: bool,
) -> None:
    rewriter = SyncTeleportRewriter(
        state,
        log,
        show_move_every,
        chat_control_prefix=chat_control_prefix,
        forward_chat_controls=forward_chat_controls,
    )
    try:
        while True:
            _, _, _, stop, _ = state.snapshot()
            if stop:
                break
            chunk = client.recv(8192)
            if not chunk:
                break
            rewritten = rewriter.feed(chunk)
            if rewritten:
                remote.sendall(rewritten)
    except OSError as exc:
        log.write(f"C->S relay stopped: {exc}")
    finally:
        leftover = rewriter.flush_remaining()
        if leftover:
            try:
                remote.sendall(leftover)
            except OSError:
                pass
        bear_mv_proxy.shutdown_socket(remote)
        bear_mv_proxy.shutdown_socket(client)


def relay_s2c(
    remote,
    client,
    state: SyncTeleportState,
    log: bear_mv_proxy.Log,
    fire_ice_telemetry: bool,
) -> None:
    observer = S2CSpawnObserver(
        state,
        log,
        fire_ice=fire_ice_telemetry,
    )
    try:
        while True:
            _, _, _, stop, _ = state.snapshot()
            if stop:
                break
            chunk = remote.recv(8192)
            if not chunk:
                break
            observer.feed(chunk)
            client.sendall(chunk)
    except OSError as exc:
        log.write(f"S->C relay stopped: {exc}")
    finally:
        bear_mv_proxy.shutdown_socket(client)
        bear_mv_proxy.shutdown_socket(remote)


def handle_client(client, addr, args: argparse.Namespace, state: SyncTeleportState, log: bear_mv_proxy.Log) -> None:
    log.write(f"accepted client {addr[0]}:{addr[1]}")
    if hasattr(state, "reset_connection_state"):
        state.reset_connection_state()
        log.write(
            "sync connection state reset: active=False, no target, no anchor, no pending egg use rewrite"
        )
    try:
        remote = bear_mv_proxy.socket.create_connection(
            (args.remote_host, args.remote_port), timeout=args.connect_timeout
        )
    except OSError as exc:
        log.write(f"failed to connect remote {args.remote_host}:{args.remote_port}: {exc}")
        bear_mv_proxy.shutdown_socket(client)
        return

    log.write(f"connected remote {args.remote_host}:{args.remote_port}")
    threads = [
        bear_mv_proxy.threading.Thread(
            target=relay_c2s,
            args=(
                client,
                remote,
                state,
                log,
                args.show_move_every,
                args.chat_control_prefix,
                args.forward_chat_controls,
            ),
            daemon=True,
        ),
        bear_mv_proxy.threading.Thread(
            target=relay_s2c,
            args=(remote, client, state, log, args.fire_ice_telemetry),
            daemon=True,
        ),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    log.write(f"connection closed {addr[0]}:{addr[1]}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    parser.add_argument("--remote-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--connect-timeout", type=float, default=10.0)
    parser.add_argument("--force-position", nargs=3, type=float, metavar=("X", "Y", "Z"))
    parser.add_argument(
        "--active",
        action="store_true",
        help=(
            "Deprecated compatibility option. New gameplay connections always start with "
            "mv rewriting disabled; use an in-game !pa3 command to arm sync teleport."
        ),
    )
    parser.add_argument(
        "--fixed",
        action="store_true",
        help="Use Bear-style fixed coordinate rewriting instead of offset-follow rewriting.",
    )
    parser.add_argument("--show-move-every", type=int, default=30)
    parser.add_argument(
        "--follow-anchor-max-distance",
        type=float,
        default=DEFAULT_FOLLOW_ANCHOR_MAX_DISTANCE,
        help=(
            "Maximum distance between the first post-command client mv and the target before "
            "follow mode locks its offset. Farther mv packets are treated as stale pre-teleport "
            "movement and are temporarily rewritten to the target without anchoring."
        ),
    )
    parser.add_argument("--no-control", action="store_true", help="Disable stdin control commands.")
    parser.add_argument(
        "--chat-control-prefix",
        default="!pa3",
        help="Game chat prefix for sync controls. Use an empty string to disable chat controls.",
    )
    parser.add_argument(
        "--forward-chat-controls",
        action="store_true",
        help=(
            "Forward sync chat commands to the server after executing them. Default is to swallow "
            "them locally so commands do not appear in world chat."
        ),
    )
    parser.add_argument(
        "--control-script",
        type=Path,
        action="append",
        default=[],
        help="Read proxy control commands from a text file. May be repeated.",
    )
    parser.add_argument(
        "--no-fire-ice-telemetry",
        dest="fire_ice_telemetry",
        action="store_false",
        help="Disable read-only Magmarok health telemetry on the S->C stream.",
    )
    parser.add_argument(
        "--fire-ice-boss-log-only",
        action="store_true",
        help="Only write Fire/Ice boss health hint lines to the log/console.",
    )
    parser.set_defaults(fire_ice_telemetry=True)
    parser.add_argument("--log-file", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    force_pos = tuple(args.force_position) if args.force_position else None
    log_file = args.log_file
    if log_file is None:
        stamp = bear_mv_proxy.time.strftime("%Y%m%d-%H%M%S")
        log_file = DEFAULT_LOG_DIR / f"sync_teleport_proxy-{stamp}.log"
    raw_log = bear_mv_proxy.Log(log_file)
    log = BossOnlyLog(raw_log) if args.fire_ice_boss_log_only else raw_log

    state = SyncTeleportState(
        force_pos=force_pos,
        active=False,
        auto_enable_target=None,
        follow=not args.fixed,
        follow_anchor_max_distance=args.follow_anchor_max_distance,
    )
    try:
        log.write(
            f"starting sync proxy listen={args.listen_host}:{args.listen_port} "
            f"remote={args.remote_host}:{args.remote_port} log={log.path}"
        )
        if force_pos is not None:
            log.write(
                f"initial force_pos={bear_mv_proxy.fmt_pos(force_pos)} active=False "
                "(startup rewrite is disabled; arm it with an in-game !pa3 command)"
            )
        log.write(f"sync movement mode={'fixed' if args.fixed else 'follow'}")
        if not args.fixed:
            log.write(f"follow anchor max distance={args.follow_anchor_max_distance:.1f}")
        if args.fire_ice_telemetry:
            log.write("fire/ice Magmarok health telemetry enabled mode=read-only")
        else:
            log.write("fire/ice telemetry disabled")
        if args.chat_control_prefix:
            behavior = "forward" if args.forward_chat_controls else "swallow"
            log.write(f"sync chat prefix={args.chat_control_prefix!r} behavior={behavior}")
            log.write(
                'sync chat commands: "tp X Y Z|GoldenEggN", "egg X Y Z|GoldenEggN", "fixed X Y Z", '
                '"egg-use [GoldenEggN|actor_id] [retries]", '
                '"egg-replay GoldenEggN|actor_id [retries] [interval_moves]", '
                '"egg-pick GoldenEggN|actor_id [radius]", '
                '"egg-focus GoldenEggN|actor_id [uses] [moves]", "egg-focus-off", '
                '"egg-at GoldenEggN|actor_id X Y Z [retries]", '
                '"egg-at-current GoldenEggN|actor_id [retries]", '
                '"egg-debug [GoldenEggN|actor_id]", "where", "tp-off", "tp-on", '
                '"follow", "reanchor", "resync", "trust-anchor", "fixed-mode", "sync-status"; '
                "generic controls also remain available"
            )

        if args.control_script:
            bear_mv_proxy.threading.Thread(
                target=bear_mv_proxy.control_script_loop, args=(args.control_script, state, log), daemon=True
            ).start()

        if not args.no_control:
            bear_mv_proxy.threading.Thread(target=bear_mv_proxy.control_loop, args=(state, log), daemon=True).start()

        with bear_mv_proxy.socket.socket(bear_mv_proxy.socket.AF_INET, bear_mv_proxy.socket.SOCK_STREAM) as server:
            server.setsockopt(bear_mv_proxy.socket.SOL_SOCKET, bear_mv_proxy.socket.SO_REUSEADDR, 1)
            server.bind((args.listen_host, args.listen_port))
            server.listen(5)
            server.settimeout(1.0)
            while True:
                _, _, _, stop, _ = state.snapshot()
                if stop:
                    break
                try:
                    client, addr = server.accept()
                except bear_mv_proxy.socket.timeout:
                    continue
                bear_mv_proxy.threading.Thread(
                    target=handle_client, args=(client, addr, args, state, log), daemon=True
                ).start()
    except KeyboardInterrupt:
        log.write("received Ctrl+C")
        state.request_stop()
    finally:
        log.write("sync proxy stopped")
        log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
