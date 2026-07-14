#!/usr/bin/env python3
"""Summarize Magmarok health transitions from a LiveLogger text log."""

from __future__ import annotations

import argparse
import math
import re
import statistics
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


MAX_HEALTH = 10_000
HEAL_TRIGGER_HEALTH = 5_000
SELF_HEAL_AMOUNT = 4_975
PRE_SELF_HEAL_TARGET = MAX_HEALTH - SELF_HEAL_AMOUNT + 1
SELF_HEAL_MIN_DELTA = 4_000
FIRE_DAMAGE = 25
FIRE_HEAL_SCALE = FIRE_DAMAGE * 4
INT32_MAX = 2_147_483_647
INT32_MIN = -2_147_483_648
COMPLETION_WINDOW_SECONDS = 120.0
COMPLETION_WINDOW_LINES = 10_000

FLOAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
POS = rf"\(({FLOAT}), ({FLOAT}), ({FLOAT})\)"

TIME_RE = re.compile(r"^\[\s*([0-9]+(?:\.[0-9]+)?)\]")
SPAWN_RE = re.compile(rf"S->C spawn actor=(\d+) blueprint=([A-Za-z0-9_./-]+) pos={POS} health=(-?\d+)")
HEALTH_RE = re.compile(r"S->C actor=(\d+) health now (-?\d+)(?: \(raw=(\d+)\))?")
STATE_RE = re.compile(r"S->C actor=(\d+) state ([A-Za-z0-9_]+)=(on|off)")
TRIGGER_RE = re.compile(r'S->C actor=(\d+) trigger "([^"]+)" target=(-?\d+)')


@dataclass(frozen=True)
class HealthEvent:
    line_no: int
    t: float | None
    actor_id: int
    health: int


@dataclass(frozen=True)
class MarkerEvent:
    line_no: int
    t: float | None
    actor_id: int
    text: str


@dataclass(frozen=True)
class QuestEvent:
    line_no: int
    t: float | None
    text: str


@dataclass
class ParsedLog:
    path: Path
    magmarok_spawns: list[int]
    health_by_actor: dict[int, list[HealthEvent]]
    markers_by_actor: dict[int, list[MarkerEvent]]
    quest_events: list[QuestEvent]


def parse_time(line: str) -> float | None:
    match = TIME_RE.search(line)
    return float(match.group(1)) if match else None


def parse_log(path: Path) -> ParsedLog:
    magmarok_spawns: list[int] = []
    health_by_actor: dict[int, list[HealthEvent]] = {}
    markers_by_actor: dict[int, list[MarkerEvent]] = {}
    quest_events: list[QuestEvent] = []

    with path.open("r", encoding="utf-8", errors="replace") as fp:
        for line_no, line in enumerate(fp, 1):
            t = parse_time(line)

            spawn = SPAWN_RE.search(line)
            if spawn and spawn.group(2) == "Magmarok":
                magmarok_spawns.append(int(spawn.group(1)))

            health = HEALTH_RE.search(line)
            if health:
                actor_id = int(health.group(1))
                health_by_actor.setdefault(actor_id, []).append(
                    HealthEvent(line_no, t, actor_id, int(health.group(2)))
                )
                continue

            state = STATE_RE.search(line)
            if state and state.group(2) == "Healing":
                actor_id = int(state.group(1))
                markers_by_actor.setdefault(actor_id, []).append(
                    MarkerEvent(line_no, t, actor_id, f"state Healing={state.group(3)}")
                )
                continue

            trigger = TRIGGER_RE.search(line)
            if trigger and trigger.group(2) in {"Heal", "Dead"}:
                actor_id = int(trigger.group(1))
                markers_by_actor.setdefault(actor_id, []).append(
                    MarkerEvent(line_no, t, actor_id, f'trigger "{trigger.group(2)}"')
                )
                continue

            if any(
                marker in line
                for marker in (
                    'quest "Lava" completed',
                    'C->S use/interact target=5',
                    'add item "FlagOfTheLava"',
                    'picked up "LavaChest"',
                )
            ):
                quest_events.append(QuestEvent(line_no, t, line.strip()))

    return ParsedLog(path, magmarok_spawns, health_by_actor, markers_by_actor, quest_events)


def choose_actor(parsed: ParsedLog, requested_actor: int | None) -> int | None:
    if requested_actor is not None:
        return requested_actor

    for actor_id in reversed(parsed.magmarok_spawns):
        if actor_id in parsed.health_by_actor:
            return actor_id

    best_actor: int | None = None
    best_score = -1
    for actor_id, events in parsed.health_by_actor.items():
        if len(events) < 5:
            continue
        values = [event.health for event in events]
        deltas = [b.health - a.health for a, b in zip(events, events[1:])]
        score = len(events)
        if max(values) >= MAX_HEALTH - 200:
            score += 50
        if any(delta >= SELF_HEAL_MIN_DELTA for delta in deltas):
            score += 100
        if any(value < HEAL_TRIGGER_HEALTH for value in values):
            score += 50
        if actor_id in parsed.markers_by_actor:
            score += 25
        if score > best_score:
            best_actor = actor_id
            best_score = score
    return best_actor


def fmt_time(t: float | None) -> str:
    return f"{t:.3f}s" if t is not None else "?"


def float32(value: float) -> float:
    """Round a Python float to IEEE-754 binary32."""

    return struct.unpack("<f", struct.pack("<f", value))[0]


def fire_heal_float32(health: int) -> float:
    """Approximate the binary32 value consumed by ``cvttss2si`` in Magmarok::Damage."""

    health_f = float32(max(0.0, float(health)))
    ratio = float32(health_f / float32(float(MAX_HEALTH)))
    cubic = float32(float32(ratio * ratio) * ratio)
    return float32(float32(cubic * float32(float(FIRE_DAMAGE))) * float32(4.0))


def cvttss2si(value: float) -> tuple[int, bool]:
    """Model 32-bit SSE truncation, including the integer-indefinite result."""

    if not math.isfinite(value) or value < INT32_MIN or value >= 2_147_483_648:
        return INT32_MIN, True
    return int(value), False


def fire_heal_conversion(health: int) -> tuple[float, int, bool]:
    expression = fire_heal_float32(health)
    converted, overflow = cvttss2si(expression)
    return expression, converted, overflow


def fire_heal_amount(health: int) -> int:
    """Return the actual int32 conversion result, not an unbounded Python estimate."""

    _expression, converted, _overflow = fire_heal_conversion(health)
    return converted


def classify_delta(previous: int | None, current: int) -> str:
    if previous is None:
        return "first"
    delta = current - previous
    if previous > 0 and current < 0:
        return "conversion-overflow/death"
    if delta < 0:
        return "damage"
    if delta == SELF_HEAL_AMOUNT:
        return "self-heal"
    if delta > 0 and current < MAX_HEALTH:
        return "fire-heal-candidate"
    if delta > 0 and (previous > MAX_HEALTH or current > MAX_HEALTH):
        return "fire-heal-overmax"
    if delta == 0 and current >= MAX_HEALTH:
        return "visible-cap-repeat"
    return "health-update"


def interesting_health_events(events: list[HealthEvent]) -> Iterable[tuple[HealthEvent, int | None, int, str]]:
    for index, event in enumerate(events):
        previous = events[index - 1].health if index else None
        delta = 0 if previous is None else event.health - previous
        label = classify_delta(previous, event.health)
        if (
            index == 0
            or event.health <= PRE_SELF_HEAL_TARGET + 250
            or abs(delta) >= SELF_HEAL_MIN_DELTA
            or label in {"fire-heal-candidate", "fire-heal-overmax", "visible-cap-repeat", "conversion-overflow/death"}
        ):
            yield event, previous, delta, label


def summarize(parsed: ParsedLog, actor_id: int) -> str:
    events = parsed.health_by_actor.get(actor_id, [])
    if not events:
        return f"No health updates found for actor={actor_id}"

    deltas = [b.health - a.health for a, b in zip(events, events[1:])]
    small_positive = []
    for previous_event, event in zip(events, events[1:]):
        delta = event.health - previous_event.health
        if 0 < delta < SELF_HEAL_MIN_DELTA and event.health < MAX_HEALTH:
            small_positive.append(delta)

    self_heal_rows: list[tuple[HealthEvent, int, int]] = []
    overmax_fire_rows: list[tuple[HealthEvent, int, int, int]] = []
    conversion_overflow_rows: list[tuple[HealthEvent, int, int]] = []
    for previous_event, event in zip(events, events[1:]):
        delta = event.health - previous_event.health
        label = classify_delta(previous_event.health, event.health)
        if label == "self-heal":
            self_heal_rows.append((event, previous_event.health, delta))
        elif label == "fire-heal-overmax":
            overmax_fire_rows.append((event, previous_event.health, delta, fire_heal_amount(previous_event.health)))
        elif label == "conversion-overflow/death":
            conversion_overflow_rows.append((event, previous_event.health, delta))

    lines: list[str] = []
    lines.append(f"log={parsed.path}")
    lines.append(f"selected_actor={actor_id}")
    if parsed.magmarok_spawns:
        lines.append("magmarok_spawns=" + ",".join(str(actor) for actor in parsed.magmarok_spawns))
    else:
        lines.append("magmarok_spawns=(none in log; actor selected from health pattern)")
    lines.append(
        f"constants: max={MAX_HEALTH} trigger_below={HEAL_TRIGGER_HEALTH} "
        f"self_heal=+{SELF_HEAL_AMOUNT} target_pre_self_heal>={PRE_SELF_HEAL_TARGET}"
    )
    lines.append("")
    lines.append("health timeline:")
    for event, previous, delta, label in interesting_health_events(events):
        previous_text = "None" if previous is None else str(previous)
        extra = ""
        if label == "self-heal":
            short_by = max(0, PRE_SELF_HEAL_TARGET - (previous if previous is not None else event.health))
            over_max = max(0, event.health - MAX_HEALTH)
            extra = f" short_by={short_by} over_max={over_max}"
        elif label == "fire-heal-overmax":
            expected = fire_heal_amount(previous) if previous is not None else 0
            extra = f" expected_delta~={expected}"
        elif label == "fire-heal-candidate":
            short_by = max(0, PRE_SELF_HEAL_TARGET - event.health)
            extra = f" short_by={short_by}"
        elif label == "conversion-overflow/death":
            expression, converted, conversion_overflow = fire_heal_conversion(previous or 0)
            extra = (
                f" raw_unsigned={event.health & 0xFFFFFFFF} "
                f"heal_float32={expression:.9g} cvttss2si={converted} "
                f"conversion_overflow={str(conversion_overflow).lower()}"
            )
        lines.append(
            f"  line={event.line_no:>5} t={fmt_time(event.t):>9} "
            f"{previous_text:>5} -> {event.health:>5} delta={delta:+5d} {label}{extra}"
        )

    markers = parsed.markers_by_actor.get(actor_id, [])
    if markers:
        lines.append("")
        lines.append("healing markers:")
        for marker in markers:
            lines.append(f"  line={marker.line_no:>5} t={fmt_time(marker.t):>9} {marker.text}")

    lines.append("")
    if self_heal_rows:
        event, pre_self_heal, delta = self_heal_rows[0]
        short_by = max(0, PRE_SELF_HEAL_TARGET - pre_self_heal)
        over_max = max(0, event.health - MAX_HEALTH)
        lines.append(
            f"result: self-heal observed at line={event.line_no} "
            f"pre={pre_self_heal} post={event.health} delta={delta:+d}"
        )
        if over_max > 0:
            lines.append(f"phase: overmax reached; self-heal crossed max by {over_max}")
        else:
            if small_positive:
                median_tick = statistics.median(small_positive)
                needed_ticks = math.ceil(short_by / median_tick) if short_by else 0
                lines.append(
                    f"verdict: failed-to-cross; short_by={short_by}; "
                    f"observed_fire_heal_ticks={small_positive}; "
                    f"median_tick={median_tick:g}; extra_ticks_needed~={needed_ticks}"
                )
            else:
                lines.append(f"verdict: failed-to-cross; short_by={short_by}")
    else:
        min_health = min(event.health for event in events)
        lines.append(f"result: no self-heal jump observed; min_health={min_health}")

    if overmax_fire_rows:
        first_event, first_pre, first_delta, first_expected = overmax_fire_rows[0]
        last_event, last_pre, last_delta, last_expected = overmax_fire_rows[-1]
        lines.append(
            f"overmax-fire: first line={first_event.line_no} "
            f"{first_pre}->{first_event.health} delta={first_delta:+d} expected~={first_expected}; "
            f"last line={last_event.line_no} "
            f"{last_pre}->{last_event.health} delta={last_delta:+d} expected~={last_expected}; "
            f"updates={len(overmax_fire_rows)}"
        )

    if conversion_overflow_rows:
        event, previous, delta = conversion_overflow_rows[-1]
        expression, converted, conversion_overflow = fire_heal_conversion(previous)
        lines.append(
            f"conversion-overflow: line={event.line_no} pre={previous} "
            f"heal_float32={expression:.9g} cvttss2si={converted} "
            f"conversion_overflow={str(conversion_overflow).lower()} "
            f"post_signed={event.health} post_raw={event.health & 0xFFFFFFFF}"
        )

    anchor = conversion_overflow_rows[-1][0] if conversion_overflow_rows else None
    relevant_completion: list[QuestEvent] = []
    if anchor is not None:
        for marker in parsed.quest_events:
            if marker.line_no < anchor.line_no or marker.line_no - anchor.line_no > COMPLETION_WINDOW_LINES:
                continue
            if anchor.t is not None and marker.t is not None:
                if marker.t < anchor.t or marker.t - anchor.t > COMPLETION_WINDOW_SECONDS:
                    continue
            relevant_completion.append(marker)

    relevant_actor_markers = []
    for marker in markers:
        if anchor is None or marker.line_no < anchor.line_no:
            continue
        if marker.line_no - anchor.line_no > COMPLETION_WINDOW_LINES:
            continue
        if anchor.t is not None and marker.t is not None:
            if marker.t < anchor.t or marker.t - anchor.t > COMPLETION_WINDOW_SECONDS:
                continue
        relevant_actor_markers.append(marker)

    overmax_reached = any(event.health > MAX_HEALTH for event in events)
    conversion_overflow_observed = bool(conversion_overflow_rows)
    boss_dead = any(marker.text == 'trigger "Dead"' for marker in relevant_actor_markers)
    quest_completed = any('quest "Lava" completed' in marker.text for marker in relevant_completion)
    chest_used = any('C->S use/interact target=5' in marker.text for marker in relevant_completion)
    flag_awarded = any('add item "FlagOfTheLava"' in marker.text for marker in relevant_completion)
    chest_picked = any('picked up "LavaChest"' in marker.text for marker in relevant_completion)
    complete = all(
        (
            overmax_reached,
            conversion_overflow_observed,
            boss_dead,
            quest_completed,
            chest_used,
            flag_awarded,
        )
    )

    if relevant_completion:
        lines.append("")
        lines.append("correlated completion markers:")
        for marker in relevant_completion:
            lines.append(f"  line={marker.line_no:>5} t={fmt_time(marker.t):>9} {marker.text}")

    lines.append("")
    lines.append(f"overmax_reached={str(overmax_reached).lower()}")
    lines.append(f"conversion_overflow_observed={str(conversion_overflow_observed).lower()}")
    lines.append(f"boss_dead={str(boss_dead).lower()}")
    lines.append(f"quest_completed={str(quest_completed).lower()}")
    lines.append(f"chest_used={str(chest_used).lower()}")
    lines.append(f"flag_awarded={str(flag_awarded).lower()}")
    lines.append(f"chest_picked={str(chest_picked).lower()}")
    lines.append(f"verdict={'complete' if complete else 'partial'}")

    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="LiveLogger text log to analyze")
    parser.add_argument("--actor", type=int, help="Magmarok actor id if automatic selection is ambiguous")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    parsed = parse_log(args.log)
    actor_id = choose_actor(parsed, args.actor)
    if actor_id is None:
        print("No plausible Magmarok actor found.", file=sys.stderr)
        return 1
    print(summarize(parsed, actor_id))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
