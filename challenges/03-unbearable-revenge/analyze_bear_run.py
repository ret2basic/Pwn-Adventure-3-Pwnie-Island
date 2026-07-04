#!/usr/bin/env python3
"""Summarize Bear/Unbearable LiveLogger and proxy experiment logs."""

from __future__ import annotations

import argparse
import csv
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, TextIO


FLOAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
POS = rf"\(({FLOAT}), ({FLOAT}), ({FLOAT})\)"

TIME_RE = re.compile(r"^\[\s*([0-9]+(?:\.[0-9]+)?)\]")
WALL_TIME_RE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\]")
SPAWN_RE = re.compile(rf"S->C spawn actor=(\d+) blueprint=([A-Za-z0-9_./-]+) pos={POS} health=(-?\d+)")
INITIAL_SPAWN_RE = re.compile(rf"S->C initial spawn actor=(\d+) pos={POS}")
USE_RE = re.compile(r"C->S use/interact target=(\d+)|C->S use target=(\d+)")
COUNTDOWN_RE = re.compile(r"S->C (?:PvP )?countdown (-?\d+)")
STATE_RE = re.compile(r"S->C actor=(\d+) state ([A-Za-z0-9_]+)=(on|off)")
TRIGGER_RE = re.compile(r'S->C actor=(\d+) trigger "([^"]+)" target=(-?\d+)')
HEALTH_RE = re.compile(r"S->C actor=(\d+) health now (-?\d+)(?: \(raw=(\d+)\))?")
LAST_HIT_RE = re.compile(r'S->C last hit by item "([^"]*)"')
KILL_RE = re.compile(r'S->C kill actor=(\d+) killer=(\d+) item="([^"]*)"')
ADD_ITEM_RE = re.compile(r'S->C add item "([^"]+)" count=(-?\d+)')
PICKUP_RE = re.compile(r'S->C picked up "([^"]+)"')
DISPLAY_RE = re.compile(r'S->C display title="([^"]*)" message="([^"]*)"')
PROXY_PATCH_RE = re.compile(rf"C->S mv #(\d+) patched {POS}\s*->\s*{POS}")
PROXY_PASS_RE = re.compile(rf"C->S mv #(\d+) pass {POS}")
PROXY_AUTO_RE = re.compile(r"C->S use target=(\d+); auto-enabled mv rewrite to")
PROXY_CONTROL_POS_RE = re.compile(rf"control set force_pos={POS}")
PROXY_NUDGE_RE = re.compile(rf"control nudged force_pos by {POS} -> {POS}")
PROXY_MARK_RE = re.compile(rf"control marked home_pos={POS}")
PROXY_BACK_RE = re.compile(rf"control restored force_pos={POS}")
PROXY_NOTE_RE = re.compile(r"control note: (.*)")
PROXY_SLEEP_RE = re.compile(r"control sleep ([0-9]+(?:\.[0-9]+)?)s")
PROXY_WAIT_RE = re.compile(r"control wait-active (begin|done|timeout|stopped)(?: timeout=([^ ]+)| elapsed=([^ ]+))?")
PROXY_SCRIPT_RE = re.compile(r"control script (start|done|stopped|requested stop|error): (.*)")


@dataclass(frozen=True)
class Event:
    path: str
    line_no: int
    label: str
    text: str
    t: float | None = None
    wall_time: str | None = None
    value: str | None = None

    def when(self) -> str:
        if self.t is not None:
            return f"{self.t:.3f}s"
        if self.wall_time is not None:
            return self.wall_time
        return "?"


@dataclass
class BearRun:
    path: str
    events: list[Event]
    counters: Counter[str]
    player_actor: int | None = None
    bear_chest_actor: int | None = None
    bear_chest_pos: tuple[float, float, float] | None = None
    countdowns: list[tuple[Event, int]] | None = None
    armed_on: list[Event] | None = None
    armed_off: list[Event] | None = None
    left_area: list[Event] | None = None
    ak_hits: list[Event] | None = None
    kills: list[Event] | None = None
    pickups: list[Event] | None = None
    add_items: list[Event] | None = None
    proxy_events: list[Event] | None = None

    def __post_init__(self) -> None:
        self.countdowns = []
        self.armed_on = []
        self.armed_off = []
        self.left_area = []
        self.ak_hits = []
        self.kills = []
        self.pickups = []
        self.add_items = []
        self.proxy_events = []


def parse_time(text: str) -> tuple[float | None, str | None]:
    match = TIME_RE.search(text)
    if match:
        return float(match.group(1)), None
    match = WALL_TIME_RE.search(text)
    if match:
        return None, match.group(1)
    return None, None


def pos_from_groups(groups: tuple[str, str, str]) -> tuple[float, float, float]:
    return (float(groups[0]), float(groups[1]), float(groups[2]))


def short_line(text: str, limit: int = 180) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def make_event(path: str, line_no: int, text: str, label: str, value: str | None = None) -> Event:
    t, wall_time = parse_time(text)
    return Event(path=path, line_no=line_no, label=label, text=text.rstrip("\n"), t=t, wall_time=wall_time, value=value)


def parse_run(path: str, lines: Iterable[str]) -> BearRun:
    run = BearRun(path=path, events=[], counters=Counter())
    for line_no, raw in enumerate(lines, 1):
        text = raw.rstrip("\n")

        match = PROXY_AUTO_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-auto-enable", match.group(1))
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            run.counters["bear-chest-use"] += 1
            continue

        match = INITIAL_SPAWN_RE.search(text)
        if match:
            run.player_actor = int(match.group(1))
            event = make_event(path, line_no, text, "initial-spawn", match.group(1))
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = SPAWN_RE.search(text)
        if match:
            actor_id = int(match.group(1))
            blueprint = match.group(2)
            if blueprint == "BearChest":
                run.bear_chest_actor = actor_id
                run.bear_chest_pos = pos_from_groups(match.group(3, 4, 5))
                event = make_event(path, line_no, text, "bear-chest-spawn", str(actor_id))
                run.events.append(event)
                run.counters[event.label] += 1
            elif "Bear" in blueprint:
                event = make_event(path, line_no, text, "bear-spawn", f"{actor_id}:{blueprint}")
                run.counters[event.label] += 1
            continue

        match = USE_RE.search(text)
        if match:
            target = int(match.group(1) or match.group(2))
            label = "bear-chest-use" if target == run.bear_chest_actor or target == 3 else "use"
            event = make_event(path, line_no, text, label, str(target))
            if label == "bear-chest-use":
                run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = DISPLAY_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "display", match.group(1))
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = COUNTDOWN_RE.search(text)
        if match:
            value = int(match.group(1))
            event = make_event(path, line_no, text, "countdown", str(value))
            run.countdowns.append((event, value))
            run.counters[event.label] += 1
            if value in {299, 120, 100, 90, 89, 88, 30, 0, -1}:
                run.events.append(event)
            continue

        match = STATE_RE.search(text)
        if match:
            actor_id = int(match.group(1))
            name = match.group(2)
            state = match.group(3)
            if name == "Armed":
                event = make_event(path, line_no, text, f"armed-{state}", str(actor_id))
                if state == "on":
                    run.armed_on.append(event)
                else:
                    run.armed_off.append(event)
                run.events.append(event)
                run.counters[event.label] += 1
            continue

        match = TRIGGER_RE.search(text)
        if match:
            actor_id = int(match.group(1))
            name = match.group(2)
            target = int(match.group(3))
            if name == "BearChestLeftArea":
                event = make_event(path, line_no, text, "left-area", f"{actor_id}->{target}")
                run.left_area.append(event)
                run.events.append(event)
                run.counters[event.label] += 1
            elif name in {"Attack", "AttackHit", "Dead"}:
                run.counters[f"trigger-{name}"] += 1
            continue

        match = HEALTH_RE.search(text)
        if match:
            actor_id = int(match.group(1))
            value = int(match.group(2))
            if run.player_actor is not None and actor_id == run.player_actor:
                event = make_event(path, line_no, text, "player-health", str(value))
                if value <= 50:
                    run.events.append(event)
                run.counters[event.label] += 1
            continue

        match = LAST_HIT_RE.search(text)
        if match:
            item = match.group(1)
            label = "ak-hit" if item == "AKRifle" else "last-hit"
            event = make_event(path, line_no, text, label, item)
            if label == "ak-hit":
                run.ak_hits.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = KILL_RE.search(text)
        if match:
            item = match.group(3)
            label = "ak-kill" if item == "AKRifle" else "kill"
            event = make_event(path, line_no, text, label, f"{match.group(1)}:{match.group(2)}:{item}")
            run.kills.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = ADD_ITEM_RE.search(text)
        if match:
            item = match.group(1)
            label = "flag-item" if item.startswith("FlagOf") else "add-item"
            event = make_event(path, line_no, text, label, f"{item}:{match.group(2)}")
            run.add_items.append(event)
            if label == "flag-item":
                run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PICKUP_RE.search(text)
        if match:
            pickup = match.group(1)
            label = "achievement" if pickup.startswith("Achievement_") else "pickup"
            event = make_event(path, line_no, text, label, pickup)
            run.pickups.append(event)
            if label == "achievement" or "Chest" in pickup:
                run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_PATCH_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-patched", match.group(1))
            run.proxy_events.append(event)
            run.counters[event.label] += 1
            if run.counters[event.label] <= 5:
                run.events.append(event)
            continue

        match = PROXY_PASS_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-pass", match.group(1))
            run.proxy_events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_AUTO_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-auto-enable", match.group(1))
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_CONTROL_POS_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-control-pos")
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_NUDGE_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-nudge")
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_MARK_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-mark")
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_BACK_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-back")
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_NOTE_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-note", match.group(1))
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_SLEEP_RE.search(text)
        if match:
            event = make_event(path, line_no, text, "proxy-sleep", match.group(1))
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_WAIT_RE.search(text)
        if match:
            state = match.group(1)
            event = make_event(path, line_no, text, f"proxy-wait-active-{state}", match.group(2) or match.group(3))
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue

        match = PROXY_SCRIPT_RE.search(text)
        if match:
            state = match.group(1).replace(" ", "-")
            event = make_event(path, line_no, text, f"proxy-script-{state}", match.group(2))
            run.proxy_events.append(event)
            run.events.append(event)
            run.counters[event.label] += 1
            continue
    return run


def read_runs(paths: list[str]) -> list[BearRun]:
    runs: list[BearRun] = []
    for raw_path in paths:
        if raw_path == "-":
            runs.append(parse_run("<stdin>", sys.stdin))
            continue
        path = Path(raw_path)
        with path.open("r", encoding="utf-8", errors="replace") as fp:
            runs.append(parse_run(str(path), fp))
    return runs


def fmt_pos(pos: tuple[float, float, float] | None) -> str:
    if pos is None:
        return "(unknown)"
    return f"({pos[0]:.1f}, {pos[1]:.1f}, {pos[2]:.1f})"


def first_event(events: list[Event]) -> Event | None:
    return events[0] if events else None


def last_countdown(run: BearRun) -> tuple[Event, int] | None:
    if not run.countdowns:
        return None
    return run.countdowns[-1]


def min_countdown(run: BearRun) -> tuple[Event, int] | None:
    if not run.countdowns:
        return None
    return min(run.countdowns, key=lambda item: item[1])


def countdown_reached(run: BearRun, value: int) -> Event | None:
    for event, count in run.countdowns:
        if count <= value:
            return event
    return None


def verdict(run: BearRun) -> str:
    flag_items = [event for event in run.add_items if event.label == "flag-item"]
    bear_flags = [event for event in flag_items if event.value and "Bear" in event.value]
    if bear_flags:
        return "success: Bear flag item observed"
    if any(event.label == "ak-kill" for event in run.kills):
        return "failed after AK phase: player killed by AKRifle"
    if run.left_area:
        return "failed early: BearChestLeftArea trigger observed"
    if min_countdown(run) and min_countdown(run)[1] == -1:
        return "failed/cancelled: countdown reached -1"
    if flag_items:
        return "partial/suspicious: flag item observed, but not a Bear flag"
    if run.armed_on and not run.kills:
        return "interesting: AK phase reached without a logged kill"
    if run.countdowns:
        return "incomplete: countdown started but no terminal result in this log"
    if run.proxy_events:
        return "proxy-only log: inspect together with matching LiveLogger log"
    return "no Bear task evidence found"


def print_event(prefix: str, event: Event) -> None:
    print(f"{prefix}{event.when()} {event.path}:{event.line_no} {short_line(event.text)}")


def print_summary(run: BearRun, args: argparse.Namespace) -> None:
    print(f"== {run.path} ==")
    print(f"verdict: {verdict(run)}")
    if run.player_actor is not None:
        print(f"player actor: {run.player_actor}")
    if run.bear_chest_actor is not None:
        print(f"BearChest actor: {run.bear_chest_actor} pos={fmt_pos(run.bear_chest_pos)}")

    if run.countdowns:
        first_count_event, first_count = run.countdowns[0]
        last_count_event, last_count = last_countdown(run)
        min_count_event, min_count = min_countdown(run)
        print(
            f"countdown: first={first_count} at {first_count_event.when()}, "
            f"last={last_count} at {last_count_event.when()}, min={min_count} at {min_count_event.when()}, "
            f"samples={len(run.countdowns)}"
        )

    for label, events in [
        ("first left-area", run.left_area),
        ("first Armed=on", run.armed_on),
        ("first AK hit", run.ak_hits),
        ("first kill", run.kills),
    ]:
        event = first_event(events)
        if event is not None:
            print_event(f"{label}: ", event)

    for threshold in args.thresholds:
        event = countdown_reached(run, threshold)
        if event is not None:
            print_event(f"countdown <= {threshold}: ", event)

    interesting_items = [event for event in run.add_items + run.pickups if event.label in {"flag-item", "achievement", "pickup"}]
    if interesting_items:
        print("items/pickups:")
        for event in interesting_items[: args.limit]:
            print_event("  ", event)

    if run.proxy_events:
        print(
            "proxy: "
            f"patched={run.counters['proxy-patched']} "
            f"pass={run.counters['proxy-pass']} "
            f"auto_enable={run.counters['proxy-auto-enable']} "
            f"control_pos={run.counters['proxy-control-pos']} "
            f"nudge={run.counters['proxy-nudge']} "
            f"mark={run.counters['proxy-mark']} "
            f"back={run.counters['proxy-back']} "
            f"note={run.counters['proxy-note']} "
            f"sleep={run.counters['proxy-sleep']} "
            f"wait_done={run.counters['proxy-wait-active-done']} "
            f"wait_timeout={run.counters['proxy-wait-active-timeout']} "
            f"script_start={run.counters['proxy-script-start']}"
        )

    print(
        "counters: "
        + ", ".join(f"{key}={value}" for key, value in sorted(run.counters.items()) if value)
    )

    if args.events:
        print("timeline:")
        for event in run.events[: args.limit]:
            print_event("  ", event)
    print()


def write_csv(runs: list[BearRun], out: TextIO) -> None:
    writer = csv.writer(out)
    writer.writerow(
        [
            "file",
            "verdict",
            "player_actor",
            "bear_chest_actor",
            "bear_chest_x",
            "bear_chest_y",
            "bear_chest_z",
            "countdown_first",
            "countdown_last",
            "countdown_min",
            "left_area",
            "armed_on",
            "ak_hits",
            "kills",
            "flag_items",
            "achievements",
            "proxy_patched",
            "proxy_auto_enable",
            "proxy_nudge",
            "proxy_mark",
            "proxy_back",
            "proxy_note",
            "proxy_sleep",
            "proxy_wait_done",
            "proxy_wait_timeout",
            "proxy_script_start",
        ]
    )
    for run in runs:
        first_count = run.countdowns[0][1] if run.countdowns else ""
        last_count = last_countdown(run)[1] if run.countdowns else ""
        min_count = min_countdown(run)[1] if run.countdowns else ""
        chest = run.bear_chest_pos or ("", "", "")
        writer.writerow(
            [
                run.path,
                verdict(run),
                "" if run.player_actor is None else run.player_actor,
                "" if run.bear_chest_actor is None else run.bear_chest_actor,
                chest[0],
                chest[1],
                chest[2],
                first_count,
                last_count,
                min_count,
                len(run.left_area),
                len(run.armed_on),
                len(run.ak_hits),
                len(run.kills),
                sum(1 for event in run.add_items if event.label == "flag-item"),
                sum(1 for event in run.pickups if event.label == "achievement"),
                run.counters["proxy-patched"],
                run.counters["proxy-auto-enable"],
                run.counters["proxy-nudge"],
                run.counters["proxy-mark"],
                run.counters["proxy-back"],
                run.counters["proxy-note"],
                run.counters["proxy-sleep"],
                run.counters["proxy-wait-active-done"],
                run.counters["proxy-wait-active-timeout"],
                run.counters["proxy-script-start"],
            ]
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", help="LiveLogger/proxy .log paths, or '-' for stdin.")
    parser.add_argument("--events", action="store_true", help="Print a compact timeline of recognized events.")
    parser.add_argument("--limit", type=int, default=40, help="Maximum events/items to print per section.")
    parser.add_argument(
        "--thresholds",
        nargs="*",
        type=int,
        default=[120, 100, 90, 89, 30, 0],
        help="Countdown thresholds to highlight.",
    )
    parser.add_argument("--csv", action="store_true", help="Write one summary row per log as CSV.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.limit < 1:
        raise SystemExit("--limit must be >= 1")
    runs = read_runs(args.logs)
    if args.csv:
        write_csv(runs, sys.stdout)
        return 0
    for run in runs:
        print_summary(run, args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
