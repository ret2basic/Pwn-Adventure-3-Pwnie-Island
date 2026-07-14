#!/usr/bin/env python3
"""Plan commands for a Bear/Unbearable proxy experiment."""

from __future__ import annotations

import argparse
import shlex
from pathlib import Path


DEFAULT_REMOTE_HOST = "149.62.44.202"
DEFAULT_PORT = 3002


def q(value: str | int | float) -> str:
    return shlex.quote(str(value))


def fmt_num(value: float, digits: int = 1) -> str:
    text = f"{value:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text == "-0":
        return "0"
    return text


def fmt_coords(coords: list[float], digits: int = 1) -> str:
    return " ".join(fmt_num(value, digits) for value in coords)


def line_join(parts: list[str]) -> str:
    return " ".join(part for part in parts if part)


def paths(slug: str) -> dict[str, str]:
    return {
        "proxy_log": f"logs/{slug}-proxy.log",
        "livelogger_log": f"logs/{slug}-livelogger.log",
        "control_script": f"notes/{slug}-controls.txt",
        "candidate_md": f"notes/{slug}-candidates.md",
        "run_note": f"notes/{slug}.md",
    }


def build_commands(args: argparse.Namespace) -> dict[str, str]:
    p = paths(args.slug)
    coords = fmt_coords(args.center)

    proxy_parts = [
        "python3",
        "challenges/03-unbearable-revenge/bear_mv_proxy.py",
        "--listen-host",
        q(args.listen_host),
        "--listen-port",
        str(args.listen_port),
        "--remote-host",
        q(args.remote_host),
        "--remote-port",
        str(args.remote_port),
        "--force-position",
        coords,
        "--show-move-every",
        str(args.proxy_show_move_every),
        "--log-file",
        q(p["proxy_log"]),
    ]
    if args.auto_enable_target is not None:
        proxy_parts.extend(["--auto-enable-target", str(args.auto_enable_target)])
    if args.active:
        proxy_parts.append("--active")
    if args.control_script:
        proxy_parts.extend(["--control-script", q(p["control_script"])])

    logger_parts = [
        "python3",
        "tools/01-network-protocol/live_gameplay_logger.py",
        "--interface",
        q(args.interface),
        "--game-port",
        str(args.remote_port),
        "--show-move-every",
        str(args.logger_show_move_every),
        "--show-spawn",
        "--log-file",
        q(p["livelogger_log"]),
    ]
    if args.quiet_tshark:
        logger_parts.append("--quiet-tshark")

    candidate_parts = [
        "python3",
        "challenges/03-unbearable-revenge/generate_bear_tree_candidates.py",
        "--center",
        coords,
        "--radius-x",
        fmt_num(args.radius_x),
        "--radius-y",
        fmt_num(args.radius_y),
        "--radius-z",
        fmt_num(args.radius_z),
        "--step-x",
        fmt_num(args.step_x),
        "--step-y",
        fmt_num(args.step_y),
        "--step-z",
        fmt_num(args.step_z),
        "--axis",
        args.axis,
        "--within-radius",
        fmt_num(args.within_radius),
        "--label",
        q(args.slug),
        "--mark-first",
        "--include-status",
    ]
    if args.wait_active is not None:
        candidate_parts.extend(["--wait-active", fmt_num(args.wait_active)])
    if args.pause_seconds:
        candidate_parts.extend(["--pause-seconds", fmt_num(args.pause_seconds)])

    candidate_md_parts = candidate_parts.copy()
    candidate_md_parts.extend(["--format", "markdown", ">", q(p["candidate_md"])])

    control_script_parts = candidate_parts.copy()
    control_script_parts.extend([">", q(p["control_script"])])

    analyze_parts = [
        "python3",
        "challenges/03-unbearable-revenge/analyze_bear_run.py",
        q(p["proxy_log"]),
        q(p["livelogger_log"]),
        "--events",
    ]

    note_parts = [
        "python3",
        "challenges/03-unbearable-revenge/write_bear_experiment_note.py",
        q(p["proxy_log"]),
        q(p["livelogger_log"]),
        "--title",
        q(args.title),
        "--slug",
        q(args.slug),
        "--description",
        q(args.description),
        "--hypothesis",
        q(args.hypothesis),
        "--coordinates",
        q(coords),
        "--proxy-command",
        q(line_join(proxy_parts)),
        "--logger-command",
        q(line_join(logger_parts)),
        "--out",
        q(p["run_note"]),
    ]

    return {
        "proxy": line_join(proxy_parts),
        "logger": line_join(logger_parts),
        "candidate_stdin": line_join(candidate_parts),
        "control_script": line_join(control_script_parts),
        "candidate_markdown": line_join(candidate_md_parts),
        "analyze": line_join(analyze_parts),
        "note": line_join(note_parts),
    }


def write_markdown(args: argparse.Namespace) -> str:
    p = paths(args.slug)
    commands = build_commands(args)
    coords = fmt_coords(args.center)

    lines: list[str] = []
    lines.append(f"# Bear Experiment Plan - {args.slug}")
    lines.append("")
    lines.append(f"- title: `{args.title}`")
    lines.append(f"- center: `{coords}`")
    lines.append(f"- interface: `{args.interface}`")
    lines.append(f"- proxy log: `{p['proxy_log']}`")
    lines.append(f"- LiveLogger log: `{p['livelogger_log']}`")
    if args.control_script:
        lines.append(f"- control script: `{p['control_script']}`")
    else:
        lines.append("- control mode: manual chat commands")
    lines.append(f"- run note: `{p['run_note']}`")
    lines.append("")
    lines.append("## 1. Start LiveLogger")
    lines.append("")
    lines.append("```bash")
    lines.append(commands["logger"])
    lines.append("```")
    lines.append("")
    if args.control_script:
        lines.append("## 2. Generate Control Script")
        lines.append("")
        lines.append("Generate this before starting the proxy:")
        lines.append("")
        lines.append("```bash")
        lines.append(commands["control_script"])
        lines.append("```")
        lines.append("")
        if args.auto_enable_target is None:
            lines.append("The script steps through candidate positions immediately. For BearChest-triggered scanning, rerun the planner with `--auto-enable-target 3 --wait-active 180`.")
        else:
            lines.append("The script waits for `--auto-enable-target` to activate after BearChest use, then steps through candidate positions with a pause between points.")
        lines.append("")
        proxy_heading = "## 3. Start Proxy"
        candidate_heading = "## 4. Inspect Candidate Commands"
        manual_heading = "## 5. Manual Gameplay Steps"
        analyze_heading = "## 6. Analyze"
        note_heading = "## 7. Write Run Note"
    else:
        proxy_heading = "## 2. Start Proxy"
        candidate_heading = "## 3. Generate Candidate Commands"
        manual_heading = "## 4. Manual Gameplay Steps"
        analyze_heading = "## 5. Analyze"
        note_heading = "## 6. Write Run Note"

    lines.append(proxy_heading)
    lines.append("")
    lines.append("```bash")
    lines.append(commands["proxy"])
    lines.append("```")
    lines.append("")
    lines.append(candidate_heading)
    lines.append("")
    if args.control_script:
        lines.append("For manual fallback, paste this output into the running proxy stdin:")
    else:
        lines.append("Paste the command output into the running proxy stdin:")
    lines.append("")
    lines.append("```bash")
    lines.append(commands["candidate_stdin"])
    lines.append("```")
    lines.append("")
    lines.append("Optional Markdown candidate table:")
    lines.append("")
    lines.append("```bash")
    lines.append(commands["candidate_markdown"])
    lines.append("```")
    lines.append("")
    lines.append(manual_heading)
    lines.append("")
    lines.append("1. Ensure the client is routed through the proxy.")
    lines.append("2. Enter UnbearableWoods and open BearChest.")
    if args.control_script:
        lines.append("3. The control script waits for BearChest use, then sweeps candidates while countdown runs.")
    else:
        lines.append("3. Type `!bear tree` in game chat when you want to enable mv rewriting.")
        lines.append("4. Type `!bear off` to disable mv rewriting.")
        lines.append("5. Optional: type `!bear tree X Y Z` to switch to a new coordinate and enable rewriting in one visible step.")
    lines.append("6. If a candidate looks promising, keep that coordinate pinned until the countdown finishes.")
    lines.append("7. After the run, stop LiveLogger and proxy cleanly.")
    lines.append("")
    lines.append(analyze_heading)
    lines.append("")
    lines.append("```bash")
    lines.append(commands["analyze"])
    lines.append("```")
    lines.append("")
    lines.append(note_heading)
    lines.append("")
    lines.append("```bash")
    lines.append(commands["note"])
    lines.append("```")
    lines.append("")
    lines.append("## Expected Signals")
    lines.append("")
    lines.append("- Good: countdown continues, no `BearChestLeftArea`, AK phase reached without AKRifle kill.")
    lines.append("- Bad: `BearChestLeftArea`, `countdown -1`, `last hit by item \"AKRifle\"`, or disconnect.")
    lines.append("")
    return "\n".join(lines)


def write_commands(args: argparse.Namespace) -> str:
    commands = build_commands(args)
    return "\n".join(f"{name}: {command}" for name, command in commands.items())


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--center", nargs=3, type=float, required=True, metavar=("X", "Y", "Z"))
    parser.add_argument("--interface", required=True, help="tshark interface number or device name for LiveLogger.")
    parser.add_argument("--title", default="Bear mv proxy experiment")
    parser.add_argument(
        "--description",
        default="Run Bear mv proxy with tree candidate sweep.",
    )
    parser.add_argument(
        "--hypothesis",
        default="If the server-side position is inside the tree collision, Bear AK line-of-sight will fail while countdown continues.",
    )
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    parser.add_argument("--remote-port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--auto-enable-target",
        type=int,
        default=None,
        help="Enable mv rewriting after seeing C->S use/interact for this target id. Omitted by default so chat commands control activation.",
    )
    parser.add_argument("--active", action="store_true")
    parser.add_argument(
        "--control-script",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Generate and pass a proxy control script path. Disabled by default for video-friendly manual chat control.",
    )
    parser.add_argument("--proxy-show-move-every", type=int, default=30)
    parser.add_argument("--logger-show-move-every", type=int, default=5)
    parser.add_argument("--quiet-tshark", action="store_true")
    parser.add_argument("--radius-x", type=float, default=100.0)
    parser.add_argument("--radius-y", type=float, default=100.0)
    parser.add_argument("--radius-z", type=float, default=60.0)
    parser.add_argument("--step-x", type=float, default=50.0)
    parser.add_argument("--step-y", type=float, default=50.0)
    parser.add_argument("--step-z", type=float, default=30.0)
    parser.add_argument("--axis", choices=("x", "y", "z", "xy", "xyz"), default="xyz")
    parser.add_argument("--within-radius", type=float, default=130.0)
    parser.add_argument(
        "--wait-active",
        type=float,
        default=None,
        help="Seconds for generated control script to wait for proxy auto-enable.",
    )
    parser.add_argument(
        "--pause-seconds",
        type=float,
        default=8.0,
        help="Seconds to hold each generated candidate coordinate.",
    )
    parser.add_argument("--format", choices=("markdown", "commands"), default="markdown")
    parser.add_argument("--out", type=Path, help="Write output to path; '-' or omitted writes stdout.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    text = write_markdown(args) if args.format == "markdown" else write_commands(args)
    if args.out is None or str(args.out) == "-":
        print(text)
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
