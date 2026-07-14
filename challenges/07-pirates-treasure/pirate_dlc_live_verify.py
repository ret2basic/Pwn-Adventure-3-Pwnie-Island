#!/usr/bin/env python3
"""Run the Pirate DLC live evidence loop.

The preferred final-proof mode is ``--watch-only``: start LiveLogger on one or
more capture interfaces, wait for a fresh gameplay session, and keep watching
the real client UI submission until ``submit_dlc_key`` and ``FlagOfThePirate``
appear in the log. The protocol-level submitter path remains available as a
diagnostic fallback, but it is not the default evidence route.
"""

from __future__ import annotations

import argparse
import configparser
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from pirate_dlc_keygen import verify_key
from pirate_dlc_wait_session import DEFAULT_KEY, SESSION_RE, initial_offset, read_new_lines
from analyze_pirate_dlc_log import summarize


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent
NETWORK_TOOLS = ROOT / "tools" / "01-network-protocol"
LOG_DIR = ROOT / "logs"
DIRECT_MASTER_HOST = "master.pwn3"
DIRECT_MASTER_PORT = "3333"
DIRECT_GAME_HOST = "game.pwn3"
DIRECT_GAME_PORT = "3000"
DEFAULT_TSHARK_WIN = "/mnt/c/Program Files/Wireshark/tshark.exe"
AUTO_INTERFACE_NAME_RE = re.compile(r"\((?P<name>.*)\)\s*$")
AUTO_INTERFACE_DENY_RE = re.compile(
    r"loopback|bluetooth|vmware|virtualbox|npcap loopback|adapter for loopback|etwdump",
    re.IGNORECASE,
)
AUTO_INTERFACE_PREFER_RE = re.compile(r"\b(wi-?fi|ethernet|vEthernet)\b", re.IGNORECASE)
WINDOWS_ADAPTER_DENY_RE = re.compile(r"loopback|bluetooth|vmware|virtualbox", re.IGNORECASE)


def run_and_log(command: list[str], label: str) -> int:
    log(f"[live-verify] {label}: {' '.join(command)}")
    proc = subprocess.Popen(
        command,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        log(line.rstrip("\n"))
    return proc.wait()


class RunLog:
    def __init__(self, path: Path | None):
        self.path = path
        self._fh = None

    def __enter__(self) -> "RunLog":
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = self.path.open("w", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh is not None:
            self._fh.close()

    def write(self, line: str) -> None:
        print(line, flush=True)
        if self._fh is not None:
            self._fh.write(line + "\n")
            self._fh.flush()


RUN_LOG: RunLog | None = None


def log(line: str, *, stderr: bool = False) -> None:
    if RUN_LOG is None:
        print(line, file=sys.stderr if stderr else sys.stdout, flush=True)
    else:
        RUN_LOG.write(line)


def read_server_config(path: Path) -> dict[str, str]:
    parser = configparser.ConfigParser()
    if not path.is_file():
        raise FileNotFoundError(f"server.ini not found: {path}")
    parser.read(path, encoding="utf-8")
    return {
        "master_host": parser.get("MasterServer", "Hostname", fallback=""),
        "master_port": parser.get("MasterServer", "Port", fallback=""),
        "game_host": parser.get("GameServer", "Hostname", fallback=""),
        "game_port": parser.get("GameServer", "Port", fallback=""),
    }


def server_config_is_direct(config: dict[str, str]) -> bool:
    return (
        config["master_host"] == DIRECT_MASTER_HOST
        and config["master_port"] == DIRECT_MASTER_PORT
        and config["game_host"] == DIRECT_GAME_HOST
        and config["game_port"] == DIRECT_GAME_PORT
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", default="10", help="tshark interface for LiveLogger")
    parser.add_argument(
        "--interfaces",
        help=(
            "comma-separated tshark interfaces to capture in parallel, e.g. 10,9. "
            "Use 'auto' to derive likely Wi-Fi/Ethernet interfaces from tshark -D. "
            "Overrides --interface."
        ),
    )
    parser.add_argument("--fallback-interface", default="9", help="shown in the error message if no session appears")
    parser.add_argument("--server-ip", default="149.62.44.202")
    parser.add_argument("--game-port", type=int, default=3002)
    parser.add_argument("--key", default=DEFAULT_KEY)
    parser.add_argument("--log-file", type=Path, help="LiveLogger output log")
    parser.add_argument("--submit-log", type=Path, help="pirate_dlc_submit.py output log")
    parser.add_argument("--run-log", type=Path, help="wrapper status log path")
    parser.add_argument("--timeout", type=float, default=240.0, help="seconds to wait for a fresh LiveLogger session")
    parser.add_argument("--post-submit-seconds", type=float, default=8.0)
    parser.add_argument(
        "--watch-only",
        action="store_true",
        help="do not open a second connection or submit; only capture the real client UI submission",
    )
    parser.add_argument(
        "--allow-token-capture",
        action="store_true",
        help=(
            "explicitly allow a private LiveLogger --show-session-token capture for the "
            "diagnostic protocol-submitter mode; never publish that log"
        ),
    )
    parser.add_argument(
        "--watch-success-timeout",
        type=float,
        default=300.0,
        help="seconds to wait after session capture for real-client submit_dlc_key and FlagOfThePirate",
    )
    parser.add_argument(
        "--server-ini",
        type=Path,
        help=(
            "optional path to the private game server.ini; when supplied, verify that it "
            "uses the normal direct master.pwn3/game.pwn3 endpoints"
        ),
    )
    parser.add_argument(
        "--skip-server-config-check",
        action="store_true",
        help="do not require a supplied --server-ini to point at the normal direct server config",
    )
    parser.add_argument("--dry-run", action="store_true", help="print the planned commands without starting tshark")
    parser.add_argument("--keep-logger-running", action="store_true", help="do not stop LiveLogger after submit")
    return parser.parse_args()


def interface_list(args: argparse.Namespace) -> list[str]:
    if args.interfaces:
        if args.interfaces.strip().lower() == "auto":
            return auto_interface_list()
        values = [item.strip() for item in args.interfaces.split(",") if item.strip()]
        if not values:
            raise SystemExit("--interfaces did not contain any interface values")
        return values
    return [str(args.interface)]


def find_tshark() -> str:
    if Path(DEFAULT_TSHARK_WIN).exists():
        return DEFAULT_TSHARK_WIN
    return "tshark"


def parse_tshark_interfaces(output: str) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for line in output.splitlines():
        match = re.match(r"\s*(?P<num>\d+)\.\s+(?P<device>\S+)(?:\s+(?P<tail>.*))?$", line)
        if not match:
            continue
        num = match.group("num")
        device = match.group("device")
        tail = match.group("tail") or ""
        name_match = AUTO_INTERFACE_NAME_RE.search(tail)
        name = name_match.group("name") if name_match else tail.strip()
        rows.append((num, device, name))
    return rows


def active_windows_adapter_names() -> set[str]:
    command = [
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "Get-NetAdapter | Select-Object Name,Status | ConvertTo-Json -Compress",
    ]
    try:
        output = subprocess.check_output(command, text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return set()
    try:
        parsed = json.loads(output)
    except json.JSONDecodeError:
        return set()
    if isinstance(parsed, dict):
        rows = [parsed]
    elif isinstance(parsed, list):
        rows = parsed
    else:
        return set()

    names: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name", ""))
        status = str(row.get("Status", ""))
        if status.lower() != "up":
            continue
        if WINDOWS_ADAPTER_DENY_RE.search(name):
            continue
        names.add(name)
    return names


def auto_interface_list() -> list[str]:
    try:
        output = subprocess.check_output([find_tshark(), "-D"], text=True, stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"failed to list tshark interfaces for --interfaces auto: {exc}") from exc

    parsed = parse_tshark_interfaces(output)
    active_names = active_windows_adapter_names()
    active: list[str] = []
    preferred: list[str] = []
    fallback: list[str] = []
    for num, _device, name in parsed:
        if AUTO_INTERFACE_DENY_RE.search(name):
            continue
        if name in active_names:
            active.append(num)
            continue
        if AUTO_INTERFACE_PREFER_RE.search(name):
            preferred.append(num)
        else:
            fallback.append(num)

    values = active or preferred or fallback
    if not values:
        raise SystemExit("no usable tshark interfaces found for --interfaces auto")
    return list(dict.fromkeys(values))


def path_for_interface(path: Path, iface: str, multiple: bool) -> Path:
    if not multiple:
        return path
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in iface)
    return path.with_name(f"{path.stem}-if{safe}{path.suffix}")


def stop_process(proc: subprocess.Popen[bytes] | subprocess.Popen[str], label: str) -> None:
    if proc.poll() is not None:
        return
    log(f"[live-verify] stopping {label}")
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def wait_for_any_session(
    live_logs: dict[str, Path],
    timeout: float,
    poll: float = 0.25,
) -> tuple[str, int, str, str]:
    deadline = time.monotonic() + timeout
    offsets = {iface: initial_offset(path, include_existing=True) for iface, path in live_logs.items()}
    last_lines: dict[str, str] = {}
    while time.monotonic() <= deadline:
        for iface, live_log in live_logs.items():
            offsets[iface], lines = read_new_lines(live_log, offsets[iface])
            for line in lines:
                last_lines[iface] = line.rstrip("\n")
                match = SESSION_RE.search(line)
                if match:
                    return iface, int(match.group("character")), match.group("token"), last_lines[iface]
        time.sleep(poll)

    detail = "; ".join(f"if{iface}: last_line={last_lines.get(iface, '')!r}" for iface in live_logs)
    raise TimeoutError(f"no fresh session line found in any LiveLogger log within {timeout:.1f}s; {detail}")


def verdict_line(summary: str) -> str:
    for line in summary.splitlines():
        if line.startswith("verdict: "):
            return line.removeprefix("verdict: ")
    return "no analyzer verdict yet"


def wait_for_success(
    logs: list[Path],
    timeout: float,
    poll: float = 1.0,
    progress_interval: float = 15.0,
) -> tuple[int, str]:
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    next_progress = started + progress_interval
    last_code = 1
    last_text = ""
    while time.monotonic() <= deadline:
        existing = [path for path in logs if path.exists()]
        if existing:
            last_code, last_text = summarize(existing, require_submit=True)
            if last_code == 0:
                return last_code, last_text
        now = time.monotonic()
        if progress_interval > 0 and now >= next_progress:
            elapsed = now - started
            remaining = max(0.0, deadline - now)
            log(
                "[live-verify] watch-only waiting "
                f"elapsed={elapsed:.0f}s remaining={remaining:.0f}s verdict={verdict_line(last_text)}"
            )
            next_progress = now + progress_interval
        time.sleep(poll)
    return last_code, last_text


def main() -> int:
    global RUN_LOG
    args = parse_args()
    if not verify_key(args.key):
        raise SystemExit("local KeyVerifier mirror rejects this key")
    if not args.watch_only and not args.dry_run and not args.allow_token_capture:
        raise SystemExit(
            "protocol-submitter mode requires the explicit --allow-token-capture opt-in; "
            "prefer --watch-only for the normal UI route"
        )

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    run_log_path = args.run_log or (LOG_DIR / f"pirate-dlc-live-verify-{stamp}.log")

    with RunLog(run_log_path) as run_log:
        RUN_LOG = run_log
        rc = 1
        try:
            rc = run_main(args, stamp, run_log_path)
            return rc
        finally:
            log(f"[live-verify] exit={rc}")
            RUN_LOG = None


def run_main(args: argparse.Namespace, stamp: str, run_log_path: Path) -> int:
    log(f"[live-verify] run_log={run_log_path}")

    if args.server_ini is None:
        log("[live-verify] server.ini check skipped; pass --server-ini to verify local endpoints")
    else:
        try:
            config = read_server_config(args.server_ini)
        except FileNotFoundError as exc:
            log(f"[live-verify] ERROR: {exc}", stderr=True)
            return 1
        log(
            "[live-verify] server.ini "
            f"master={config['master_host']}:{config['master_port']} "
            f"game={config['game_host']}:{config['game_port']}"
        )
        if not args.skip_server_config_check and not server_config_is_direct(config):
            log(
                "[live-verify] ERROR: supplied server.ini is not direct; "
                "pass --skip-server-config-check if this is intentional.",
                stderr=True,
            )
            return 1

    base_live_log = args.log_file or (LOG_DIR / f"pirate-dlc-valid-key-{stamp}-livelogger.log")
    base_submit_log = args.submit_log or (LOG_DIR / f"pirate-dlc-submit-{stamp}.log")
    interfaces = interface_list(args)
    multiple_interfaces = len(interfaces) > 1

    log(f"[live-verify] interfaces={','.join(interfaces)}")
    log(f"[live-verify] live_log_base={base_live_log}")
    log(f"[live-verify] submit_log_base={base_submit_log}")
    log(f"[live-verify] key={args.key}")
    log(
        "[live-verify] token_capture="
        + ("explicit-private-opt-in" if args.allow_token_capture else "redacted")
    )
    if args.dry_run:
        for iface in interfaces:
            live_log = path_for_interface(base_live_log, iface, multiple_interfaces)
            submit_log = path_for_interface(base_submit_log, iface, multiple_interfaces)
            log(f"[live-verify] dry-run plan iface={iface} live_log={live_log} submit_log={submit_log}")
        log("[live-verify] dry-run: no processes started")
        return 0

    live_logs = {iface: path_for_interface(base_live_log, iface, multiple_interfaces) for iface in interfaces}
    submit_logs = {iface: path_for_interface(base_submit_log, iface, multiple_interfaces) for iface in interfaces}

    for path in list(live_logs.values()) + list(submit_logs.values()):
        if path.exists():
            path.unlink()

    logger_procs: dict[str, subprocess.Popen[bytes]] = {}
    try:
        for index, iface in enumerate(interfaces, 1):
            live_log = live_logs[iface]
            submit_log = submit_logs[iface]
            logger_cmd = [
                sys.executable,
                str(NETWORK_TOOLS / "live_gameplay_logger.py"),
                "--interface",
                iface,
                "--server-ip",
                args.server_ip,
                "--game-port",
                str(args.game_port),
                "--show-move-every",
                "0",
                "--raw-unknown",
                "--quiet-tshark",
                "--log-file",
                str(live_log),
            ]
            if args.allow_token_capture:
                logger_cmd.append("--show-session-token")

            log(f"[live-verify] starting logger {index}/{len(interfaces)} interface={iface}")
            log(f"[live-verify] live_log={live_log}")
            log(f"[live-verify] submit_log={submit_log}")
            log(f"[live-verify] logger command: {' '.join(logger_cmd)}")
            logger_procs[iface] = subprocess.Popen(logger_cmd, cwd=str(ROOT))

        log("[live-verify] waiting for a fresh session; start/login to the game now")
        try:
            winner_iface, character_id, token, _line = wait_for_any_session(live_logs, args.timeout, poll=0.25)
        except TimeoutError as exc:
            log(f"[live-verify] ERROR: {exc}", stderr=True)
            return 1

        live_log = live_logs[winner_iface]
        submit_log = submit_logs[winner_iface]
        submit_cmd_template = [
            sys.executable,
            str(SCRIPTS / "pirate_dlc_submit.py"),
            "--key",
            args.key,
            "--server-ip",
            args.server_ip,
            "--game-port",
            str(args.game_port),
            "--post-submit-seconds",
            str(args.post_submit_seconds),
            "--log-file",
            str(submit_log),
        ]
        analyze_cmd = [
            sys.executable,
            str(SCRIPTS / "analyze_pirate_dlc_log.py"),
            "--require-submit",
            str(live_log),
            str(submit_log),
        ]

        log(f"[live-verify] session interface={winner_iface}")
        log(
            f"[live-verify] session character={character_id} "
            f"token_len={'<redacted>' if token == '<redacted>' else len(token)} token=<redacted>"
        )

        if args.watch_only:
            watch_logs = list(live_logs.values())
            log(
                "[live-verify] watch-only mode: waiting for real client UI submit "
                f"and FlagOfThePirate across {len(watch_logs)} LiveLogger log(s)"
            )
            code, text = wait_for_success(watch_logs, args.watch_success_timeout, poll=1.0)
            log(text)
            return code

        log(f"[live-verify] submit command template: {' '.join(submit_cmd_template)}")

        if token == "<redacted>":
            log(
                "[live-verify] ERROR: protocol-submitter mode requires an unredacted private token capture",
                stderr=True,
            )
            return 1
        submit_cmd = submit_cmd_template + ["--from-log", str(live_log)]
        submit_rc = run_and_log(submit_cmd, "submit")
        log(f"[live-verify] submit exit={submit_rc}")
        if submit_rc != 0:
            return submit_rc

        log("[live-verify] analyzing evidence")
        analyze_rc = run_and_log(analyze_cmd, "analyze")
        return analyze_rc
    finally:
        if args.keep_logger_running:
            for iface, proc in logger_procs.items():
                if proc.poll() is None:
                    log(f"[live-verify] keeping LiveLogger running interface={iface} pid={proc.pid}")
        else:
            for iface, proc in logger_procs.items():
                stop_process(proc, f"LiveLogger interface={iface}")

    if len(interfaces) == 1:
        log(
            f"[live-verify] no session on interface {interfaces[0]}; retry with --interface {args.fallback_interface}",
            stderr=True,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
