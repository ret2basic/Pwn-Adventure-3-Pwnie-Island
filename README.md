# Pwn Adventure 3 Solve Tooling

Source-first tooling for a retrospective of the 2015 Pwn Adventure 3 / Pwnie
Island CTF. The repository covers:

1. gameplay-network protocol reversing;
2. IDA and UE4 binary/asset reversing;
3. reproducible tooling for all seven CTF challenges;
4. the shared client hook used for Egg and for post-game Fly/visible-input
   research.

The repository intentionally contains source, tests, build scripts, small
generated models, and concise reproduction notes. It does not contain the game,
credentials, raw captures, private logs, IDA databases, mirrored articles, or
compiled binaries in Git history.

## Quick map

| Area | Entry point | What is included |
| --- | --- | --- |
| Network protocol | [`tools/01-network-protocol/`](tools/01-network-protocol/) | Packet triage, controlled-capture stream parser, read-only LiveLogger |
| Binary reversing | [`tools/02-binary-reversing/`](tools/02-binary-reversing/) | Read-only IDAPython probe, pak/uasset helpers |
| Windows client | [`client-tools/`](client-tools/) | x86 injected DLL source, pipe client, injector, build scripts |
| Tests/CI | [`tests/`](tests/) and [workflow](.github/workflows/tests.yml) | Python regressions, cross-tool smoke tests, Windows x86 artifact build |

### Seven challenges

| # | Challenge | Public tooling | Important evidence boundary |
| --- | --- | --- | --- |
| 1 | [Until the Cows Come Home](challenges/01-until-the-cows-come-home/) | Version-checked `GameLogic.dll` patcher | Patched bytes are not the same as a saved entry/quest/flag chain |
| 2 | [Overachiever](challenges/02-overachiever/) | Ten-achievement checklist; no dedicated exploit primitive | Achievement toast is not the flag reward item |
| 3 | [Unbearable Revenge](challenges/03-unbearable-revenge/) | Narrow `mv.xyz` proxy, coordinate analyzers, planner, run-note writer | Rewrite/quest/chest/reward stages remain separate |
| 4 | [Egg Hunter](challenges/04-egg-hunter/) | Client sync-teleport hook plus legacy diagnostic proxy | Historical proxy-assisted flag proof is not a DLL-only end-to-end proof |
| 5 | [Fire and Ice](challenges/05-fire-and-ice/) | Float-to-int overflow health analyzer and telemetry | Overflow, death, quest, chest use, and flag are separate predicates |
| 6 | [Blocky's Revenge](challenges/06-blockys-revenge/) | Proxy, native symbolic extractor, generated evaluator, unique Z3 solve | Candidate echo is not completion; model/selector/runtime claims stay distinct |
| 7 | [Pirate's Treasure](challenges/07-pirates-treasure/) | Keygen, UI evidence watcher, analyzers, diagnostic submitter | Local key validity and protocol submit are not the saved UI reward proof |

Overachiever has a real directory even though it has no exploit script. Its
README documents why the absence is intentional rather than a missing file.

## Recommended execution order

The file numbering follows the challenge list, but the convenient gameplay
order accounts for dependencies:

```text
Protocol and IDA setup
  -> Cow
  -> Bear
  -> Pirate
  -> Egg
  -> Fire and Ice
  -> Blocky
  -> Overachiever
  -> post-game Fly / visible-input research
```

Pirate comes before Egg because the Ballmer Peak egg route uses
`CowboyCoder` from the DLC chest. Overachiever comes last because
`It is Quite Logical` requires reaching Blocky's final puzzle.

## Prerequisites

Python 3.10 or newer:

```bash
python3 -m pip install -r requirements.txt
```

Additional local tools:

| Tool | Needed for |
| --- | --- |
| Wireshark/tshark | Live capture and LiveLogger |
| IDA Pro or another disassembler | Manual binary verification |
| MSVC x86 C++ toolchain | Client DLL, pipe client, and injector |
| The legally obtained local PA3 game files | Binary patching, native extraction, gameplay |

The client is 32-bit. Build the DLL and injector for x86, not x64.

## Network-protocol workflow

List interfaces:

```bash
python3 tools/01-network-protocol/live_gameplay_logger.py --list-interfaces
```

Start with packet-level triage:

```bash
python3 tools/01-network-protocol/triage_gameplay_protocol.py \
  --pcap capture.pcapng \
  --server-ip <SERVER_IP> \
  --json-out out/triage.json \
  --md-out out/triage.md
```

Then parse one-action controlled captures as reconstructed TCP streams:

```bash
python3 tools/01-network-protocol/parse_controlled_captures.py \
  captures/idle.pcapng captures/jump.pcapng \
  --server-ip <SERVER_IP> \
  --json-out out/controlled.json \
  --md-out out/controlled.md
```

Finally use the read-only live instrument:

```bash
python3 tools/01-network-protocol/live_gameplay_logger.py \
  --interface <INTERFACE> \
  --server-ip <SERVER_IP> \
  --game-port <GAME_PORT> \
  --show-move-every 30 \
  --show-spawn \
  --log-file logs/<UNIQUE-RUN>.log
```

All protocol reporters redact gameplay session tokens by default, including
token bytes that overlap fragmented or retransmitted TCP segments. The
`--show-session-token` option is an explicit unsafe diagnostic opt-in for a
private Pirate submitter test. Never publish the resulting capture or log.

See the [protocol README](tools/01-network-protocol/README.md) for the exact
difference between packet-level, parser-derived, and runtime evidence.

## IDA and binary reversing

The public read-only IDAPython probe provides health metadata, regex searches,
function filters, and string xrefs:

```python
exec(
    open(
        r"<REPO>/tools/02-binary-reversing/ida_probe_readonly.py",
        "r",
        encoding="utf-8",
    ).read()
)
```

UE4 helpers:

```bash
python3 tools/02-binary-reversing/extract_ue4_pak.py --help
python3 tools/02-binary-reversing/inspect_ue4_uasset.py --help
```

The game DLL/EXE/PDB, extracted assets, IDBs, and decompiler dumps remain local.
See the [binary-reversing README](tools/02-binary-reversing/README.md).

## Windows client hook, Egg, and Fly

The three built artifacts have different jobs:

```text
sync_teleport_hook.dll   injected Egg/Fly/visible-input implementation
pa3_pipe_client.exe      named-pipe command client
pa3_injector.exe         LoadLibrary-based injector
```

There is no standalone `fly.exe`. Fly is a mode in the injected DLL.

Build from an x86 MSVC environment:

```bat
cd client-tools\sync_teleport
build_msvc.bat

cd ..\dll_injector
build_msvc.bat
```

The reviewed Fly implementation patches `Player::CanJump` while enabled,
updates the ordinary movement fields from `Player::Tick`, and leaves input,
physics, and client-to-server movement production in the original client:

```text
!pa3 fly status
!pa3 fly on
hold Space and move with W/A/S/D
!pa3 fly off
```

It is flight-like infinite jump, not noclip or hover, and it is not an eighth
flag. Read [the client-tool README](client-tools/sync_teleport/README.md) before
building or injecting. It documents supported-object assumptions, status
fields, restoration, named-pipe controls, Egg commands, Fly, and the
experimental visible-input scheduler.

Compiled DLL/EXE files are ignored. The Windows CI job rebuilds x86 binaries
from the exact source commit and uploads them as short-lived workflow artifacts.
Do not overwrite a historical gameplay-tested local DLL that is being preserved
as evidence.

## Challenge examples

Cow status/patch/restore:

```bash
python3 challenges/01-until-the-cows-come-home/patch_cow_fast_travel.py \
  --check /path/to/GameLogic.dll
```

Bear experiment plan:

```bash
python3 challenges/03-unbearable-revenge/plan_bear_experiment.py \
  --slug bear-<RUN> --center <X> <Y> <Z> --interface <INTERFACE>
```

Fire/Ice evidence analysis:

```bash
python3 challenges/05-fire-and-ice/analyze_magmarok_health.py \
  logs/<RUN>-livelogger.log
```

Blocky offline solver:

```bash
python3 challenges/06-blockys-revenge/generated/blocky-native-finalstage-o0-z3.py
```

Expected checked-in result includes `state=0x698fabfa`,
`second=unsat`, and `unique=true`.

Pirate self-test and key generation:

```bash
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --self-test
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --count 3
```

Each challenge directory has a README with the observation, reasoning, tool
map, minimal reproduction path, required private inputs, and evidence boundary.

## Validation

Run the same local checks as the Linux CI job:

```bash
python3 -m compileall -q challenges tools tests
python3 -m unittest discover -s tests -v
python3 tests/smoke_bear_tools.py
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --self-test
python3 challenges/06-blockys-revenge/generated/blocky-native-finalstage-o0-z3.py
git diff --check
```

The Windows CI job additionally builds:

```text
client-tools/sync_teleport/build/sync_teleport_hook.dll
client-tools/sync_teleport/build/pa3_pipe_client.exe
client-tools/dll_injector/build/pa3_injector.exe
```

## Repository boundary

Tracked:

- readable source code and build scripts;
- requirements and regression tests;
- concise per-tool and per-challenge READMEs;
- small generated Python evaluators/solvers needed for reproduction;
- CI configuration.

Not tracked:

- game EXE/DLL/PDB/pak/uasset/umap files;
- IDA databases, dumps, and decompiler exports;
- session tokens, credentials, or token-bearing diagnostic logs;
- pcap/pcapng, private logs, JSONL/TSV runtime traces;
- compiled DLL/EXE/OBJ/PDB build output;
- mirrored external articles/OCR;
- local Article, Walkthrough, and run-note drafts;
- large temporary generated models.

External writeups may suggest a route. Concrete implementation and completion
claims should be grounded in the local binary, protocol, source, log, and
gameplay evidence appropriate to that claim.
