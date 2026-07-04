# Pwn Adventure 3 Solve Tooling

This repository contains the source tools used for the Pwn Adventure 3 solve
workflow.  It intentionally excludes walkthroughs, articles, run notes, packet
captures, logs, raw mirrored writeups, and compiled build artifacts.

The layout follows the research order: first protocol work, then binary
reverse engineering, then per-challenge tools.

## Layout

```text
tools/
  01-network-protocol/        protocol triage, parser, read-only LiveLogger
  02-binary-reversing/        UE4 pak/uasset helpers used while reversing assets

challenges/
  01-until-the-cows-come-home/
  03-unbearable-revenge/
  04-egg-hunter/
  05-fire-and-ice/
  06-blockys-revenge/
  07-pirates-treasure/

client-tools/
  sync_teleport/              32-bit client hook for local SetPosition teleports
  dll_injector/               32-bit LoadLibraryA injector helper
```

There is no `02-overachiever` code directory because that challenge did not
need a dedicated tool beyond normal gameplay setup.

Runtime output belongs in ignored local directories such as `logs/`,
`extracted/`, and `build/`.

## Prerequisites

Python tools:

```bash
python3 -m pip install -r requirements.txt
```

External tools:

```text
Wireshark/tshark  live packet capture for LiveLogger
MSVC x86 toolchain build the Windows DLL/injector
IDA/Ghidra/etc.   optional reverse-engineering verification
```

The game client is 32-bit, so the DLL and injector must be built with an x86
compiler.

## 01. Network Protocol

Protocol triage from packet captures:

```bash
python3 tools/01-network-protocol/triage_gameplay_protocol.py capture.pcapng
python3 tools/01-network-protocol/parse_controlled_captures.py capture.pcapng
```

Read-only LiveLogger:

```bash
python3 tools/01-network-protocol/live_gameplay_logger.py --list-interfaces
python3 tools/01-network-protocol/live_gameplay_logger.py \
  --interface 10 \
  --server-ip 149.62.44.202 \
  --game-port 3002 \
  --show-move-every 30 \
  --show-spawn \
  --log-file logs/session.log
```

## 02. Binary Reversing

UE4 asset helpers:

```bash
python3 tools/02-binary-reversing/extract_ue4_pak.py --help
python3 tools/02-binary-reversing/inspect_ue4_uasset.py --help
```

## 03. Until The Cows Come Home

Fast-travel patch helper:

```bash
python3 challenges/01-until-the-cows-come-home/patch_cow_fast_travel.py --help
```

## 04. Unbearable Revenge

Bear movement proxy and coordinate analyzers:

```bash
python3 challenges/03-unbearable-revenge/bear_mv_proxy.py --help
python3 challenges/03-unbearable-revenge/extract_mv_positions.py logs/bear.log
python3 challenges/03-unbearable-revenge/analyze_tree_scout.py logs/bear-tree-scout.log
python3 challenges/03-unbearable-revenge/analyze_tree_throws.py logs/bear-tree-throws.log
python3 challenges/03-unbearable-revenge/generate_bear_tree_candidates.py --help
```

## 05. Egg Hunter

Client-side sync teleport source:

```text
client-tools/sync_teleport/
client-tools/dll_injector/
```

Build both from a Windows x86 Native Tools prompt.  The sync hook supports
in-game chat commands such as:

```text
!pa3 egg GoldenEgg1
!pa3 egg BallmerPeakPoster
!pa3 egg BallmerPeakEgg
!pa3 tp X Y Z
```

The historical server-side diagnostic proxy is kept here:

```bash
python3 challenges/04-egg-hunter/sync_teleport_proxy.py --help
```

## 06. Fire And Ice

Magmarok health analyzer:

```bash
python3 challenges/05-fire-and-ice/analyze_magmarok_health.py logs/fire-and-ice.log
```

The Egg Hunter `sync_teleport_proxy.py` also contains the Fire/Ice read-only
boss telemetry mode used during testing.

## 07. Blocky's Revenge

Online circuit proxy, native circuit extractor, and final Z3 solver:

```bash
python3 challenges/06-blockys-revenge/blocky_circuit_proxy.py --help
python3 challenges/06-blockys-revenge/extract_blocky_native_circuit.py --help
python3 challenges/06-blockys-revenge/generated/blocky-native-finalstage-o0-z3.py
```

The native extractor requires the local Windows shipping executable and uses
Capstone to symbolically execute the final-stage circuit update function.  The
generated Z3 script is kept so the final solution can be reproduced without
checking in a multi-megabyte JSON model.

## 08. Pirate's Treasure

DLC key generator, protocol submitter, and log analyzers:

```bash
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --self-test
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --count 3
python3 challenges/07-pirates-treasure/pirate_dlc_submit.py --help
python3 challenges/07-pirates-treasure/pirate_dlc_wait_session.py --help
python3 challenges/07-pirates-treasure/analyze_pirate_dlc_log.py logs/pirate.log
```

## Repository Boundary

Do not commit:

```text
logs, pcaps, raw captures
compiled exe/dll/obj files
raw external writeups or OCR output
article/walkthrough/note drafts
large generated JSON/TSV/asset extraction output
```

The goal is a compact, reviewable source repository containing only the tools
needed to reproduce the solve workflow.
