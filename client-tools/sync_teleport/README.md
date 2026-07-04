# Sync Teleport Client Hook

This directory contains the 32-bit client DLL used for client-side teleports in
Pwn Adventure 3.  The normal Egg Hunter route is:

```text
inject sync_teleport_hook.dll
type !pa3 egg GoldenEggN in the in-game chat box
let the DLL call Actor::SetPosition on the local player
move or jump once so the normal client movement loop sends the new position
```

The DLL also exposes a named-pipe command channel for local automation:

```text
pipe: \\.\pipe\pa3_sync_teleport
client: build\pa3_pipe_client.exe
```

## Verified Symbols

The hard-coded RVAs are for the 32-bit game build used in this research tree.
They were taken from the local PDB/disassembly pair:

| Symbol | RVA | Purpose |
| --- | ---: | --- |
| `Actor::SetPosition` | `0x1c80` | local teleport |
| `Player::IsLocalPlayer` | `0x4fef0` | local-player filter |
| `Player::Tick` | `0x50730` | cache the local `Player*` and run queued pipe commands |
| `Player::Chat` | `0x551a0` | in-game command hook |

`Actor::SetPosition` expects `this` in `ECX` and `const Vector3&` on the stack.
The pointer observed in `Player::Chat` is the IPlayer-facing subobject pointer,
so the hook applies the same `this - 0x70` adjustment used by the game before
calling `Actor::SetPosition`.

Pipe commands are queued and executed from the next local `Player::Tick`, so the
game-state mutation happens on the game thread rather than inside the pipe
thread.

## Build

Use a 32-bit Windows C++ toolchain because the game process is 32-bit.

Open one of these from the Windows Start menu:

```text
x86 Native Tools Command Prompt for VS 2022
x86 Native Tools Command Prompt for VS 2019
```

The important part is `x86 Native Tools`.  If you use a generic Developer
Command Prompt, run `cl` first and confirm the banner says `for x86`.

From this directory:

```bat
build_msvc.bat
```

Expected outputs:

```text
build\sync_teleport_hook.dll
build\pa3_pipe_client.exe
```

## Inject

Start the game and enter the world, then inject the DLL into:

```text
PwnAdventure3-Win32-Shipping.exe
```

You can inject with `client-tools\dll_injector\build\pa3_injector.exe`, Cheat
Engine, or another 32-bit DLL injection tool.  With the injector in this repo:

```bat
..\dll_injector\build\pa3_injector.exe build\sync_teleport_hook.dll
```

On success, the DLL opens a console and prints:

```text
[sync_tp] hooks installed; chat: !pa3 tp X Y Z / !pa3 egg GoldenEgg1; agent pipe: status / tp / egg
[sync_tp] pipe listening \\.\pipe\pa3_sync_teleport
```

If injection fails, check that the DLL and injector are x86 and that the target
process is the 32-bit shipping executable.

## Chat Commands

Use these in the in-game chat box:

```text
!pa3 tp X Y Z
!pa3 tp GoldenEgg1
!pa3 egg GoldenEgg1
```

`pa3` is only a private shorthand for `Pwn Adventure 3`; it is not a built-in
game command.

Supported named targets:

```text
GoldenEgg1 .. GoldenEgg9
Egg1 .. Egg9
BallmerPeakEgg
Egg10
BallmerPeakPoster
BlockyFinalDoor
BlockyFinalChestDoor
BlockyFinalCircuit
BlockyFinalSwitches
BlockyFinal
```

`GoldenEgg10` is not valid; use `BallmerPeakEgg` or `Egg10`.

Expected effect:

```text
1. The DLL sees Player::Chat("!pa3 ...").
2. It parses the coordinate or named target.
3. It computes actor = chat_this - 0x70.
4. It calls Actor::SetPosition(actor, &pos).
5. The local player/camera moves.
6. The game's normal movement loop sends C->S mv packets from that new area.
```

After teleporting, walk or jump once before interacting.  For Egg Hunter:

```text
!pa3 egg GoldenEggN
walk or jump once
stand near the egg
press E
```

For the special Ballmer Peak egg:

```text
!pa3 egg BallmerPeakPoster
shoot the poster with Cowboy Coder
!pa3 egg BallmerPeakEgg
press E near the egg
```

## Pipe Commands

After injection, the helper can talk to the named pipe:

```bat
build\pa3_pipe_client.exe status
build\pa3_pipe_client.exe tp GoldenEgg3
build\pa3_pipe_client.exe egg BallmerPeakEgg
```

Supported pipe commands:

```text
status
tp X Y Z
tp GoldenEgg1
egg GoldenEgg1
egg BallmerPeakEgg
```

`status` returns the cached player pointer, queued command count, local-player
tick count, and executed-command count.  Before entering the world it normally
returns `player=00000000 ticks=0`.

## Named Positions

The named positions are hard-coded from local actor-spawn/map evidence:

| Name | Position |
| --- | --- |
| `GoldenEgg1` / `Egg1` | `(-25045.0, 18085.0, 260.0)` |
| `GoldenEgg2` / `Egg2` | `(-51570.0, -61215.0, 5020.0)` |
| `GoldenEgg3` / `Egg3` | `(24512.0, 69682.0, 2659.0)` |
| `GoldenEgg4` / `Egg4` | `(60453.0, -17409.0, 2939.0)` |
| `GoldenEgg5` / `Egg5` | `(1522.0, 14966.0, 7022.0)` |
| `GoldenEgg6` / `Egg6` | `(11604.0, -13131.0, 411.0)` |
| `GoldenEgg7` / `Egg7` | `(-72667.0, -53567.0, 1645.0)` |
| `GoldenEgg8` / `Egg8` | `(48404.0, 28117.0, 704.0)` |
| `GoldenEgg9` / `Egg9` | `(65225.0, -5740.0, 4928.0)` |
| `BallmerPeakEgg` / `Egg10` | `(-2778.0, -11035.0, 10504.0)` |
| `BallmerPeakPoster` | `(-6101.0, -10956.0, 10636.0)` |
| `BlockyFinalDoor` / `BlockyFinalChestDoor` / `BlockyFinal` | `(-1505.0, 22390.0, 2420.0)` |
| `BlockyFinalCircuit` | `(-5111.0, -2233.0, 2181.0)` |
| `BlockyFinalSwitches` | `(-5090.5, -2270.188, 2173.0)` |

Use the named targets for normal runs and raw `X Y Z` only for newly measured
test coordinates.
