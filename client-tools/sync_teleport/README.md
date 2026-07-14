# Sync Teleport, Fly, and Visible Farm Client Hook

This directory contains the source for the 32-bit client DLL used during the
Pwn Adventure 3 retrospective. It is tied to the original 2015 teaching CTF
game and to the specific x86 `GameLogic.dll` build whose RVAs are listed below.

The DLL contains three deliberately separate mechanisms:

| Mode | Client-side action | Server-side path |
| --- | --- | --- |
| Sync teleport | Calls `Actor::SetPosition` on the local player | The unmodified client movement loop later sends the ordinary C→S `mv` state |
| Fly | Patches `Player::CanJump` and updates three normal movement fields | The original input, physics, and movement code remain responsible for movement packets |
| Visible farm | Uses Windows `SendInput` for ordinary attack, interact, movement, and camera input | The game sends the same activation, damage, pickup, and movement traffic as manual input |

The hook does not fabricate damage packets, directly call a reward function,
or replace the game's network protocol. Local counters prove that the DLL ran;
they do not by themselves prove that the server accepted an action. Use the
read-only LiveLogger when protocol-level evidence matters.

Fly is post-game research tooling, not an eighth challenge or flag. The normal
Egg Hunter route uses only sync teleport; the optional farm loop is a visible
input helper and is not needed for any of the seven challenge solutions.

## Architecture

The runtime flow is:

```text
Player::Chat hook
  ├─ parse !pa3 tp / egg and call SetPosition on the game thread
  ├─ parse !pa3 fly / farm control commands
  └─ call the original Player::Chat

named-pipe thread
  ├─ answer status / fly / farm commands
  └─ queue tp / egg commands; never mutate Actor state itself

local Player::Tick hook
  ├─ confirm the concrete Player belongs to the local client
  ├─ apply fly movement fields and optional visible input
  ├─ call the original Player::Tick
  └─ execute queued SetPosition commands on the game thread
```

The hook uses a six-byte inline patch because both target prologues begin with
whole instructions totaling six bytes:

```text
push ebp
mov  ebp, esp
and  esp, ...
```

The trampoline copies those six bytes, then jumps back to the first untouched
instruction. Hook installation now releases a failed trampoline and rolls back
the Tick hook if the later Chat hook cannot be installed.

### Verified symbols and object layout

The hard-coded RVAs come from the matching PDB/disassembly pair for the
reviewed 32-bit game build:

| Symbol | RVA | Purpose |
| --- | ---: | --- |
| `Actor::SetPosition` | `0x1c80` | Local teleport |
| `Player::IsLocalPlayer` | `0x4fef0` | Filter local player ticks |
| `Player::Tick` | `0x50730` | Apply movement state and execute queued commands |
| `Player::Chat` | `0x551a0` | In-game command hook |
| `Player::CanJump` | `0x51680` | Patched while fly mode is enabled |

`Actor::SetPosition` expects the concrete Actor/Player pointer in `ECX` and a
`const Vector3&` on the stack. `Player::Chat` is reached through the
IPlayer-facing subobject at concrete `Player* + 0x70`; the hook therefore
subtracts `0x70` before calling `SetPosition`. Conversely,
`Player::IsLocalPlayer` is invoked with `concrete Player* + 0x70`.

The reviewed movement fields are:

| Field | Concrete `Player*` offset | Observed normal value |
| --- | ---: | ---: |
| `m_walkingSpeed` | `0x190` | `200.0` |
| `m_jumpSpeed` | `0x194` | `420.0` |
| `m_jumpHoldTime` | `0x198` | `0.2` |

When fly first runs for a player object, the DLL saves all three values. `fly
off` restores that snapshot and restores the original `Player::CanJump`
instructions. Numeric teleport and fly arguments must be finite; `nan` and
`inf` are rejected before any game field is written.

## Build

Use an x86 MSVC environment because the shipping game process is 32-bit. Open
one of these from the Windows Start menu:

```text
x86 Native Tools Command Prompt for VS 2022
x86 Native Tools Command Prompt for VS 2019
```

From this directory, run:

```bat
build_msvc.bat
```

If `cl.exe` is not already available, the script first asks the official
`vswhere.exe` for the latest installation with x86 C++ tools, then falls back
to common Visual Studio 2022 and 2019 `vcvars32.bat` locations. This also covers
newer installations such as Visual Studio 2026 without hard-coding their
version directory. It links `user32.lib` for visible input and `dbghelp.lib`
for crash dumps. Expected local outputs are:

```text
build\sync_teleport_hook.dll
build\pa3_pipe_client.exe
```

Build artifacts are ignored by this repository. This repository publishes the
reviewable source, not a prebuilt injected DLL.

If the compiler banner does not say `for x86`, stop and switch toolchains. An
x64 DLL cannot be loaded into `PwnAdventure3-Win32-Shipping.exe`.

## Inject

Build the companion injector in `../dll_injector`, start the game, enter the
world, then run this from the current directory:

```bat
..\dll_injector\build\pa3_injector.exe build\sync_teleport_hook.dll
```

Cheat Engine's `Memory View -> Tools -> Inject DLL` flow is also suitable when
a visible manual workflow is preferable.

On success the DLL opens a console and reports addresses similar to:

```text
[sync_tp] GameLogic.dll=...
[sync_tp] Actor::SetPosition=... Player::IsLocalPlayer=... Player::CanJump=... Player::Tick=... Player::Chat=...
[sync_tp] hooks installed; chat: !pa3 tp X Y Z / !pa3 egg GoldenEgg1; fly: !pa3 fly on/off/speed/hold/walk; farm: !pa3 farm on/off/status; pipe: status / tp / egg / fly / farm
[sync_tp] pipe listening \\.\pipe\pa3_sync_teleport
```

Check all of the following if installation fails:

1. The DLL and injector are x86.
2. The selected process is `PwnAdventure3-Win32-Shipping.exe`.
3. The loaded `GameLogic.dll` still matches the reviewed build and RVAs.
4. `Player::Tick` and `Player::Chat` still begin with the expected six-byte
   instruction sequence.

The current helper is designed to remain loaded for the game session. It does
not provide a coordinated hot-unload protocol for the blocking pipe thread. To
finish a run, issue `fly off` and `farm off`, then exit the game; do not call
`FreeLibrary` on the DLL while the game and pipe server are active.

## Teleport commands

In the in-game chat box:

```text
!pa3 tp X Y Z
!pa3 tp GoldenEgg1
!pa3 egg GoldenEgg1
```

The steps are:

```text
1. Player::Chat receives the !pa3 command.
2. The hook resolves a named target or parses three finite floats.
3. It converts the IPlayer-facing chat pointer to the concrete Actor pointer.
4. It calls Actor::SetPosition.
5. The original movement loop emits the next ordinary C→S mv state.
6. The player walks, jumps, fights, and interacts through normal game paths.
```

After teleporting, walk or jump once before interacting. For Egg Hunter:

```text
!pa3 egg GoldenEggN
walk or jump once
stand near the egg
press E
```

For the Ballmer Peak egg:

```text
!pa3 egg BallmerPeakPoster
shoot the poster with Cowboy Coder
!pa3 egg BallmerPeakEgg
press E near the egg
```

`GoldenEgg10` is not a valid alias. Use `BallmerPeakEgg` or `Egg10`.

The hook currently calls the original `Player::Chat` after handling a `!pa3`
command. A chat command may therefore appear in world chat. Pipe commands avoid
the chat path entirely.

## Fly commands

The reviewed fly route keeps movement ownership in the original client:

```text
Player::CanJump -> temporary `mov al, 1; ret` patch
Player::Tick    -> write walking speed, jump speed, and jump hold time
Space/W/A/S/D   -> original client input and physics
```

Use:

```text
!pa3 fly status
!pa3 fly speed 999
!pa3 fly hold 99999
!pa3 fly walk 800
!pa3 fly on
hold Space to climb
use W/A/S/D for horizontal movement
release Space to descend under gravity
press Space again in mid-air to jump again
!pa3 fly off
```

Command bounds are:

| Command | Range |
| --- | ---: |
| `fly speed N` / `fly jump N` | `10..20000` |
| `fly hold N` | `0.2..999999` |
| `fly walk N` | `0..20000` |

This is not noclip, a hover lock, or a fixed-altitude controller. It does not
provide a DLL-side descend key. Releasing Space lets normal gravity pull the
character down.

In `fly status`, useful fields include:

```text
enabled=1       fly state is enabled
canjump=1       the CanJump patch is active
updates>0       local Player::Tick has written the movement fields
saved=1         original movement fields were captured
current=1       current movement fields were read successfully
cur_jump=...    the requested jump speed is present in the player object
cur_hold=...    the requested hold time is present in the player object
restores>0      fly off restored a saved movement snapshot
```

The gameplay-verified core is the CanJump patch plus normal movement-field
updates and restoration. Finite-number rejection and partial hook-install
rollback are later defensive source hardening; they do not change that route.

## Visible farm commands

Farm mode sends ordinary Windows input only while the local game window is in
the foreground by default:

```text
!pa3 farm status
!pa3 farm on
!pa3 farm off

!pa3 farm attack on
!pa3 farm attack off
!pa3 farm attack ms 350

!pa3 farm loot on
!pa3 farm loot off
!pa3 farm loot ms 900

!pa3 farm move on
!pa3 farm move off
!pa3 farm move ms 2500
!pa3 farm move hold 320

!pa3 farm sweep on
!pa3 farm sweep off
!pa3 farm sweep ms 900
!pa3 farm sweep dx 120

!pa3 farm foreground on
!pa3 farm foreground off
```

The default enables attack and interact but leaves movement and camera sweep
off. A controlled first test is:

1. Stand in front of a low-level monster spawn.
2. Aim at the monster and keep the game foregrounded.
3. Enable `farm on` without enabling movement or sweep.
4. Confirm visible attack animations, server health changes, drop spawn, and
   pickup with LiveLogger.
5. Disable farm before switching to another application.

When the foreground guard rejects input, `focus_skips` increases and any held
farm movement key is released. `farm status` counters prove only that input was
submitted; server health, kill, drop, and inventory messages are the stronger
evidence.

## Named-pipe control

The pipe name is:

```text
\\.\pipe\pa3_sync_teleport
```

The included helper accepts an arbitrary command tail and prints the DLL's
response:

```bat
build\pa3_pipe_client.exe status
build\pa3_pipe_client.exe tp GoldenEgg3
build\pa3_pipe_client.exe egg BallmerPeakEgg
build\pa3_pipe_client.exe fly on
build\pa3_pipe_client.exe fly status
build\pa3_pipe_client.exe farm on
build\pa3_pipe_client.exe farm status
```

Supported command families are:

```text
status
help
tp X Y Z
tp NAME
egg NAME
fly on|off|status|speed N|jump N|hold N|walk N
farm on|off|status
farm attack on|off|ms N
farm loot on|off|ms N
farm move on|off|ms N|hold N
farm sweep on|off|ms N|dx N
farm foreground on|off
```

Pipe teleport commands are queued and run on the next confirmed local
`Player::Tick`. For robust automation:

1. Poll `status` until `player` is non-null and `ticks > 0`.
2. Record `executed`.
3. Submit `tp` or `egg`.
4. Poll until `executed` has increased and `pending == 0`.
5. Use LiveLogger or a visible game action to confirm the corresponding
   server-side state.

`ok queued` means the pipe accepted a command. It does not mean
`Actor::SetPosition` ran yet, and neither result alone proves server acceptance.

## Named positions

The built-in target table is:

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

The Egg positions were checked against observed server actor spawns. The Blocky
final-room points were derived from the shipped map assets rather than from a
public coordinate list. Use raw coordinates only when testing a newly measured
point.

## Protocol verification

From this directory, a read-only capture can be started with the public tool:

```bash
python3 ../../tools/01-network-protocol/live_gameplay_logger.py \
  --interface <INTERFACE> \
  --server-ip <SERVER_IP> \
  --game-port 3002 \
  --show-move-every 1 \
  --show-spawn \
  --log-file ../../logs/client-hook-session.log
```

List capture interfaces with:

```bash
python3 ../../tools/01-network-protocol/live_gameplay_logger.py --list-interfaces
```

Useful evidence patterns are:

```text
sync teleport:
  C->S move ... pos=(target coordinate)
  later S->C initial spawn, combat, or interaction in the same area

fly:
  C->S move lines with increasing z while Space is held
  ordinary x/y changes while W/A/S/D is used
  decreasing z after Space is released

visible farm:
  C->S activate ...
  S->C health ...
  S->C kill ...
  S->C spawn ... WhiteDrop ...
  C->S use/interact ...
  S->C add item ...
```

The LiveLogger reassembles TCP by sequence number and redacts gameplay session
tokens by default. A parser-derived text log is still not a raw pcap; preserve a
pcapng separately when later parser replay matters.

## Persistent diagnostics

The injected DLL writes files next to itself:

```text
build\sync_teleport_hook.log
build\sync_teleport_crash.dmp
```

The log records resolved addresses, hook installation, command responses,
movement-field faults, `SetPosition` faults, and unhandled exception metadata.
The dump is a Windows minidump suitable for WinDbg or Visual Studio.

After a crash, preserve both files before rebuilding. A useful Fly diagnostic
sequence is:

```text
fly status
fly speed 999
fly hold 99999
fly walk 800
fly on
fly status
fly off
fly status
```

## Scope and limitations

- This source targets one reviewed x86 game build. Revalidate RVAs, prologues,
  the `0x70` subobject adjustment, and movement offsets for any other build.
- Sync teleport changes local position first; normal client `mv` traffic is the
  server synchronization mechanism.
- Fly uses the original physics and input loop. It is not noclip or a general
  Unreal Engine flight framework.
- Farm is optional visible input automation. It is not a packet-level combat
  exploit and its counters are not completion evidence.
- Chat commands are currently forwarded to the original Chat handler. Use the
  named pipe when commands should not appear in chat.
- There is no coordinated hot-unload path. Disable active modes and exit the
  game instead of unloading the DLL in place.
- Runtime logs, captures, dumps, compiled binaries, and game files are excluded
  from this public source repository.
