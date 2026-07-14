# 04 — Egg Hunter

## What we observed

Changing only the local player position can create a client/server split: the
player appears next to an egg, while the server still receives ordinary
movement from the old location. A synchronized client primitive must update
the local actor and allow the normal client movement path to report the new
position.

The Ballmer Peak egg also has an in-game dependency: obtain `CowboyCoder`
from the Pirate DLC chest, shoot the Ballmer Peak poster, then collect the
spawned egg.

## How the observation led to the solution

The current client hook calls the game's own `Actor::SetPosition` path and
coordinates with normal movement processing. This avoids teaching two
independent systems conflicting positions. The named pipe provides an external
control path without inventing a new standalone trainer executable.

## Tool map

- [`client-tools/sync_teleport`](../../client-tools/sync_teleport/README.md):
  injected DLL, named-pipe client, Egg/Fly/visible-input commands.
- [`client-tools/dll_injector`](../../client-tools/dll_injector/README.md):
  32-bit injector.
- `sync_teleport_proxy.py`: legacy diagnostic proxy retained for historical
  offset-follow/use-rewrite experiments and Fire/Ice telemetry. The documented
  current teleport primitive does not require it.

## Build and inject

From an x86 MSVC environment:

```bat
cd client-tools\sync_teleport
build_msvc.bat

cd ..\dll_injector
build_msvc.bat
build\pa3_injector.exe ..\sync_teleport\build\sync_teleport_hook.dll
```

Example in-game commands:

```text
!pa3 egg GoldenEgg1
!pa3 egg BallmerPeakPoster
!pa3 egg BallmerPeakEgg
!pa3 tp X Y Z
```

The same commands can be sent through `pa3_pipe_client.exe`; see the
client-tool README for status checks, version assumptions, and restoration.

## Evidence boundary

Two evidence tracks must remain distinct:

- the historical proxy-assisted run reached the final Egg quest/reward chain;
- the current DLL-only synchronized-teleport primitive was built and tested,
  but that does not retroactively turn the old final video/log into a DLL-only
  end-to-end completion.

For a new DLL-only completion claim, preserve one same-session chain containing
the teleport/use events, all required egg pickups, `AllGoldenEggs`, and
the final flag reward.

Compiled DLL/EXE files and game binaries are intentionally excluded from Git.
CI produces rebuildable x86 workflow artifacts from each source commit.
