# Windows Client Tools

The Pwn Adventure 3 client is 32-bit. Build these helpers with the MSVC x86
toolchain.

| Directory | Artifact | Responsibility |
| --- | --- | --- |
| `sync_teleport/` | `sync_teleport_hook.dll` | Injected Egg/Fly/visible-input implementation |
| `sync_teleport/` | `pa3_pipe_client.exe` | Sends named-pipe commands to the injected DLL |
| `dll_injector/` | `pa3_injector.exe` | Injects a DLL into the 32-bit game process |

There is no standalone `fly.exe`. Fly is one mode inside
`sync_teleport_hook.dll`; the pipe client only controls it, and the injector
only loads the DLL.

## Build

From an x86 Native Tools Command Prompt:

```bat
cd client-tools\sync_teleport
build_msvc.bat

cd ..\dll_injector
build_msvc.bat
```

Generated DLL/EXE/OBJ/PDB files are intentionally ignored. GitHub Actions
rebuilds the x86 artifacts from the exact source commit and uploads them as
workflow artifacts; opaque binaries are not stored in Git history.

## Use

Read the component-specific instructions:

- [`sync_teleport/README.md`](sync_teleport/README.md): supported game build,
  hook behavior, commands, restoration, Egg, Fly, and visible-input modes.
- [`dll_injector/README.md`](dll_injector/README.md): process selection and
  injection syntax.

Do not overwrite a historical gameplay-tested DLL that is being preserved as
evidence. Rebuild in this public checkout's ignored `build/` directory and
record the source commit and SHA-256 for any artifact used in a new test.
