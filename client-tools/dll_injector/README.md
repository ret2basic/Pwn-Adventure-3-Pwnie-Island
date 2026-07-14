# DLL Injector

This is a small Windows x86 helper for injecting client DLLs into:

```text
PwnAdventure3-Win32-Shipping.exe
```

It uses the standard `LoadLibraryA` remote-thread pattern:

```text
OpenProcess
VirtualAllocEx
WriteProcessMemory
CreateRemoteThread(LoadLibraryA)
```

## Build

Use a 32-bit Windows C++ toolchain.  From this directory:

```bat
build_msvc.bat
```

Expected output:

```text
build\pa3_injector.exe
```

If `cl.exe` is not already in `PATH`, the script first uses `vswhere.exe` to
locate the latest Visual Studio installation with x86 C++ tools, then falls
back to common Visual Studio 2022 paths.

## Use

Start the game and enter the world, then inject the sync-teleport hook:

```bat
build\pa3_injector.exe ..\sync_teleport\build\sync_teleport_hook.dll
```

Explicit process name:

```bat
build\pa3_injector.exe ..\sync_teleport\build\sync_teleport_hook.dll PwnAdventure3-Win32-Shipping.exe
```

On success:

```text
[injector] target=PwnAdventure3-Win32-Shipping.exe pid=...
[injector] injected pid=... dll=... module=0x...
```

The injected DLL should then print its own console message.
