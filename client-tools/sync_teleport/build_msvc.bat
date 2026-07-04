@echo off
setlocal

where cl.exe >nul 2>nul
if errorlevel 1 (
    if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat" call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
)
where cl.exe >nul 2>nul
if errorlevel 1 (
    if exist "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" call "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"
)
where cl.exe >nul 2>nul
if errorlevel 1 (
    if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars32.bat" call "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars32.bat"
)
where cl.exe >nul 2>nul
if errorlevel 1 (
    if exist "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars32.bat" call "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars32.bat"
)
where cl.exe >nul 2>nul
if errorlevel 1 (
    echo [sync_tp] cl.exe not found and vcvars32.bat was not found.
    echo [sync_tp] Install Visual Studio Build Tools with Desktop development with C++.
    exit /b 1
)

if not exist build mkdir build

cl.exe /nologo /EHsc /O2 /LD /W4 /Fe:build\sync_teleport_hook.dll sync_teleport_hook.cpp /link /MACHINE:X86 kernel32.lib
if errorlevel 1 exit /b 1

cl.exe /nologo /EHsc /O2 /W4 /Fe:build\pa3_pipe_client.exe pa3_pipe_client.cpp /link /MACHINE:X86 kernel32.lib
if errorlevel 1 exit /b 1

echo [sync_tp] built build\sync_teleport_hook.dll
echo [sync_tp] built build\pa3_pipe_client.exe
