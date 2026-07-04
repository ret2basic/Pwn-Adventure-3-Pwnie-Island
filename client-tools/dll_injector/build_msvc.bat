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
    echo [injector] cl.exe not found and vcvars32.bat was not found.
    echo [injector] Install Visual Studio Build Tools with Desktop development with C++.
    exit /b 1
)

if not exist build mkdir build

cl.exe /nologo /EHsc /O2 /W4 /Fe:build\pa3_injector.exe pa3_injector.cpp /link /MACHINE:X86 kernel32.lib
if errorlevel 1 exit /b 1

echo [injector] built build\pa3_injector.exe
