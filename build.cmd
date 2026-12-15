@echo off
rem Build ghgit.exe. Build the arena (压测版) target with: build.cmd arena
rem Go is taken from PATH when available; otherwise use the absolute path because
rem it is not on PATH in this environment.
setlocal
set "ROOT=%~dp0"
set "GO=F:\Program Files\Go\bin\go.exe"
where go >nul 2>nul
if not errorlevel 1 set "GO=go"
rem garble finds go through PATH; keep the fallback toolchain visible to it.
if /i not "%GO%"=="go" for %%I in ("%GO%") do set "PATH=%%~dpI;%PATH%"
set "GOCACHE=%ROOT%.gocache"
set "GOMODCACHE=%ROOT%.gomodcache"
set "GOPATH=%ROOT%.gopath"
set "GOBIN=%GOPATH%\bin"
rem This environment cannot reach proxy.golang.org; use a mirror only when the
rem caller has not configured GOPROXY.
if not defined GOPROXY set "GOPROXY=https://goproxy.cn,direct"
set "GARBLE_CACHE=%ROOT%.garblecache"
set "GARBLE_VERSION=v0.18.0"
set "GARBLE=%GOPATH%\bin\garble.exe"
cd /d "%ROOT%"

set "OUT=ghgit.exe"
set "LDFLAGS=-s -w -H windowsgui"
if /i "%~1"=="arena" (
  set "OUT=ghgit-arena.exe"
  set "LDFLAGS=-s -w -H windowsgui -X main.arenaBuild=1"
)

rem Go cannot replace a running exe. When the target is locked it renames the
rem old one to <name>~ and writes the new one next to it - the build succeeds and
rem the person keeps testing the previous version without noticing. Clear any
rem leftover first, then treat a fresh one as proof the exe was still running.
if exist "ghgit.exe~" del /q "ghgit.exe~"
if exist "ghgit-arena.exe~" del /q "ghgit-arena.exe~"

rem Build through garble: package, identifier and file names become short
rem hashes, string literals are obfuscated, and -tiny drops position data and
rem more symbols. -seed=random changes those hashes on every build. Garble is
rem pinned and installed into the local GOPATH on first use.
if not exist "%GARBLE%" (
  echo Installing garble %GARBLE_VERSION% ...
  "%GO%" install mvdan.cc/garble@%GARBLE_VERSION%
  if errorlevel 1 exit /b 1
)

rem -H windowsgui: no console window on double-click. When started from a shell
rem the process inherits that shell's standard handles, so output still reaches
rem the terminal and GIT_ASKPASS can use a redirected stdout.
"%GARBLE%" -literals -tiny -seed=random build -trimpath -ldflags "%LDFLAGS%" -o "%OUT%" .
if errorlevel 1 exit /b 1

if exist "ghgit.exe~" (
  echo.
  echo WARNING: ghgit.exe was running while it was rebuilt.
  echo The window you still have open is the OLD build. Close it and start again.
  echo.
  del /q "ghgit.exe~"
)
if exist "ghgit-arena.exe~" (
  echo.
  echo WARNING: ghgit-arena.exe was running while it was rebuilt.
  echo The window you still have open is the OLD build. Close it and start again.
  echo.
  del /q "ghgit-arena.exe~"
)

echo built: %ROOT%%OUT%
