@echo off
rem Build ghgit.exe. Build the arena (压测版) target with: build.cmd arena
rem Go is taken from PATH when available; otherwise use the absolute path because
rem it is not on PATH in this environment.
setlocal
set "ROOT=%~dp0"
set "GO=F:\Program Files\Go\bin\go.exe"
where go >nul 2>nul
if not errorlevel 1 set "GO=go"
set "GOCACHE=%ROOT%.gocache"
set "GOMODCACHE=%ROOT%.gomodcache"
set "GOPATH=%ROOT%.gopath"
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

rem -H windowsgui: no console window on double-click. When started from a shell
rem the process inherits that shell's standard handles, so output still reaches
rem the terminal and GIT_ASKPASS can use a redirected stdout.
"%GO%" build -trimpath -ldflags "%LDFLAGS%" -o "%OUT%" .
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
