# NetControl

A lightweight Windows 11 process and network management utility built with C# WinForms and .NET 10.

> **Experimental / unverified:** this project is under active development. AppLocker execution blocking and per-process traffic shaping have not been validated on a real Windows installation. Do not use execution-blocking rules on critical Windows components. Keep a recovery path available.

## Current focus

- Per-application network blocking through Windows Firewall.
- Process listing and parent/child process visibility.
- Experimental AppLocker-based execution rules.
- Persistent configuration under `%ProgramData%\NetControl`.

Speed limiting is experimental and is not considered a verified feature. The immediate development priority is reliable execution blocking.

## Build

1. Install the .NET 10 SDK.
2. Open an elevated terminal in the project directory.
3. Run `build.bat`.
4. Run `publish\NetControl.exe` as Administrator.

The WinDivert native components are optional for the current focus on execution blocking. Review their license and the project's `LICENSE.txt` before redistribution.

## Persian documentation

See [README_FA.md](README_FA.md).

## Safety

Execution policies can prevent applications from launching. Never apply broad deny rules to Windows directories or shared system hosts. Test with a non-critical application first and retain the provided recovery scripts.
