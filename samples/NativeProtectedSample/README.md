# Native protected DLL sample

This is a deliberately small native x64 DLL for testing Umveil's PE inspection. It contains no game-cheat behavior, process injection, anti-cheat bypass, stealth, persistence, or network communication.

## What is inside

- A single exported function: `UmveilGetProtectedMessage`.
- A fixed demonstration payload encrypted with **AES-256-GCM**.
- Windows CNG / BCrypt performs authenticated decryption when the exported function is explicitly called.
- The GCM authentication tag detects changes to the encrypted payload or its associated data.
- DLL initialization is inert; `DllMain` does no work.
- The separate host program loads this DLL and checks the returned demonstration text.
- MSVC builds use standard compiler hardening options: `/GS`, `/sdl`, and Control Flow Guard (`/guard:cf`).

## Build

Requirements: Windows 10/11, Visual Studio 2022 with **Desktop development with C++**, and CMake.

Double-click `build.bat`, or run in PowerShell:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\bin\Release\ProtectedSampleHost.exe
```

Output DLL:

`build\bin\Release\UmveilProtectedSample.dll`

## Important limitation

Only the demonstration **data block** is encrypted. The DLL's PE headers, imports, exports, machine code, and decryption routine remain inspectable by static analysis and a debugger. The example key is intentionally embedded in the same DLL so the sample is self-contained; anyone analyzing the binary can recover it. This demonstrates authenticated payload encryption, not strong protection of executable code.

For real software, do not embed the only decryption key beside the ciphertext. Use an appropriate external key-management design. Obfuscation and encryption can raise analysis costs, but cannot make a client-side binary impossible to reverse engineer.
