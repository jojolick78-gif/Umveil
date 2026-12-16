# Native protected DLL sample

This is a deliberately small native x64 DLL for testing Umveil's PE inspection. It contains no game-cheat behavior, process injection, anti-cheat bypass, stealth, persistence, or network communication.

## Contents

- One exported function: `UmveilGetProtectedMessage`.
- A fixed demonstration payload encrypted with **AES-256-GCM**.
- Windows CNG / BCrypt performs authenticated decryption only when the exported function is explicitly called.
- The GCM authentication tag detects changes to the encrypted payload or associated data.
- DLL initialization is inert; `DllMain` performs no work.
- A separate host loads the DLL and verifies the returned text.
- MSVC builds use `/GS`, `/sdl`, and Control Flow Guard (`/guard:cf`).

## Build

Requirements: Windows 10/11, Visual Studio 2022 with **Desktop development with C++**, and CMake.

Double-click `build.bat`, or run:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\bin\Release\ProtectedSampleHost.exe
```

Output: `build\bin\Release\UmveilProtectedSample.dll`.

## Important limitation

Only the demonstration **data block** is encrypted. The DLL's PE headers, imports, exports, machine code, and decryption routine remain inspectable. The example key is embedded in the same DLL to keep the sample self-contained, so a reverse engineer can recover it. This demonstrates authenticated payload encryption, not strong protection of executable code.

For real software, do not store the only decryption key beside the ciphertext. Use an appropriate external key-management design. Obfuscation and encryption can raise analysis costs, but cannot make a client-side binary impossible to reverse engineer.
