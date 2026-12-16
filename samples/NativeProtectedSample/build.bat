@echo off
setlocal

set "SOURCE_DIR=%~dp0"
set "BUILD_DIR=%SOURCE_DIR%build"

where cmake >nul 2>nul
if errorlevel 1 (
    echo [ERROR] CMake was not found.
    echo Install Visual Studio 2022 with "Desktop development with C++" and CMake.
    pause
    exit /b 1
)

echo [1/3] Configuring x64 native DLL sample...
cmake -S "%SOURCE_DIR%" -B "%BUILD_DIR%" -A x64
if errorlevel 1 goto :failed

echo [2/3] Building Release...
cmake --build "%BUILD_DIR%" --config Release
if errorlevel 1 goto :failed

echo [3/3] Running DLL self-test...
"%BUILD_DIR%\bin\Release\ProtectedSampleHost.exe"
if errorlevel 1 goto :failed

echo.
echo [SUCCESS] UmveilProtectedSample.dll built and tested.
echo Output: %BUILD_DIR%\bin\Release\UmveilProtectedSample.dll
pause
exit /b 0

:failed
echo.
echo [ERROR] Native sample build or test failed.
pause
exit /b 1
