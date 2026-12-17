@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "RESULT=0"
set "APP_EXE=%ROOT%src\Umveil.App\bin\Release\net10.0-windows\Umveil.App.exe"

pushd "%ROOT%" >nul

echo ==========================================
echo  UMVEIL - BUILD AND LAUNCH
echo ==========================================
echo.

where dotnet >nul 2>&1
if errorlevel 1 (
    echo ERROR: .NET SDK was not found.
    echo Install the .NET 10 SDK, then run this file again.
    set "RESULT=1"
    goto :finish
)

dotnet --list-sdks | findstr /R /C:"^10\." >nul
if errorlevel 1 (
    echo ERROR: .NET 10 SDK is required.
    echo Installed SDKs:
    dotnet --list-sdks
    set "RESULT=1"
    goto :finish
)

echo [1/3] Building optional Rust native engine...
where cargo >nul 2>&1
if errorlevel 1 (
    echo Rust toolchain not found. Umveil will use its managed fallback.
) else (
    cargo build --release --manifest-path "%ROOT%native\umveil-native\Cargo.toml"
    if errorlevel 1 (
        set "RESULT=1"
        goto :finish
    )
)

echo.
echo [2/3] Restoring NuGet packages...
dotnet restore "%ROOT%Umveil.sln"
if errorlevel 1 (
    set "RESULT=%ERRORLEVEL%"
    goto :finish
)

echo.
echo [3/3] Building Umveil (Release)...
dotnet build "%ROOT%Umveil.sln" --configuration Release --no-restore
if errorlevel 1 (
    set "RESULT=%ERRORLEVEL%"
    goto :finish
)

echo.
if not exist "%APP_EXE%" (
    echo BUILD ERROR: expected application executable was not found.
    echo Looked for:
    echo %APP_EXE%
    set "RESULT=1"
    goto :finish
)

echo BUILD SUCCEEDED.
echo Launching Umveil...
start "" "%APP_EXE%"

:finish
echo.
if not "%RESULT%"=="0" (
    echo BUILD FAILED. Check the errors above.
)
popd
pause
exit /b %RESULT%
