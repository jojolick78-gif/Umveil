@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "RESULT=0"

pushd "%ROOT%" >nul

echo ==========================================
echo  UMVEIL - BUILD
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

echo [1/2] Restoring NuGet packages...
dotnet restore "%ROOT%Umveil.sln"
if errorlevel 1 (
    set "RESULT=%ERRORLEVEL%"
    goto :finish
)

echo.
echo [2/2] Building Umveil (Release)...
dotnet build "%ROOT%Umveil.sln" --configuration Release --no-restore
if errorlevel 1 (
    set "RESULT=%ERRORLEVEL%"
    goto :finish
)

echo.
echo BUILD SUCCEEDED.
echo Application output:
echo %ROOT%src\Umveil.App\bin\Release\net10.0-windows\Umveil.App.exe

:finish
echo.
if not "%RESULT%"=="0" (
    echo BUILD FAILED. Check the errors above.
)
popd
pause
exit /b %RESULT%
