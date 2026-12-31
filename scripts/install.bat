@echo off
setlocal enabledelayedexpansion

echo === KAAL-SHANI-Security Windows Installer ===
echo OS: Windows | Arch: %PROCESSOR_ARCHITECTURE% | Computer: %COMPUTERNAME%
ver

set "ROOT=%~dp0.."
set "INSTALL_DIR=%LOCALAPPDATA%\KAAL-SHANI\bin"

where winget >nul 2>nul
if %errorlevel%==0 (
    echo winget detected.
) else (
    echo Note: winget not found; ensure Rustup and CMake are installed manually.
)

where cargo >nul 2>nul
if not %errorlevel%==0 (
    echo Rust (cargo) not found. Installing via winget...
    winget install --id Rustlang.Rustup -e --accept-package-agreements --accept-source-agreements
    echo Please restart your terminal after Rustup finishes and re-run install.bat.
    exit /b 1
)

where cmake >nul 2>nul
if not %errorlevel%==0 (
    echo CMake not found. Installing via winget...
    winget install --id Kitware.CMake -e --accept-package-agreements --accept-source-agreements
)

echo Building Rust workspace (release)...
pushd "%ROOT%"
cargo build --release --workspace
if not %errorlevel%==0 (
    echo ERROR: cargo build failed.
    popd
    exit /b 1
)

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
for %%B in (kaal-shani shani-mcp-proxy shani-netguard shani-hwshield) do (
    if exist "target\release\%%B.exe" (
        copy /Y "target\release\%%B.exe" "%INSTALL_DIR%\%%B.exe" >nul
        echo Installed %%B.exe to %INSTALL_DIR%
    )
)
popd

echo.
echo Done! Add "%INSTALL_DIR%" to your User PATH if not already present.
echo Verify: "%INSTALL_DIR%\kaal-shani.exe" --version
endlocal
