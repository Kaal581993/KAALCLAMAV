@echo off
setlocal enabledelayedexpansion

REM KAAL-SHANI-Security Windows Uninstaller
REM Removes installed binaries, auto-updater scheduled tasks, and optionally data/config.
REM Usage:
REM   uninstall.bat [/PURGE] [/DRYRUN]

set "INSTALL_DIR=%LOCALAPPDATA%\KAAL-SHANI\bin"
set "PURGE=0"
set "DRYRUN=0"

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="/PURGE" (
    set "PURGE=1"
) else if /I "%~1"=="--purge" (
    set "PURGE=1"
) else if /I "%~1"=="/DRYRUN" (
    set "DRYRUN=1"
) else if /I "%~1"=="--dry-run" (
    set "DRYRUN=1"
) else (
    echo Unknown option: %~1
    echo Usage: uninstall.bat [/PURGE] [/DRYRUN]
    exit /b 2
)
shift
goto parse_args

:args_done
echo === KAAL-SHANI-Security Windows Uninstaller ===
echo Install Dir: %INSTALL_DIR% ^| Purge data: %PURGE% ^| Dry-run: %DRYRUN%

REM 1. Stop running processes
for %%B in (kaal-security-agent.exe kaal-security-agent-ui.exe kaal-shani.exe shani-mcp-proxy.exe shani-netguard.exe shani-hwshield.exe kaal-updater.exe kaal-shani-ui.exe kaalclamav.exe kaalclamav-ui.exe) do (
    if "%DRYRUN%"=="1" (
        echo [dry-run] taskkill /F /IM %%B
    ) else (
        taskkill /F /IM %%B >nul 2>nul
    )
)

REM 2. Remove auto-updater scheduled tasks
for %%T in ("KAAL-SHANI-Updater" "KAALCLAMAV-Updater") do (
    if "%DRYRUN%"=="1" (
        echo [dry-run] schtasks /Delete /TN %%T /F
    ) else (
        schtasks /Query /TN %%T >nul 2>nul
        if !errorlevel!==0 (
            echo Removing scheduled task: %%T
            schtasks /Delete /TN %%T /F >nul 2>nul
        )
    )
)

REM 3. Remove installed binaries (current and legacy names)
for %%B in (kaal-security-agent.exe kaal-security-agent-ui.exe kaal-shani.exe shani-mcp-proxy.exe shani-netguard.exe shani-hwshield.exe kaal-updater.exe kaal-shani-ui.exe kaalclamav.exe kaalclamav-ui.exe) do (
    if exist "%INSTALL_DIR%\%%B" (
        echo Removing: "%INSTALL_DIR%\%%B"
        if "%DRYRUN%"=="1" (
            echo [dry-run] del /F /Q "%INSTALL_DIR%\%%B"
        ) else (
            del /F /Q "%INSTALL_DIR%\%%B" >nul 2>nul
        )
    )
)

REM Remove bin directory if empty
if exist "%INSTALL_DIR%" (
    if "%DRYRUN%"=="1" (
        echo [dry-run] rmdir "%INSTALL_DIR%"
    ) else (
        rmdir "%INSTALL_DIR%" >nul 2>nul
    )
)

REM 4. Optionally purge rules, signatures, updater configs, and vaults
if "%PURGE%"=="1" (
    for %%D in ("%LOCALAPPDATA%\KAAL-SHANI" "%LOCALAPPDATA%\kaalclamav" "%APPDATA%\KAAL-SHANI" "%APPDATA%\kaalclamav") do (
        if exist %%D (
            echo Removing data directory: %%D
            if "%DRYRUN%"=="1" (
                echo [dry-run] rmdir /S /Q %%D
            ) else (
                rmdir /S /Q %%D >nul 2>nul
            )
        )
    )
) else (
    echo Kept rules/signatures/config data. Re-run with /PURGE to remove them too.
)

echo.
echo Note: If installed via WinGet, run: winget uninstall Kaal581993.KAAL-SHANI-Security
echo Uninstall complete.
endlocal
