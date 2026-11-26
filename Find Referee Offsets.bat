@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "FINDER=RefereeOffsetFinder.py"

if "%~1"=="" (
    echo ============================================================
    echo  Referee Offset Finder - any RR build with Referee.dll
    echo ============================================================
    echo.
    echo  Drag your Scylla Referee dump onto this .bat,
    echo  or paste the full path below and press Enter.
    echo.
    set /p "DUMP=Dump path: "
) else (
    set "DUMP=%~1"
)

if not exist "%DUMP%" (
    echo ERROR: not found: %DUMP%
    pause
    exit /b 1
)

rem -- collect any extra args (e.g. --game-dir "C:\Games\Rec Room") --
set "EXTRA="
if not "%~1"=="" shift
:collect
if "%~1"=="" goto collected
set "EXTRA=%EXTRA% %~1"
shift
goto collect
:collected

echo.
python "%FINDER%" "%DUMP%" --verbose %EXTRA%
echo.
pause
