@echo off
setlocal
title HoneyCam AI demo
cd /d "%~dp0"

:menu
cls
echo.
echo   HoneyCam AI
echo   -----------------------------------------
echo   1  Start the project and open the dashboard
echo   2  Bot attack
echo   3  Manual attacker shell
echo   4  Camera address for phones
echo   5  Health check
echo   6  Stop the project
echo   0  Exit
echo.
set "c="
set /p "c=  Choose a number and press Enter: "
if not defined c goto end
echo.
if "%c%"=="1" goto start
if "%c%"=="2" goto bot
if "%c%"=="3" goto attacker
if "%c%"=="4" goto phone
if "%c%"=="5" goto health
if "%c%"=="6" goto stop
if "%c%"=="0" goto end
goto menu

:docker
docker info >nul 2>&1
if errorlevel 1 (
  echo   Docker Desktop is not running. Start it, wait for "Engine running", then try again.
  exit /b 1
)
exit /b 0

:start
call :docker || goto back
docker compose up -d <nul
if errorlevel 1 goto back
echo.
echo   Waiting for the sensor ...
for /l %%i in (1,1,20) do (
  docker compose exec -T dashboard python -m app.health <nul >nul 2>&1 && goto ready
  ping -n 2 127.0.0.1 >nul
)
echo   The sensor is not ready yet. Use 5 to see what is missing.
goto back
:ready
docker compose exec -T dashboard python -m app.health <nul
if not defined NO_BROWSER start "" http://127.0.0.1:5000
goto back

:bot
call :docker || goto back
docker compose run --rm bot
goto back

:attacker
call :docker || goto back
echo   You are now the attacker (172.31.0.60). Useful commands:
echo     ssh admin@camera -p 2222        password: admin
echo     telnet camera 2323
echo     exit                            back to this menu
echo.
docker compose run --rm attacker
goto back

:phone
echo   Phone and laptop must be on the same Wi-Fi. Open this address on the phone:
echo.
powershell -NoProfile -Command "$a = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -notlike '169.254.*'); if ($a) { $a | ForEach-Object { '     http://' + $_.IPAddress + ':8080      (' + $_.InterfaceAlias + ')' } } else { '     No network connection found.' }"
echo.
echo   Login: admin / admin
echo   If it does not open: some guest or university Wi-Fi networks do not let devices
echo   reach each other. Use a phone hotspot for both devices.
goto back

:health
call :docker || goto back
docker compose ps --format "table {{.Name}}\t{{.Status}}" <nul
echo.
docker compose exec -T dashboard python -m app.health <nul
goto back

:stop
call :docker || goto back
docker compose down <nul
goto back

:back
echo.
pause
goto menu

:end
endlocal
