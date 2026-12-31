@echo off
rem Starts the whole project in Docker: wallet API, database, fraud model, mail inbox,
rem security monitoring (Elasticsearch, Kibana, Filebeat, alerter), HTTPS edge with firewall, and Redis.
rem Stop it later with:  START_FORTPAY.bat stop
setlocal
title FortPay
cd /d "%~dp0"
set "COMPOSE=docker compose -f docker-compose.yml -f docker-compose.siem.yml -f docker-compose.edge.yml"
set "OPENSSL=docker run --rm -v "%cd%\edge\certs:/certs" alpine/openssl"
set "APP_URL=https://localhost:8443/actuator/health"
set "MAIL_URL=http://localhost:8025"
set "KIBANA_URL=http://localhost:5601"

where docker >nul 2>&1
if errorlevel 1 goto no_docker
call :wait_for_docker
if errorlevel 1 goto docker_not_running
if /i "%~1"=="stop" goto stop

rem The settings file is created once and never overwritten.
if exist ".env" goto certificate
copy ".env.example" ".env" >nul
if errorlevel 1 goto failed

:certificate
rem HTTPS needs a certificate. It is valid for 30 days on localhost only, so a new one is made when it runs out.
if not exist "edge\certs" mkdir "edge\certs"
if not exist "edge\certs\server.key" goto new_certificate
if not exist "edge\certs\server.crt" goto new_certificate
%OPENSSL% x509 -checkend 86400 -noout -in /certs/server.crt >nul 2>&1
if not errorlevel 1 goto start

:new_certificate
echo Making a certificate for https://localhost ...
%OPENSSL% req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,DNS:edge,IP:127.0.0.1" -keyout /certs/server.key -out /certs/server.crt
if errorlevel 1 goto failed

:start
echo Starting FortPay. The first start downloads several GB and can take 10 to 30 minutes.
%COMPOSE% up -d --build --wait
if errorlevel 1 goto start_failed

echo.
echo FortPay is running.
echo   Wallet API      https://localhost:8443   (the browser warns once: the certificate is your own)
echo   Login codes     %MAIL_URL%
echo   Security events %KIBANA_URL%
echo   To try it: docs\api-requests.http, with @base = https://localhost:8443
start "" "%MAIL_URL%"
start "" "%KIBANA_URL%"
start "" "%APP_URL%"
echo.
choice /c SL /n /m "Press S to stop FortPay, or L to leave it running and close this window: "
if errorlevel 2 exit /b 0

:stop
echo Stopping FortPay. Your data is kept.
%COMPOSE% down
if errorlevel 1 goto failed
exit /b 0

:wait_for_docker
docker info >nul 2>&1
if not errorlevel 1 exit /b 0
echo Starting Docker Desktop ...
docker desktop start >nul 2>&1
if errorlevel 1 if exist "%ProgramFiles%\Docker\Docker\Docker Desktop.exe" start "" "%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
for /l %%i in (1,1,36) do (
    docker info >nul 2>&1 && exit /b 0
    timeout /t 5 /nobreak >nul
)
exit /b 1

:no_docker
echo Docker was not found. Install Docker Desktop and start this file again.
goto failed

:docker_not_running
echo Docker did not start within 3 minutes. Open Docker Desktop yourself, then start this file again.
goto failed

:start_failed
echo.
%COMPOSE% ps -a
echo To see why a part failed, run:  %COMPOSE% logs --tail 50

:failed
echo.
echo FortPay did not finish. The reason is in the lines above.
pause
exit /b 1
