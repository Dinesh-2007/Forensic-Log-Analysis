@echo off
setlocal
cd /d "%~dp0"

echo Starting WinSentinel Development Environment...
echo.

echo Starting Backend...
start "WinSentinel Backend" cmd /k "cd /d backend && if exist .\venv\Scripts\python.exe (.\venv\Scripts\python.exe main.py) else (python main.py)"

echo Starting Frontend...
start "WinSentinel Frontend" cmd /k "cd /d frontend && npm run dev -- --port 3000"

echo.
echo Servers are launching in new windows.
echo Backend: http://localhost:5006
echo Frontend: http://localhost:3000
endlocal
