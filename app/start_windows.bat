@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
echo Open http://127.0.0.1:8000 in your browser after startup.
.venv\Scripts\python.exe run.py
pause
