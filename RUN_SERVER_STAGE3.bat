@echo off
cd /d "%~dp0"
if exist ".venv_v6\Scripts\python.exe" (
    ".venv_v6\Scripts\python.exe" fyp_server_control_v21.py
) else (
    py -3.13 fyp_server_control_v21.py
)
pause
