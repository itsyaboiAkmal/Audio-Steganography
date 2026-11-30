@echo off
cd /d "%~dp0"
if exist ".venv_v6\Scripts\python.exe" (
    ".venv_v6\Scripts\python.exe" -m pytest -q test_steganography.py test_fyp_v6.py
) else (
    py -3.13 -m pytest -q test_steganography.py test_fyp_v6.py
)
pause
