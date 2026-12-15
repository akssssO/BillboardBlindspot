@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if not errorlevel 1 goto use_launcher
where python >nul 2>&1
if errorlevel 1 goto no_python
python -u app.py
goto finished
:use_launcher
py -3 -u app.py
goto finished
:no_python
echo Python 3.10 or newer was not found. Install Python and try again.
:finished
if errorlevel 1 echo BillboardBlindspot stopped with an error. Read the message above.
pause
