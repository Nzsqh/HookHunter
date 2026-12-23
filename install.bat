@echo off
setlocal EnableExtensions DisableDelayedExpansion
title HookHunter - install

pushd "%~dp0" || goto :no_folder

if exist ".venv\Scripts\python.exe" goto :install

set "PYTHON="
for %%V in (3.13 3.12 3.11 3.10) do if not defined PYTHON call :try_launcher %%V
if not defined PYTHON call :try_path
if not defined PYTHON goto :no_python

echo Creating the virtual environment with: %PYTHON%
%PYTHON% -m venv ".venv"
if errorlevel 1 goto :venv_failed

:install
echo Installing dependencies...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r "requirements.txt"
if errorlevel 1 goto :pip_failed

".venv\Scripts\python.exe" -c "import yara, PySide6.QtWidgets"
if errorlevel 1 goto :import_failed

echo.
echo Installation complete. Start HookHunter with:
echo     .venv\Scripts\python.exe main.py
popd
pause
exit /b 0

:try_launcher
py -%1 -c "import sys" >nul 2>&1
if not errorlevel 1 set "PYTHON=py -%1"
exit /b 0

:try_path
python -c "import sys; sys.exit(not (3, 10) <= sys.version_info[:2] <= (3, 13))" >nul 2>&1
if not errorlevel 1 set "PYTHON=python"
exit /b 0

:no_folder
echo ERROR: the project folder could not be opened.
pause
exit /b 1

:no_python
echo ERROR: Python 3.10, 3.11, 3.12 or 3.13 was not found.
echo Install it from https://www.python.org/downloads/ and run this script again.
goto :failed

:venv_failed
echo ERROR: the virtual environment could not be created.
goto :failed

:pip_failed
echo ERROR: the dependencies could not be installed. Check your connection and the messages above.
goto :failed

:import_failed
echo ERROR: the dependencies are installed but could not be loaded.
echo Installing the Microsoft Visual C++ Redistributable may fix this.
goto :failed

:failed
popd
pause
exit /b 1
