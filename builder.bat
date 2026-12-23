@echo off
setlocal EnableExtensions DisableDelayedExpansion
title HookHunter - build

pushd "%~dp0" || goto :no_folder

set "PYTHON=.venv\Scripts\python.exe"
if not exist "%PYTHON%" goto :no_venv

echo Installing build dependencies...
"%PYTHON%" -m pip install --disable-pip-version-check -r "requirements-dev.txt"
if errorlevel 1 goto :pip_failed

if exist "dist\HookHunter.exe" del /q "dist\HookHunter.exe"
if exist "dist\HookHunter.exe" goto :in_use

echo Building HookHunter.exe...
"%PYTHON%" -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name "HookHunter" ^
    --icon "assets\hookhunter.ico" ^
    --add-data "assets;assets" ^
    --add-data "rules;rules" ^
    "main.py"
if errorlevel 1 goto :build_failed
if not exist "dist\HookHunter.exe" goto :build_failed

echo.
echo Build complete: dist\HookHunter.exe
popd
pause
exit /b 0

:no_folder
echo ERROR: the project folder could not be opened.
pause
exit /b 1

:no_venv
echo ERROR: the virtual environment was not found. Run install.bat first.
goto :failed

:pip_failed
echo ERROR: the build dependencies could not be installed.
goto :failed

:in_use
echo ERROR: dist\HookHunter.exe could not be replaced. Close the application and try again.
goto :failed

:build_failed
echo ERROR: the build failed. See the PyInstaller messages above.
echo If the file disappeared after the build, check your antivirus quarantine.
goto :failed

:failed
popd
pause
exit /b 1
