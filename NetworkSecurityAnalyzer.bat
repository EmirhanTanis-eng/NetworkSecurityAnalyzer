@echo off
setlocal EnableExtensions DisableDelayedExpansion
title Network Security Analyzer
pushd "%~dp0" || goto folder_error
set "APP_PYTHON=.venv\Scripts\python.exe"

if exist "%APP_PYTHON%" goto dependencies
echo Python ortami hazirlaniyor...
set "APP_PY_CHECK=import struct, sys; sys.exit(not ((3,10) <= sys.version_info[:2] <= (3,14) and struct.calcsize('P') == 8))"
python -c "%APP_PY_CHECK%" >nul 2>&1
if not errorlevel 1 goto create_using_path
py -3 -c "%APP_PY_CHECK%" >nul 2>&1
if errorlevel 1 goto missing_python
py -3 -m venv ".venv"
if errorlevel 1 goto setup_error
goto dependencies

:create_using_path
python -m venv ".venv"
if errorlevel 1 goto setup_error

:dependencies
"%APP_PYTHON%" -c "from importlib.metadata import version; from pathlib import Path; from PySide6 import QtWidgets; requirement = next(line for line in Path('requirements.txt').read_text(encoding='utf-8').splitlines() if line.startswith('PySide6-Essentials==')); raise SystemExit(version('PySide6-Essentials') != requirement.split('==', 1)[1].strip())" >nul 2>&1
if not errorlevel 1 goto launch
echo Ilk kurulum: uygulama kutuphaneleri indiriliyor...
"%APP_PYTHON%" -m pip --disable-pip-version-check install -r "requirements.txt"
if errorlevel 1 goto install_error

:launch
"%APP_PYTHON%" "main.py"
if errorlevel 1 goto launch_error
popd
exit /b 0

:missing_python
echo 64 bit Python 3.10-3.14 bulunamadi. Python'u kurup PATH'e ekleyin.
goto failed

:setup_error
echo Sanal ortam olusturulamadi. Yukaridaki Python hatasini kontrol edin.
goto failed

:install_error
echo Kutuphaneler kurulamadi. Internet baglantisini ve yukaridaki hatayi kontrol edin.
goto failed

:launch_error
echo Uygulama acilamadi. Yukaridaki hata mesajini kontrol edin.

:failed
popd
pause
exit /b 1

:folder_error
echo Proje klasoru acilamadi.
pause
exit /b 1
