@echo off
setlocal
cd /d "%~dp0"
set "LAB_PYTHON=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%LAB_PYTHON%" (
  "%LAB_PYTHON%" run_crapi_lab.py
  goto done
)
where py >nul 2>nul
if not errorlevel 1 (
  py -3 run_crapi_lab.py
  goto done
)
where python >nul 2>nul
if not errorlevel 1 (
  python run_crapi_lab.py
  goto done
)
echo Python belum ditemukan. Gunakan Python 3.10 atau lebih baru, lalu jalankan ulang.
pause
exit /b 1
:done
if errorlevel 1 pause
endlocal
