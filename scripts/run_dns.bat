@echo off
setlocal
cd /d "%~dp0.."

set "PY_EXE=python"
if exist ".venv\Scripts\python.exe" set "PY_EXE=.venv\Scripts\python.exe"

if defined INTEL_OPENVINO_DIR (
    if exist "%INTEL_OPENVINO_DIR%\setupvars.bat" (
        call "%INTEL_OPENVINO_DIR%\setupvars.bat" >nul 2>&1
    )
)

echo [PALANG.IN] Working Dir : %CD%
echo [PALANG.IN] Python      : %PY_EXE%
echo [PALANG.IN] Memulai Local AI-DNS Firewall (Port 53 UDP+TCP memerlukan hak Administrator).
echo [PALANG.IN] Untuk uji lokal non-Admin, tambahkan: --port 5353
"%PY_EXE%" -m src.dns_firewall.dns_server %*
endlocal
