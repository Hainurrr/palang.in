@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "PROJECT_ROOT=%%~fI"
cd /d "%PROJECT_ROOT%"

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
)

if defined INTEL_OPENVINO_DIR (
    if exist "%INTEL_OPENVINO_DIR%\setupvars.bat" (
        call "%INTEL_OPENVINO_DIR%\setupvars.bat" >nul 2>&1
    )
)

echo [PALANG.IN] Memulai Local AI-DNS Firewall (Port 53 memerlukan hak Administrator).
echo [PALANG.IN] Untuk uji lokal non-Admin, tambahkan: --port 5353
python -m src.dns_firewall.dns_server %*
endlocal
