@echo off
REM ============================================================================
REM  PALANG.IN - Install DNS Firewall & Dashboard as Windows Scheduled Tasks
REM  Run as Administrator. Tasks auto-start at logon and restart on failure.
REM ============================================================================
setlocal
set "ROOT=%~dp0.."
pushd "%ROOT%"

set "PYTHON_EXE=python"
if exist "%ROOT%\.venv\Scripts\python.exe" set "PYTHON_EXE=%ROOT%\.venv\Scripts\python.exe"

echo [PALANG.IN] Mendaftarkan Scheduled Task DNS Firewall (Port 53)...
schtasks /Create /TN "PALANG.IN DNS Firewall" /TR "\"%PYTHON_EXE%\" -m src.dns_firewall.dns_server" /SC ONLOGON /RL HIGHEST /F

echo [PALANG.IN] Mendaftarkan Scheduled Task Admin Dashboard (Port 8501)...
schtasks /Create /TN "PALANG.IN Dashboard" /TR "\"%PYTHON_EXE%\" -m streamlit run src/dashboard/app.py --server.port 8501" /SC ONLOGON /F

echo.
echo [PALANG.IN] Selesai. Task terdaftar:
schtasks /Query /TN "PALANG.IN DNS Firewall" /FO LIST | findstr /C:"TaskName" /C:"Status"
schtasks /Query /TN "PALANG.IN Dashboard" /FO LIST | findstr /C:"TaskName" /C:"Status"
echo.
echo Jalankan manual: schtasks /Run /TN "PALANG.IN DNS Firewall"
echo Hapus task      : schtasks /Delete /TN "PALANG.IN DNS Firewall" /F
popd
endlocal
