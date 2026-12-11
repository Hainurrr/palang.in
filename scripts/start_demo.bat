@echo off
setlocal
cd /d "%~dp0.."

set "PY_EXE=python"
if exist ".venv\Scripts\python.exe" set "PY_EXE=.venv\Scripts\python.exe"
if not defined STREAMLIT_PORT set "STREAMLIT_PORT=8501"

echo ====================================================================
echo   P A L [A] N G . [I] N  —  1-Click Demo Launcher
echo ====================================================================
echo [1/3] Menjalankan demo_preflight.py...
"%PY_EXE%" scripts\demo_preflight.py
if errorlevel 1 (
    echo [PALANG.IN] Preflight gagal! Perbaiki status [FAIL] di atas sebelum memulai demo.
    pause
    exit /b 1
)

echo.
echo [2/3] Memeriksa hak Administrator untuk Port 53...
net session >nul 2>&1
if errorlevel 1 (
    echo [PERINGATAN] Anda belum menjalankan start_demo.bat sebagai Administrator.
    echo [PERINGATAN] Port 53 butuh hak Admin ^(untuk demo live dari HP via router TP-Link AC1200^).
    echo [FALLBACK] Menjalankan DNS Firewall pada port uji non-Admin: 0.0.0.0:5353
    start "PALANG.IN AI-DNS Firewall (Port 5353 Fallback)" cmd /k call "%~dp0run_dns.bat" --host 0.0.0.0 --port 5353
) else (
    echo [OK] Hak Administrator aktif. Memulai DNS Firewall pada 0.0.0.0:53 ^(UDP+TCP^)...
    start "PALANG.IN AI-DNS Firewall (Port 53)" cmd /k call "%~dp0run_dns.bat" --host 0.0.0.0 --port 53
)

echo.
echo [3/3] Membuka PALANG.IN Admin Dashboard di http://localhost:%STREAMLIT_PORT% ...
start "PALANG.IN Admin Dashboard (%STREAMLIT_PORT%)" cmd /k call "%~dp0run_dashboard.bat"

timeout /t 3 /nobreak >nul
start "" "http://localhost:%STREAMLIT_PORT%"
echo [PALANG.IN] Semua jendela demo telah dibuka.
endlocal
