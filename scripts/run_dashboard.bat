@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "PROJECT_ROOT=%%~fI"
cd /d "%PROJECT_ROOT%"

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
)

if not defined STREAMLIT_PORT set "STREAMLIT_PORT=8501"
echo [PALANG.IN] Membuka Admin Dashboard pada http://localhost:%STREAMLIT_PORT%
python -m streamlit run src/dashboard/app.py --server.port %STREAMLIT_PORT% %*
endlocal
