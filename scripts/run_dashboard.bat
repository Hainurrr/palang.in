@echo off
setlocal
cd /d "%~dp0.."

set "PY_EXE=python"
if exist ".venv\Scripts\python.exe" set "PY_EXE=.venv\Scripts\python.exe"

if not defined STREAMLIT_PORT set "STREAMLIT_PORT=8501"
echo [PALANG.IN] Working Dir : %CD%
echo [PALANG.IN] Python      : %PY_EXE%
echo [PALANG.IN] Membuka Admin Dashboard pada http://localhost:%STREAMLIT_PORT%
"%PY_EXE%" -m streamlit run src/dashboard/app.py --server.port %STREAMLIT_PORT% %*
endlocal
