@echo off
setlocal
cd /d "%~dp0.."

net session >nul 2>&1
if errorlevel 1 (
    echo [PALANG.IN] ERROR: Skrip ini wajib dijalankan sebagai Administrator ^(Run as administrator^).
    echo [PALANG.IN] Klik kanan scripts\setup_firewall_port53.bat -^> Run as administrator.
    pause
    exit /b 1
)

echo [PALANG.IN] Memeriksa dan menambahkan aturan Windows Defender Firewall Port 53 ^(profile=any^)...

netsh advfirewall firewall show rule name="PALANG.IN Local AI-DNS (UDP 53)" >nul 2>&1
if errorlevel 1 (
    netsh advfirewall firewall add rule name="PALANG.IN Local AI-DNS (UDP 53)" dir=in action=allow protocol=UDP localport=53 profile=any
    if errorlevel 1 (
        echo [PALANG.IN] Gagal menambahkan aturan UDP 53.
        pause
        exit /b 1
    )
    echo [PALANG.IN] Ditambahkan: PALANG.IN Local AI-DNS ^(UDP 53^) [profile=any]
) else (
    echo [PALANG.IN] Sudah ada: PALANG.IN Local AI-DNS ^(UDP 53^)
)

netsh advfirewall firewall show rule name="PALANG.IN Local AI-DNS (TCP 53)" >nul 2>&1
if errorlevel 1 (
    netsh advfirewall firewall add rule name="PALANG.IN Local AI-DNS (TCP 53)" dir=in action=allow protocol=TCP localport=53 profile=any
    if errorlevel 1 (
        echo [PALANG.IN] Gagal menambahkan aturan TCP 53.
        pause
        exit /b 1
    )
    echo [PALANG.IN] Ditambahkan: PALANG.IN Local AI-DNS ^(TCP 53^) [profile=any]
) else (
    echo [PALANG.IN] Sudah ada: PALANG.IN Local AI-DNS ^(TCP 53^)
)

echo [PALANG.IN] Selesai! Aturan Inbound Port 53 UDP ^& TCP siap untuk demo Wi-Fi HP.
pause
endlocal
