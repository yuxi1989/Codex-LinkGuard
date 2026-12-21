@echo off
chcp 65001 >nul
title Codex DNS Check (Read-Only)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-codex-dns.ps1" -NoPause %*
echo.
echo Done. Press any key to close...
pause >nul
