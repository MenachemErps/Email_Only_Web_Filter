@echo off
rem Double-click to turn the EmailOnly filter ON (asks for admin). Keep this next to EmailOnly.ps1.
rem For a safe test that turns itself off after 10 minutes, use EmailOnly-TEST.cmd instead.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -Path '%~dp0EmailOnly.ps1' -ErrorAction SilentlyContinue; Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0EmailOnly.ps1\" on'"
