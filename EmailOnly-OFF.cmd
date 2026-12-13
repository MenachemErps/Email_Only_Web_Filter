@echo off
rem Double-click to turn the EmailOnly filter OFF (asks for admin). Keep this next to EmailOnly.ps1.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0EmailOnly.ps1\" off'"
