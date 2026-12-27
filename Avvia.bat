@echo off
chcp 65001 >nul
title Analizza EXE
cd /d "%~dp0"
set PYTHONUTF8=1
set PY=python
where py >nul 2>nul && set PY=py -3
%PY% server.py
if errorlevel 1 echo Se manca Python, installalo da python.org e riprova.
pause
