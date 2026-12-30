@echo off
cd /d "%~dp0"
where py >nul 2>nul && (py -3 abrir.py %* & goto fim)
where python >nul 2>nul && (python abrir.py %* & goto fim)
echo Python nao encontrado. Instale em https://www.python.org/downloads/ e marque "Add python.exe to PATH".
:fim
pause
