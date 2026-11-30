@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "UV_PY=%APPDATA%\uv\tools\serena-agent\Scripts\python.exe"
if exist "%UV_PY%" (
    "%UV_PY%" -X utf8 "%SCRIPT_DIR%install.py" %*
    exit /b %ERRORLEVEL%
)
set "UV_PY_LOCAL=%LOCALAPPDATA%\uv\tools\serena-agent\Scripts\python.exe"
if exist "%UV_PY_LOCAL%" (
    "%UV_PY_LOCAL%" -X utf8 "%SCRIPT_DIR%install.py" %*
    exit /b %ERRORLEVEL%
)
py -3 -X utf8 "%SCRIPT_DIR%install.py" %* 2>nul
if %ERRORLEVEL% EQU 0 exit /b 0
python -X utf8 "%SCRIPT_DIR%install.py" %*
exit /b %ERRORLEVEL%
