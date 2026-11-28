@echo off
setlocal EnableDelayedExpansion
set "DOTNET_CLI_FORCE_UTF8_ENCODING=false"
set "DOTNET_CLI_UI_LANGUAGE=en-US"
set "VSCONSOLEOUTPUT=1"
set "BUILD_DIR=%~dp0"
pushd "%BUILD_DIR%.." >nul || exit /b 1

call "%BUILD_DIR%env.cmd"
set "RC=0"

where dotnet >nul 2>&1
if errorlevel 1 (
  echo ERROR: the "dotnet" command was not found.
  set "RC=1"
  goto :finish
)

dotnet build "%BUILD_DIR%EdrBuild\EdrBuild.csproj" -c Release --nologo -v quiet -tl:off
set "RC=%ERRORLEVEL%"
if "%RC%"=="0" (
  dotnet "%BUILD_DIR%EdrBuild\bin\Release\net10.0-windows\EdrBuild.dll" %*
  set "RC=!ERRORLEVEL!"
)

:finish
popd >nul
exit /b %RC%
