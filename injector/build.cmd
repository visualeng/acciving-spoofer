@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo ERROR: vswhere.exe not found
  exit /b 1
)
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
if not defined VS (
  echo ERROR: Visual Studio with MSVC not found
  exit /b 1
)
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul
if errorlevel 1 exit /b 1
if not exist "..\dist" mkdir "..\dist"

cl /nologo /O2 /EHsc /MT /std:c++17 /DUNICODE /D_UNICODE /Fo:"acciving_injector.obj" acciving_injector.cpp /Fe:"..\dist\acciving_injector.exe" /link /SUBSYSTEM:WINDOWS advapi32.lib user32.lib gdi32.lib comdlg32.lib shell32.lib comctl32.lib
if errorlevel 1 exit /b 1

cl /nologo /O2 /MT /LD test_payload.c /Fe:"..\dist\test_payload.dll"
if errorlevel 1 exit /b 1

cl /nologo /O2 /LD /NODEFAULTLIB /ENTRY:DllMain /GS- test_payload_nocrt.c /Fe:"..\dist\test_payload_nocrt.dll"
if errorlevel 1 exit /b 1

cl /nologo /O2 /LD /NODEFAULTLIB /ENTRY:DllMain /GS- test_payload_empty.c /Fe:"..\dist\test_payload_empty.dll"
if errorlevel 1 exit /b 1

cl /nologo /O2 /MT test_victim.c /Fe:"..\dist\test_victim.exe"
if errorlevel 1 exit /b 1

echo BUILT injector + tests
dir "..\dist\acciving_injector.exe" "..\dist\test_payload.dll" "..\dist\test_payload_nocrt.dll" "..\dist\test_victim.exe"
exit /b 0
