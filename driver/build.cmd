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

set "WDKROOT=%ProgramFiles(x86)%\Windows Kits\10"
echo DEBUG WDK root:
dir /b "%WDKROOT%" 2>nul
echo DEBUG Include:
dir /b "%WDKROOT%\Include" 2>nul
echo DEBUG Include\10.0.26100.0:
dir /b "%WDKROOT%\Include\10.0.26100.0" 2>nul
echo DEBUG search wdm.h:
where /r "%WDKROOT%" wdm.h 2>nul
echo DEBUG search ntoskrnl.lib:
where /r "%WDKROOT%" ntoskrnl.lib 2>nul
set "WINC="
for /d %%d in ("%WDKROOT%\Include\10.*") do (
  if exist "%%~fd\km\wdm.h" set "WINC=%%~fd"
)
set "WLIB="
for /d %%d in ("%WDKROOT%\Lib\10.*") do (
  if exist "%%~fd\km\x64\ntoskrnl.lib" set "WLIB=%%~fd"
)
echo WDK include: %WINC%
echo WDK lib:     %WLIB%
if not defined WINC (
  echo ERROR: WDK km headers not found; dirs:
  dir /b "%WDKROOT%\Include" 2>nul
  exit /b 1
)
if not defined WLIB (
  echo ERROR: WDK km x64 libs not found; dirs:
  dir /b "%WDKROOT%\Lib" 2>nul
  exit /b 1
)
if not exist "..\dist" mkdir "..\dist"

cl /nologo /c /kernel /GS- /Gm- /Zl /W3 /D_AMD64_ /DAMD64 /DWIN32=100 /D_WIN32_WINNT=0x0A00 /DNT=1 /D_X86_=1 /I"%WINC%\km" /I"%WINC%\km\crt" /I"%WINC%\shared" /Fo"acciving_kernel.obj" "acciving_kernel.c"
if errorlevel 1 exit /b 1

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /OPT:REF /OUT:"..\dist\acciving_kernel.sys" "acciving_kernel.obj" "%WLIB%\km\x64\ntoskrnl.lib" "%WLIB%\km\x64\BufferOverflowK.lib"
if errorlevel 1 exit /b 1
echo BUILT ..\dist\acciving_kernel.sys
dir "..\dist\acciving_kernel.sys"
exit /b 0
