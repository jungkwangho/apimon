@echo off
rem Builds ApiMon (x64 and x86) with the Visual Studio C++ toolset.
rem /MT: C/C++ runtime is linked statically (no VCRUNTIME140.dll / MSVCP140.dll needed).
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "PATH=%PATH%;%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
for /f "usebackq delims=" %%i in (`call "%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (
  echo Visual Studio C++ build tools not found.
  exit /b 1
)
call :build x64 || exit /b 1
call :build x86 || exit /b 1
echo.
echo Build OK: bin\x64\ApiMon.exe, bin\x86\ApiMon.exe
exit /b 0

:build
setlocal
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %1 >nul || exit /b 1
if not exist bin\%1 mkdir bin\%1
cl /nologo /MT /EHsc /O2 /W4 /utf-8 /std:c++17 /DUNICODE /D_UNICODE src\ApiMon.cpp /Fe:bin\%1\ApiMon.exe /Fo:bin\%1\ /link /DEPENDENTLOADFLAG:0x800 || exit /b 1
rem Test programs are built with a PDB so ApiMon -stack can show function names.
cl /nologo /MT /EHsc /O2 /W4 /utf-8 /Zi src\TestTarget.cpp /Fe:bin\%1\TestTarget.exe /Fo:bin\%1\ /Fd:bin\%1\TestTarget_cl.pdb /link /DEBUG /OPT:REF /OPT:ICF || exit /b 1
cl /nologo /MT /EHsc /O2 /W4 /utf-8 /Zi /DUNICODE /D_UNICODE src\TestTargetGui.cpp /Fe:bin\%1\TestTargetGui.exe /Fo:bin\%1\ /Fd:bin\%1\TestTargetGui_cl.pdb /link /SUBSYSTEM:WINDOWS /DEBUG /OPT:REF /OPT:ICF || exit /b 1
del /q bin\%1\*.obj bin\%1\*_cl.pdb bin\%1\*.ilk 2>nul
endlocal
exit /b 0
