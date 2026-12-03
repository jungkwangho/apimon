@echo off
setlocal
cd /d "%~dp0"

echo ======================================================================
echo  사용 제한 안내
echo  1. 다른 프로그램의 동작을 들여다보는 진단 도구임.
echo     악의적인 목적으로 오용되면 보안 위협이 될 수 있음.
echo  2. 고객사 환경에서만 발생하는 문제를 점검하기 위해
echo     고객사 요청에 따라 일시적으로만 사용함.
echo     다른 곳으로 복사하거나 전달하면 안 됨.
echo     유출 또는 오용으로 생긴 피해는 책임지지 않음.
echo  3. 작업이 끝나면 복사한 폴더를 반드시 삭제해야 함.
echo ======================================================================
echo.
set "APIS=ws2_32!WSAStartup!WORD 1,ws2_32!WSACleanup"
set "APIS=%APIS%,ws2_32!accept!SOCKET 1,mswsock!AcceptEx!SOCKET 1,SOCKET 2"
set "APIS=%APIS%,LoadLibraryExW!LPCWSTR 1,HANDLE 2,DWORD 3"
set "APIS=%APIS%,FreeLibrary!HMODULE 1,FreeLibraryAndExitThread!HMODULE 1,DWORD 2"
set "PAIRS=WSAStartup:WSACleanup"
set "STACK=10"
set "_NO_DEBUG_HEAP=1"

if not exist "%~dp0ApiMon.exe" goto :err_apimon
if not exist "%~dp0TestTarget.exe" goto :err_target
if not exist "%~dp0TestTarget.pdb" echo [INFO] TestTarget.pdb 가 없어 함수 이름 확인 항목은 FAIL 로 나옴.

set "LOG=%~dp0TestTarget_ApiMon.log"
copy /y nul "%~dp0_apimon_write_test.tmp" >nul 2>&1
if errorlevel 1 set "LOG=%TEMP%\TestTarget_ApiMon.log"
del /q "%~dp0_apimon_write_test.tmp" >nul 2>&1
if exist "%LOG%" del /q "%LOG%"

echo.
echo 이 PC에서 ApiMon 이 동작하는지 확인 중. 몇 초 걸림.
echo 로그 : %LOG%
echo ----------------------------------------------------------------------
"%~dp0ApiMon.exe" -a "%APIS%" -pair "%PAIRS%" -stack %STACK% -o "%LOG%" -- "%~dp0TestTarget.exe" -bad
set "RC=%ERRORLEVEL%"
echo ----------------------------------------------------------------------
if not exist "%LOG%" goto :err_nolog

echo.
echo ==== 결과 ====
set /a PASS=0, FAIL=0
findstr /l /c:"ws2_32!WSAStartup " "%LOG%" >nul
call :result "WSAStartup 호출 감지됨"
findstr /l /c:"WORD      = 0x0202" "%LOG%" >nul
call :result "WSAStartup 인자 표시됨 - 버전 2.2"
findstr /l /c:"ws2_32!accept " "%LOG%" >nul
call :result "accept 호출 감지됨"
findstr /l /c:"mswsock!AcceptEx " "%LOG%" >nul
call :result "AcceptEx 호출 감지됨 - mswsock export"
findstr /l /c:"mswsock!AcceptEx(WSAIoctl) " "%LOG%" >nul
call :result "AcceptEx 호출 감지됨 - WSAIoctl 로 얻은 포인터"
findstr /l /c:"ws2_32!WSACleanup " "%LOG%" >nul
call :result "WSACleanup 호출 감지됨"
findstr /r /c:"LPCWSTR .*version\.dll" "%LOG%" >nul
call :result "LoadLibraryExW 호출과 문자열 인자 표시됨"
findstr /r /c:"HMODULE .*(version\.dll)" "%LOG%" >nul
call :result "FreeLibrary 호출과 HMODULE 인자 표시됨"
findstr /l /c:"!FreeLibraryAndExitThread " "%LOG%" >nul
call :result "FreeLibraryAndExitThread 호출 감지됨"
findstr /l /c:"main+0x" "%LOG%" >nul
call :result "호출 스택에 함수 이름 표시됨 - TestTarget.pdb"
findstr /r /c:"TestTarget\.exe  *1  *2  *-1" "%LOG%" >nul
call :result "짝 집계 - TestTarget.exe 획득 1 / 해제 2 가 불일치로 표시됨"
findstr /l /c:"exit code=0" "%LOG%" >nul
call :result "TestTarget 정상 종료됨"

echo.
if %FAIL% gtr 0 goto :failed
echo 모두 통과 (%PASS%). 이 PC에서 ApiMon 이 정상 동작함. ApiMon_dist.bat 으로 감시를 시작하면 됨.
echo 참고: 로그의 "PAIR MISMATCH" 경고는 테스트가 일부러 만든 것임.
goto :end

:failed
echo 실패: %FAIL% 항목 (통과 %PASS%, ApiMon 종료 코드 %RC%).
echo 이 로그 파일을 전달해야 함: %LOG%
goto :end

:result
if errorlevel 1 goto :result_fail
set /a PASS+=1
echo   [PASS] %~1
exit /b 0
:result_fail
set /a FAIL+=1
echo   [FAIL] %~1
exit /b 0

:err_apimon
echo [ERROR] 이 bat 파일과 같은 폴더에 ApiMon.exe 가 없음: %~dp0
goto :end

:err_target
echo [ERROR] 이 bat 파일과 같은 폴더에 TestTarget.exe 가 없음: %~dp0
echo         ApiMon.exe 와 같은 아키텍처(x86/x64)의 TestTarget.exe 를 복사해야 함.
goto :end

:err_nolog
echo [ERROR] 로그가 만들어지지 않음 - ApiMon 종료 코드 %RC%: %LOG%
goto :end

:end
echo.
pause
endlocal
