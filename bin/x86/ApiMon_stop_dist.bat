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
if not exist "%~dp0ApiMon.exe" goto :err_apimon

echo ApiMon 감시 종료 중 ...
echo ----------------------------------------------------------------------
"%~dp0ApiMon.exe" -stop
set "RC=%ERRORLEVEL%"
echo ----------------------------------------------------------------------
if "%RC%"=="2" goto :already_ended
if not "%RC%"=="0" goto :failed
echo 감시 종료됨. 위에 표시된 로그 파일을 전달해야 함.
goto :end

:already_ended
echo 종료할 감시 없음: 감시는 이미 정상적으로 끝나 있었음.
echo 로그 파일(ApiMon 폴더의 ApiMon.log)을 전달해야 함.
goto :end

:failed
echo [ERROR] ApiMon 을 종료하지 못함 (코드 %RC%).
echo         작업 관리자에서 ApiMon.exe 를 강제로 끝내면 안 됨.
echo         대신 대상 프로그램을 정상 종료하면 감시도 함께 끝남. 그 뒤 로그 파일을 전달해야 함.
goto :end

:err_apimon
echo [ERROR] 이 bat 파일과 같은 폴더에 ApiMon.exe 가 없음: %~dp0
goto :end

:end
echo.
pause
endlocal