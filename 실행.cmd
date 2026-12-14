@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
fltmc >nul 2>&1
if errorlevel 1 (
  echo 관리자 권한이 필요합니다. 관리자 권한으로 다시 실행합니다...
  goto :elevate
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0KisaPc.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo [알림] 실행 중 오류가 기록되었습니다(종료 코드 %RC%). 결과 폴더의 실행로그.txt 와 점검보고서.html 을 확인하세요.
pause
exit /b %RC%

rem 관리자 재실행: 원래 인수를 괄호 블록 밖에서 펼쳐 그대로 전달
:elevate
if "%~1"=="" goto :elevate_noargs
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
exit /b
:elevate_noargs
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b
