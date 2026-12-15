@echo off
chcp 65001 >nul
rem 1) exe  2) kurulum yöneticisi (Inno Setup 6 gerekir: https://jrsoftware.org/isinfo.php)
call exe_olustur.bat
set ISCC="%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist %ISCC% set ISCC="%LocalAppData%\Programs\Inno Setup 6\ISCC.exe"
%ISCC% /DAppVersion=2.0.0 installer\Rawonix.iss
echo.
echo Bitti: dist\Rawonix-Kurulum-2.0.0.exe
pause
