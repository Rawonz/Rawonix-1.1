@echo off
chcp 65001 >nul
py -m pip install -r requirements.txt pyinstaller
py -m PyInstaller --noconfirm --onefile --windowed --uac-admin --name Rawonix rawonzexe.py
echo.
echo Bitti: dist\Rawonix.exe
pause
