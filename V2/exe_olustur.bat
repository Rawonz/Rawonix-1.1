@echo off
chcp 65001 >nul
py -m pip install -r requirements.txt pyinstaller
py -m PyInstaller --noconfirm --onefile --windowed --name Rawonix --hidden-import rawonix_av --hidden-import rawonix_pages --hidden-import rawonix_speed --hidden-import rawonix_update rawonzexe.py
echo.
echo Bitti: dist\Rawonix.exe
rem pause
