; Rawonix kurulum betiği (Inno Setup 6). Derleme: kurulum_olustur.bat
; AppId SABİT kalmalı: aynı AppId ile çalışan yeni sürüm, eskisinin ÜZERİNE kurulur (önce kaldırma gerekmez).
#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
[Setup]
AppId={{B7C3F2A1-5D4E-4F6A-9C1B-52A0D4E1A7F3}
AppName=Rawonix
AppVersion={#AppVersion}
AppPublisher=RawonzExE
DefaultDirName={autopf}\Rawonix
DefaultGroupName=Rawonix
UninstallDisplayIcon={app}\Rawonix.exe
OutputDir=..\dist
OutputBaseFilename=Rawonix-Kurulum-{#AppVersion}
Compression=lzma2
SolidCompression=yes
; Gereksiz yönetici yetkisi istemez: varsayılan kullanıcı bazlı kurulum, isteyen "tüm kullanıcılar"ı seçebilir
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
; Çalışan Rawonix'i kapatıp güncelleme sonrası yeniden başlatır
CloseApplications=yes
RestartApplications=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"
[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked
Name: "ctxmenu"; Description: "Gezgin sağ tık menüsüne \"Rawonix ile tara\" ekle / Add \"Scan with Rawonix\" to the Explorer context menu"; Flags: unchecked
[Files]
Source: "..\dist\Rawonix.exe"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{group}\Rawonix"; Filename: "{app}\Rawonix.exe"
Name: "{group}\{cm:UninstallProgram,Rawonix}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Rawonix"; Filename: "{app}\Rawonix.exe"; Tasks: desktopicon
[Registry]
Root: HKA; Subkey: "Software\Classes\*\shell\RawonixScan"; ValueType: string; ValueName: ""; ValueData: "Rawonix ile tara / Scan with Rawonix"; Flags: uninsdeletekey; Tasks: ctxmenu
Root: HKA; Subkey: "Software\Classes\*\shell\RawonixScan"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Rawonix.exe"; Tasks: ctxmenu
Root: HKA; Subkey: "Software\Classes\*\shell\RawonixScan\command"; ValueType: string; ValueName: ""; ValueData: """"{app}\Rawonix.exe"" --scan ""%1"""; Tasks: ctxmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\RawonixScan"; ValueType: string; ValueName: ""; ValueData: "Rawonix ile tara / Scan with Rawonix"; Flags: uninsdeletekey; Tasks: ctxmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\RawonixScan"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Rawonix.exe"; Tasks: ctxmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\RawonixScan\command"; ValueType: string; ValueName: ""; ValueData: """"{app}\Rawonix.exe"" --scan ""%1"""; Tasks: ctxmenu
[Run]
Filename: "{app}\Rawonix.exe"; Description: "{cm:LaunchProgram,Rawonix}"; Flags: nowait postinstall skipifsilent
