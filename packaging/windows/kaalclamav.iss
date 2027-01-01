#define MyAppName "KAALCLAMAV"
#define MyAppVersion "2.1.1"
#define MyAppPublisher "KAALCLAMAV Project"
#define MyAppURL "https://github.com/Kaal581993/KAAL_SHANI_Security_Agent"

[Setup]
AppId={{8D6E4A21-3C1F-4B9E-A914-7F3E210KAAL0}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\KAALCLAMAV
DefaultGroupName={#MyAppName}
OutputBaseFilename=KAALCLAMAV-2.1.1-win64-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Files]
Source: "build\Release\kaalclamav.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\Release\kaal-updater.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\Release\kaalclamav-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "rules\*"; DestDir: "{app}\rules"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\KAALCLAMAV Security Suite"; Filename: "{app}\kaalclamav-ui.exe"
Name: "{commondesktop}\KAALCLAMAV"; Filename: "{app}\kaalclamav-ui.exe"

[Run]
Filename: "{app}\kaalclamav-ui.exe"; Description: "Launch KAALCLAMAV"; Flags: nowait postinstall skipifsilent
