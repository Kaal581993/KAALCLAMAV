#define MyAppName "KAAL-SHANI-Security"
#define MyAppVersion "2.2.2"
#define MyAppPublisher "KAAL-SHANI-Security Project"
#define MyAppURL "https://github.com/Kaal581993/KAAL_SHANI_Security_Agent"

[Setup]
AppId={{8D6E4A21-3C1F-4B9E-A914-7F3E210KAAL0}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\KAALCLAMAV
DefaultGroupName={#MyAppName}
OutputBaseFilename=KAAL-SHANI-Security-2.2.2-win64-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Files]
Source: "build\Release\kaal-security-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\Release\kaal-updater.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\Release\kaal-security-agent-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "rules\*"; DestDir: "{app}\rules"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\KAAL-SHANI-Security Suite"; Filename: "{app}\kaal-security-agent-ui.exe"
Name: "{commondesktop}\KAAL-SHANI-Security"; Filename: "{app}\kaal-security-agent-ui.exe"

[Run]
Filename: "{app}\kaal-security-agent-ui.exe"; Description: "Launch KAAL-SHANI-Security"; Flags: nowait postinstall skipifsilent
