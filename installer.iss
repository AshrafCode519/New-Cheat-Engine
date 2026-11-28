; Inno Setup 6 Script for New Cheat Engine (NCE)
; Generates a standalone Windows x64 Setup installer (dist_installer\NewCheatEngine_Setup_v3.0.0.exe)

#define MyAppName "New Cheat Engine"
#define MyAppShortName "NCE"
#define MyAppVersion "3.0.0"
#define MyAppPublisher "New-Cheat-Engine Contributors"
#define MyAppURL "https://github.com/AshrafCode519/New-Cheat-Engine"
#define MyAppExeName "nce_gui.exe"
#define MyAppCliName "memscan_cli.exe"
#define MyAppServerName "nce_server.exe"
#define MyAppDummyName "target_dummy.exe"

[Setup]
AppId={{8D6B4F12-7E31-4B9E-A5C4-3E92D6F1B8A0}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases

; Install per-user by default (no UAC needed), or allow Admin install from setup dialog
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog

; Target 64-bit Windows 10 or later
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

; License & Output
LicenseFile=LICENSE
OutputDir=dist_installer
OutputBaseFilename=NewCheatEngine_Setup_v{#MyAppVersion}
SetupIconFile=assets\nce.ico
UninstallDisplayIcon={app}\assets\nce.ico

; Compression & Modern Wizard UI
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
WizardSizePercent=105
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no
ShowLanguageDialog=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"

[Messages]
english.WinVersionTooLowError={#MyAppName} requires Windows 10 or later (64-bit).
arabic.WinVersionTooLowError={#MyAppName} يتطلب نظام ويندوز 10 (64-بت) أو أحدث.

[CustomMessages]
english.AdditionalTasks=Additional tasks:
arabic.AdditionalTasks=مهام إضافية:
english.AddToPathTask=Add installation folder to PATH (run memscan_cli and nce_server from terminal)
arabic.AddToPathTask=إضافة مجلد البرنامج إلى متغير PATH (لتشغيل memscan_cli و nce_server من موجه الأوامر)
english.CliShortcutName=New Cheat Engine CLI
arabic.CliShortcutName=أداة سطر الأوامر (CLI)
english.ServerShortcutName=Remote Target Server (nce_server)
arabic.ServerShortcutName=خادم الاتصال عن بعد (nce_server)
english.DummyShortcutName=Target Dummy (Practice Target)
arabic.DummyShortcutName=الهدف التجريبي (Target Dummy)

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "{cm:AddToPathTask}"; GroupDescription: "{cm:AdditionalTasks}"; Flags: unchecked

[Dirs]
Name: "{app}\assets"
Name: "{app}\plugins"

[Files]
Source: "build\bin\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\bin\{#MyAppCliName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\bin\{#MyAppServerName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\bin\nce_veh.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\bin\{#MyAppDummyName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\nce.ico"; DestDir: "{app}\assets"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\nce.ico"; WorkingDir: "{app}"
Name: "{group}\{cm:CliShortcutName}"; Filename: "{app}\{#MyAppCliName}"; IconFilename: "{app}\assets\nce.ico"; WorkingDir: "{app}"
Name: "{group}\{cm:ServerShortcutName}"; Filename: "{app}\{#MyAppServerName}"; IconFilename: "{app}\assets\nce.ico"; WorkingDir: "{app}"
Name: "{group}\{cm:DummyShortcutName}"; Filename: "{app}\{#MyAppDummyName}"; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\nce.ico"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
function GetEnvRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function GetEnvSubKey: string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NormalizeDir(const S: string): string;
begin
  Result := RemoveBackslashUnlessRoot(Trim(S));
end;

function PathContainsDir(const PathValue, DirPath: string): Boolean;
var
  Target, Remaining, Segment: string;
  SepPos: Integer;
begin
  Result := False;
  Target := Uppercase(NormalizeDir(DirPath));
  Remaining := PathValue;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;
    if Uppercase(NormalizeDir(Segment)) = Target then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure AddDirToPath(const DirPath: string);
var
  RootKey: Integer;
  SubKey, Paths: string;
begin
  RootKey := GetEnvRootKey;
  SubKey := GetEnvSubKey;
  if not RegQueryStringValue(RootKey, SubKey, 'Path', Paths) then
    Paths := '';
  if PathContainsDir(Paths, DirPath) then
    Exit;
  if (Paths <> '') and (Paths[Length(Paths)] <> ';') then
    Paths := Paths + ';';
  Paths := Paths + DirPath;
  RegWriteExpandStringValue(RootKey, SubKey, 'Path', Paths);
end;

procedure RemoveDirFromPath(const DirPath: string);
var
  RootKey: Integer;
  SubKey, Paths, Target, Remaining, Segment, Updated: string;
  SepPos: Integer;
begin
  RootKey := GetEnvRootKey;
  SubKey := GetEnvSubKey;
  if not RegQueryStringValue(RootKey, SubKey, 'Path', Paths) then
    Exit;
  Target := Uppercase(NormalizeDir(DirPath));
  Remaining := Paths;
  Updated := '';
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;
    if (Trim(Segment) <> '') and (Uppercase(NormalizeDir(Segment)) <> Target) then
    begin
      if Updated <> '' then
        Updated := Updated + ';';
      Updated := Updated + Segment;
    end;
  end;
  if Updated <> Paths then
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', Updated);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;
