; OxiWG installer for Windows (NSIS 3.08 or newer).
;
; Built by `cargo xtask dist --installer` (xtask/src/main.rs), which passes:
;   -DVERSION=<Cargo version>   e.g. 0.2.0 or 0.2.0-beta.1
;   -DFILES_NSH=<file>          generated: the packaged files (binaries, README, licenses,
;                               THIRD-PARTY/) as the InstallFiles and UninstallFiles macros
;   -DOUT_FILE=<path>           the setup program to write
;
; Upgrades: running a newer installer replaces the installed version in place and keeps
; tunnels, settings and the background service. An older installer refuses to run over a newer
; installed version. Running the same version again repairs it.
;
; Command line: /S (silent), /SERVICE (also install the background service), /DESKTOP (desktop
; shortcut), /D=<folder> (install folder; must be last). The uninstaller takes /S too; a silent
; uninstall keeps tunnels and settings.

!ifndef VERSION
  !error "VERSION is not defined; build with `cargo xtask dist --installer`"
!endif
!ifndef FILES_NSH
  !error "FILES_NSH is not defined; build with `cargo xtask dist --installer`"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "oxiwg-setup.exe"
!endif

; Numeric a.b.c.0 for the file's version resource: the Cargo version without "-beta.1" etc.
!searchparse /noerrors "${VERSION}-" "" NUM_VERSION "-"
!ifndef NUM_VERSION
  !define NUM_VERSION "${VERSION}"
!endif

!define APP "OxiWG"
; Never change: Windows finds the installed copy (and its uninstaller) under this key.
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\OxiWG"
; Name of the Windows service registered by `oxiwg-service install` (crates/service/src/winsvc.rs).
!define SERVICE_KEY "SYSTEM\CurrentControlSet\Services\OxiWG"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define REPO "https://github.com/fsadannn/OxiWG"

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma
Name "${APP}"
OutFile "${OUT_FILE}"
; Per machine, in Program Files: the elevated service runs these files, so only
; administrators may change them. It is also where the service extracts its DLLs (lib\).
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\${APP}"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
BrandingText "${APP} ${VERSION}"

VIProductVersion "${NUM_VERSION}.0"
VIAddVersionKey "ProductName" "${APP}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${APP} setup"
VIAddVersionKey "CompanyName" "OxiWG contributors"
VIAddVersionKey "LegalCopyright" "MIT OR Apache-2.0"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"
!include "WordFunc.nsh"
!include "StrFunc.nsh"
${UnStrStr}

!include "${FILES_NSH}"

!define MUI_ICON "..\..\assets\icons\oxiwg.ico"
!define MUI_UNICON "..\..\assets\icons\oxiwg.ico"
!define MUI_ABORTWARNING
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Start ${APP}"
!define MUI_FINISHPAGE_RUN_FUNCTION StartTray

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var ServiceWasInstalled
Var TrayWasRunning

; ---------------------------------------------------------------------------------------------
; Versions

; Compares versions like Cargo's: $R0 = 0 when equal, 1 when $R1 is newer, 2 when $R2 is newer.
; A release is newer than its pre-releases (1.0.0 > 1.0.0-beta.2); two pre-releases of the same
; version compare as text. Uses $R1 (installed) and $R2 (this installer); clobbers $R3-$R6.
Function CompareVersions
  ${WordFind} "$R1" "-" "+1{" $R3 ; numeric part (the whole string when there is no "-")
  ${WordFind} "$R1" "-" "+1}" $R4 ; pre-release part (the whole string when there is no "-")
  ${If} $R4 == $R1
    StrCpy $R4 ""
  ${EndIf}
  ${WordFind} "$R2" "-" "+1{" $R5
  ${WordFind} "$R2" "-" "+1}" $R6
  ${If} $R6 == $R2
    StrCpy $R6 ""
  ${EndIf}
  ${VersionCompare} "$R3" "$R5" $R0
  ${If} $R0 != 0
    Return
  ${EndIf}
  ${If} $R4 == $R6
    StrCpy $R0 0
  ${ElseIf} $R4 == ""
    StrCpy $R0 1
  ${ElseIf} $R6 == ""
    StrCpy $R0 2
  ${Else}
    ; Same release, both pre-releases: the text decides (beta.10 vs beta.9 is out of scope).
    StrCpy $R0 1
    System::Call 'kernel32::lstrcmpiW(w "$R4", w "$R6") i .r0'
    ${If} $0 < 0
      StrCpy $R0 2
    ${ElseIf} $0 == 0
      StrCpy $R0 0
    ${EndIf}
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------------------------
; Running programs

; Starts the tray as the user who is logged on, not elevated: through Explorer, which runs
; unelevated in the user's session.
Function StartTray
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\oxiwg-tray.exe"'
FunctionEnd

; Before files are replaced: closes the running tray (which also stops its helper), then stops
; the installed service and any helper left. The programs already installed do it, so they
; speak the IPC version of whatever is running. Sets $TrayWasRunning.
!macro StopOxiWG un
Function ${un}StopOxiWG
  StrCpy $TrayWasRunning 0
  ${If} ${FileExists} "$INSTDIR\oxiwg-tray.exe"
    ; Exit code: 0 quit, 2 none was running, 1 still running after 20 s.
    ExecWait '"$INSTDIR\oxiwg-tray.exe" --quit' $0
    DetailPrint "oxiwg-tray --quit: $0"
    ${If} $0 != 2
      StrCpy $TrayWasRunning 1
    ${EndIf}
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\oxiwg-service.exe"
    nsExec::ExecToLog '"$INSTDIR\oxiwg-service.exe" stop'
    Pop $0
    DetailPrint "oxiwg-service stop: $0"
  ${EndIf}
  ; Last resort, for programs that didn't stop: anything of ours that still locks its file.
  !insertmacro KillIfLocked "oxiwg-tray.exe"
  !insertmacro KillIfLocked "oxiwg-service.exe"
  !insertmacro KillIfLocked "oxiwg.exe"
FunctionEnd
!macroend

; Ends every process named `name` if $INSTDIR\${name} can't be opened for writing (it runs).
!macro KillIfLocked name
  ${If} ${FileExists} "$INSTDIR\${name}"
    ClearErrors
    FileOpen $0 "$INSTDIR\${name}" a
    ${If} ${Errors}
      DetailPrint "${name} is still running; ending it"
      nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM "${name}"'
      Pop $0
      Sleep 1000
    ${Else}
      FileClose $0
    ${EndIf}
  ${EndIf}
!macroend

!insertmacro StopOxiWG ""
!insertmacro StopOxiWG "un."

; ---------------------------------------------------------------------------------------------
; Install


Section "${APP}" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  Call StopOxiWG

  !insertmacro InstallFiles
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateShortcut "$SMPROGRAMS\${APP}.lnk" "$INSTDIR\oxiwg-tray.exe"

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\oxiwg-tray.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "OxiWG contributors"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${REPO}"
  WriteRegStr HKLM "${UNINST_KEY}" "HelpLink" "${REPO}/issues"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section /o "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\${APP}.lnk" "$INSTDIR\oxiwg-tray.exe"
SectionEnd

; Registers (again) and starts the service. On an upgrade this also points the registration at
; this folder.
Section /o "Background service (tunnels can connect at startup, no administrator prompt)" SecService
  DetailPrint "Starting the ${APP} service..."
  nsExec::ExecToLog '"$INSTDIR\oxiwg-service.exe" install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "The ${APP} service could not be installed (exit code $0). Details are in oxiwg-service.log in %ProgramData%\${APP}. ${APP} still works: it asks for administrator rights when it needs them." /SD IDOK
  ${EndIf}
SectionEnd

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP|MB_OK "${APP} needs 64-bit Windows 10 or later." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all

  ; Refuse to replace a newer version.
  ReadRegStr $R1 HKLM "${UNINST_KEY}" "DisplayVersion"
  ${If} $R1 != ""
    StrCpy $R2 "${VERSION}"
    Call CompareVersions
    ${If} $R0 == 1
      MessageBox MB_ICONSTOP|MB_OK "${APP} $R1 is already installed, which is newer than this installer (${VERSION}).$\r$\n$\r$\nTo go back to an older version, uninstall ${APP} first." /SD IDOK
      SetErrorLevel 3
      Abort
    ${EndIf}
  ${EndIf}

  ; An upgrade keeps the service as it is; a new install offers it (unticked unless /SERVICE).
  StrCpy $ServiceWasInstalled 0
  ReadRegStr $0 HKLM "${SERVICE_KEY}" "ImagePath"
  ${If} $0 != ""
    StrCpy $ServiceWasInstalled 1
  ${EndIf}
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/SERVICE" $0
  ${IfNot} ${Errors}
    SectionSetFlags ${SecService} ${SF_SELECTED}
  ${EndIf}
  ${If} $ServiceWasInstalled == 1
    IntOp $0 ${SF_SELECTED} | ${SF_RO}
    SectionSetFlags ${SecService} $0
    SectionSetText ${SecService} "Background service (already installed; kept)"
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/DESKTOP" $0
  ${IfNot} ${Errors}
    SectionSetFlags ${SecDesktop} ${SF_SELECTED}
  ${EndIf}
FunctionEnd

; A silent upgrade starts the tray again if it was running before.
Function .onInstSuccess
  ${If} ${Silent}
  ${AndIf} $TrayWasRunning == 1
    Call StartTray
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------------------------
; Uninstall

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Section "Uninstall"
  Call un.StopOxiWG
  nsExec::ExecToLog '"$INSTDIR\oxiwg-service.exe" uninstall'
  Pop $0

  !insertmacro UninstallFiles
  ; Extracted by the service at runtime (crates/platform-win/src/dlls.rs).
  RMDir /r "$INSTDIR\lib"
  RMDir /r "$PROGRAMFILES64\${APP}\lib"
  RMDir "$PROGRAMFILES64\${APP}"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${APP}.lnk"
  Delete "$DESKTOP\${APP}.lnk"
  DeleteRegKey HKLM "${UNINST_KEY}"

  ; Tunnels hold private keys: kept unless the user says otherwise. Silent uninstalls keep them.
  MessageBox MB_ICONQUESTION|MB_YESNO|MB_DEFBUTTON2 "Also delete your tunnels (including their private keys), settings, history and logs?$\r$\n$\r$\nChoose No to keep them for a later install." /SD IDNO IDNO keep
    RMDir /r "$APPDATA\${APP}" ; %ProgramData%\OxiWG (all users context)
    SetShellVarContext current
    RMDir /r "$APPDATA\${APP}"
    SetShellVarContext all
  keep:

  ; "Start at login" from the tray's settings, if it points here (this user only).
  ReadRegStr $0 HKCU "${RUN_KEY}" "${APP}"
  ${UnStrStr} $1 "$0" "$INSTDIR"
  ${If} $1 != ""
    DeleteRegValue HKCU "${RUN_KEY}" "${APP}"
  ${EndIf}
SectionEnd
