; Tele2Drive-RS Windows NSIS Installer Script
; Requires NSIS 3.x (`winget install NSIS.NSIS`) and prebuilt target\release\tele2drive.exe
; Checks whether WinFsp is installed and directs the user to the official signed WinFsp installer.

!include "MUI2.nsh"

Name "Tele2Drive-RS"
OutFile "Tele2Drive-RS-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Tele2Drive-RS"
RequestExecutionLevel user

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Section "Install"
    SetOutPath "$INSTDIR"
    File "..\..\target\release\tele2drive.exe"
    File "..\..\README.md"
    File "..\..\ATTRIBUTION.md"
    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; Warn user if WinFsp runtime DLL is missing (GPLv3 + FLOSS exception: do not silently bundle/modify)
    IfFileExists "$PROGRAMFILES64\WinFsp\bin\winfsp-x64.dll" WinFspOk 0
    MessageBox MB_ICONINFORMATION|MB_OK "WinFsp is required to mount a virtual drive letter (e.g. T:).$\nInstall it via: winget install WinFsp.WinFsp$\nor from https://winfsp.dev/rel/"
    WinFspOk:
SectionEnd

Section "Uninstall"
    Delete "$INSTDIR\tele2drive.exe"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\ATTRIBUTION.md"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
SectionEnd
