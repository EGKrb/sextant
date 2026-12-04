; The Sextant installer: the folder PyInstaller made, shortcuts, the .sxdb association, an uninstaller.
; For all users (Program Files, administrator) or for the current user only (no administrator rights):
;   sextant-setup.exe [/S] [/AllUsers | /CurrentUser] [/D=folder]
;   makensis /DVERSION=0.5.0 /DSOURCE=dist\pyinstaller\Sextant /DOUTFILE=dist\sextant-0.5.0-setup.exe sextant.nsi
Unicode true
SetCompressor /SOLID lzma

!define MULTIUSER_EXECUTIONLEVEL Highest
!define MULTIUSER_MUI
!define MULTIUSER_INSTALLMODE_COMMANDLINE
!define MULTIUSER_INSTALLMODE_INSTDIR "Sextant"
!define MULTIUSER_USE_PROGRAMFILES64
!define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_KEY "Software\Sextant"
!define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_VALUENAME "InstallMode"
!define MULTIUSER_INSTALLMODE_INSTDIR_REGISTRY_KEY "Software\Sextant"
!define MULTIUSER_INSTALLMODE_INSTDIR_REGISTRY_VALUENAME "InstallDir"
!include "MultiUser.nsh"
!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!define NAME "Sextant"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sextant"

Name "${NAME} ${VERSION}"
OutFile "${OUTFILE}"
ShowInstDetails show
BrandingText "Sextant ${VERSION}"

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\sextant-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Start Sextant"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!insertmacro MULTIUSER_PAGE_INSTALLMODE
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "French"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "Sextant"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "Sextant installer"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "Apache License 2.0"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Sextant needs a 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
  StrCpy $0 $INSTDIR                ; a folder given with /D= wins over the install mode's default
  !insertmacro MULTIUSER_INIT
  StrCmp $0 "" +2
    StrCpy $INSTDIR $0
FunctionEnd

Function un.onInit
  SetRegView 64
  !insertmacro MULTIUSER_UNINIT
FunctionEnd

Section "Sextant" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  RMDir /r "$INSTDIR\_internal"
  File /r "${SOURCE}\*.*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr SHCTX "Software\Sextant" "InstallDir" "$INSTDIR"
  WriteRegStr SHCTX "Software\Sextant" "InstallMode" $MultiUser.InstallMode
  WriteRegStr SHCTX "${UNINST_KEY}" "DisplayName" "Sextant"
  WriteRegStr SHCTX "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr SHCTX "${UNINST_KEY}" "Publisher" "EGKrb"
  WriteRegStr SHCTX "${UNINST_KEY}" "URLInfoAbout" "https://github.com/EGKrb/sextant"
  WriteRegStr SHCTX "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\sextant-gui.exe"
  WriteRegStr SHCTX "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr SHCTX "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr SHCTX "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD SHCTX "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD SHCTX "${UNINST_KEY}" "NoRepair" 1
  CreateDirectory "$SMPROGRAMS\Sextant"
  CreateShortcut "$SMPROGRAMS\Sextant\Sextant.lnk" "$INSTDIR\sextant-gui.exe"
  CreateShortcut "$SMPROGRAMS\Sextant\Uninstall Sextant.lnk" "$INSTDIR\uninstall.exe"
SectionEnd

Section "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\Sextant.lnk" "$INSTDIR\sextant-gui.exe"
SectionEnd

Section "Open .sxdb projects with Sextant" SecAssoc
  WriteRegStr SHCTX "Software\Classes\.sxdb" "" "Sextant.Project"
  WriteRegStr SHCTX "Software\Classes\Sextant.Project" "" "Sextant project"
  WriteRegStr SHCTX "Software\Classes\Sextant.Project\DefaultIcon" "" "$INSTDIR\sextant-gui.exe,0"
  WriteRegStr SHCTX "Software\Classes\Sextant.Project\shell\open\command" "" '"$INSTDIR\sextant-gui.exe" "%1"'
  WriteRegStr SHCTX "Software\Classes\*\shell\Sextant" "" "Open with Sextant"
  WriteRegStr SHCTX "Software\Classes\*\shell\Sextant" "Icon" "$INSTDIR\sextant-gui.exe,0"
  WriteRegStr SHCTX "Software\Classes\*\shell\Sextant\command" "" '"$INSTDIR\sextant-gui.exe" "%1"'
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
SectionEnd

LangString DESC_Main ${LANG_ENGLISH} "Sextant: the window (sextant-gui.exe) and the command line (sextant.exe)."
LangString DESC_Main ${LANG_FRENCH} "Sextant : la fenêtre (sextant-gui.exe) et la ligne de commande (sextant.exe)."
LangString DESC_Desktop ${LANG_ENGLISH} "A shortcut on the desktop."
LangString DESC_Desktop ${LANG_FRENCH} "Un raccourci sur le bureau."
LangString DESC_Assoc ${LANG_ENGLISH} "Open .sxdb projects with Sextant, and an 'Open with Sextant' entry for every file."
LangString DESC_Assoc ${LANG_FRENCH} "Ouvrir les projets .sxdb avec Sextant, et une entrée « Open with Sextant » pour tous les fichiers."
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} $(DESC_Main)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_Desktop)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAssoc} $(DESC_Assoc)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  Delete "$DESKTOP\Sextant.lnk"
  RMDir /r "$SMPROGRAMS\Sextant"
  RMDir /r "$INSTDIR\_internal"
  RMDir /r "$INSTDIR\third_party"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\README.fr.md"
  Delete "$INSTDIR\sextant.exe"
  Delete "$INSTDIR\sextant-gui.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey SHCTX "${UNINST_KEY}"
  DeleteRegKey SHCTX "Software\Sextant"
  ReadRegStr $0 SHCTX "Software\Classes\.sxdb" ""
  StrCmp $0 "Sextant.Project" 0 +2
    DeleteRegKey SHCTX "Software\Classes\.sxdb"
  DeleteRegKey SHCTX "Software\Classes\Sextant.Project"
  DeleteRegKey SHCTX "Software\Classes\*\shell\Sextant"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
SectionEnd
