Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
Name "Servicios de Radio Sharefolder (prueba)"
OutFile "Servicios-de-Radio-Sharefolder-0.2.2-Setup-experimental-reconstruccion-x64.exe"
InstallDir "$LOCALAPPDATA\Programs\ServiciosDeRadio\Sharefolder-Prueba-rclone"
RequestExecutionLevel user
SetCompressor /SOLID lzma
ManifestDPIAware true
VIProductVersion "0.2.2.0"
VIAddVersionKey /LANG=1034 "ProductName" "Servicios de Radio Sharefolder"
VIAddVersionKey /LANG=1034 "FileDescription" "Instalador experimental x64"
VIAddVersionKey /LANG=1034 "FileVersion" "0.2.2.0"
VIAddVersionKey /LANG=1034 "LegalCopyright" "Copyright 2026 Servicios de Radio"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ServiciosRadioSharefolderPruebaRclone"
!define STARTMENU "$SMPROGRAMS\Servicios de Radio Sharefolder Prueba"
!define SHORTCUT "$DESKTOP\Servicios de Radio Sharefolder (prueba).lnk"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "TERMS.txt"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Spanish"

Function .onInit
 SetShellVarContext current
 ${IfNot} ${IsNativeAMD64}
  SetErrorLevel 2
  MessageBox MB_OK|MB_ICONSTOP "Esta prueba requiere Windows de 64 bits."
  Abort
 ${EndIf}
FunctionEnd

Section "Sharefolder"
 SetOutPath "$INSTDIR"
 SetOverwrite on
 ClearErrors
 File /oname=Sharefolder.exe "build/Sharefolder.exe"
 IfErrors 0 +4
  SetErrorLevel 3
  MessageBox MB_OK|MB_ICONSTOP "No se pudo actualizar Sharefolder. Si está abierto, no se forzará su cierre."
  Abort
 File /oname=LEEME.txt "GUIA.txt"
 File "TERMS.txt"
 SetOutPath "$INSTDIR\licencias"
 File "build/licencias/*"
 SetOutPath "$INSTDIR\carpeta-de-prueba"
 File "build/Audio de prueba.wav"
 SetOutPath "$INSTDIR"
 CreateDirectory "${STARTMENU}"
 CreateShortCut "${STARTMENU}\Sharefolder.lnk" "$INSTDIR\Sharefolder.exe"
 CreateShortCut "${STARTMENU}\Guía de prueba.lnk" "$INSTDIR\LEEME.txt"
 CreateShortCut "${SHORTCUT}" "$INSTDIR\Sharefolder.exe"
 WriteUninstaller "$INSTDIR\Desinstalar.exe"
 WriteRegStr HKCU "${KEY}" "DisplayName" "Servicios de Radio Sharefolder (prueba privada)"
 WriteRegStr HKCU "${KEY}" "DisplayVersion" "0.2.2"
 WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
 WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\Desinstalar.exe"'
SectionEnd

Section "Uninstall"
 SetShellVarContext current
 ClearErrors
 Delete "$INSTDIR\Sharefolder.exe"
 IfErrors 0 +4
  SetErrorLevel 3
  MessageBox MB_OK|MB_ICONSTOP "No se pudo retirar Sharefolder. No se ha forzado el cierre de la aplicación."
  Abort
 Delete "${SHORTCUT}"
 Delete "$INSTDIR\LEEME.txt"
 Delete "$INSTDIR\TERMS.txt"
 Delete "$INSTDIR\licencias\golang.org_x_net-LICENSE"
 Delete "$INSTDIR\licencias\golang.org_x_sys-LICENSE"
 Delete "$INSTDIR\licencias\golang.org_x_text-LICENSE"
 Delete "$INSTDIR\licencias\github.com_lxn_walk-LICENSE"
 Delete "$INSTDIR\licencias\github.com_lxn_win-LICENSE"
 Delete "$INSTDIR\licencias\gopkg.in_Knetic_govaluate.v3-LICENSE"
 Delete "$INSTDIR\carpeta-de-prueba\Audio de prueba.wav"
 Delete "$INSTDIR\Desinstalar.exe"
 RMDir "$INSTDIR\licencias"
 RMDir "$INSTDIR\carpeta-de-prueba"
 RMDir "$INSTDIR"
 Delete "${STARTMENU}\Sharefolder.lnk"
 Delete "${STARTMENU}\Guía de prueba.lnk"
 RMDir "${STARTMENU}"
 DeleteRegKey HKCU "${KEY}"
 DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ServiciosDeRadioSharefolderPruebaRclone"
 Delete "$LOCALAPPDATA\ServiciosDeRadio\Sharefolder-Reconstruccion\inicio-autorizado.dpapi"
SectionEnd
