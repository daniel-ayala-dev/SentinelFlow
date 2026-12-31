!macro NSIS_HOOK_POSTINSTALL
  CreateShortCut "$DESKTOP\SentinelFlow.lnk" "$INSTDIR\sentinelflow-desktop.exe"
  ClearErrors
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SentinelFlow"
  IfErrors 0 +2
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SentinelFlow" '$\"$INSTDIR\sentinelflow-desktop.exe$\" --startup'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SentinelFlow"
  StrCmp $0 '$\"$INSTDIR\sentinelflow-desktop.exe$\" --startup' 0 +2
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SentinelFlow"
!macroend
