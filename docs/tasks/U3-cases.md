# U3 검토 자료: 정상 로그에서 걸린 사례 22건

`scripts/build_benign_cases.py`가 만든 것이다. 손으로 고치지 않는다. 고른 규칙은 그 스크립트의
설명에 있다. 판단은 [`U3-answers.yml`](U3-answers.yml)에 적는다.
과제 설명은 [`U3.md`](U3.md)에 있다.

로그는 SigmaHQ가 공개한 정상 로그(Windows 7, Windows 10)다. 룰의 조건은 SigmaHQ의 것이거나
그것을 고친 것이고, 작성자와 원본 주소를 사례마다 적었다.

수정안이 정상 로그에 새로 걸린 건수:

| 사례 | 룰 | 정상 로그 | 새로 걸린 건수 |
|---|---|---|---|
| 15 | Suspicious Double Extension File Execution | win7 | 624 |
| 16 | Suspicious Double Extension File Execution | win10 | 2015 |
| 17 | WinRAR Execution in Non-Standard Folder | win7 | 2 |
| 18 | WinRAR Execution in Non-Standard Folder | win10 | 1 |
| 19 | Potential Qakbot Rundll32 Execution | win7 | 1 |
| 20 | Potential Qakbot Rundll32 Execution | win10 | 6 |
| 21 | Suspicious Execution of InstallUtil Without Log | win7 | 12 |
| 22 | Suspicious Execution of InstallUtil Without Log | win10 | 584 |

## 사례 1. File Deletion Via Del

사람이 쓴 룰 · 등급 low · 정상 로그 `win10`에서 이 룰이 걸린 것 2건 가운데 하나

룰: [379fa130-190e-4c3f-b7bc-6c8e834485f3](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_cmd_del_execution.yml) (작성자 frack113, DRL 1.1)

룰의 설명: Detects execution of the builtin "del"/"erase" commands in order to delete files. Adversaries may delete files left behind by the actions of their intrusion activity. Malware, tools, or other non-native files dropped or created on a system by an adversary may leave traces to indicate to what was done within a network and how. Removal of these files can occur during an intrusion, or as part of a post-intrusion process to minimize the adversary's footprint.

```yaml
selection_img:
- Image|endswith: \cmd.exe
- OriginalFileName: Cmd.Exe
selection_del:
  CommandLine|contains:
  - 'del '
  - 'erase '
selection_flags:
  CommandLine|contains|windash:
  - ' -f'
  - ' -s'
  - ' -q'
condition: all of selection_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1561893번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:33:45.201` |
| Image | `C:\Windows\System32\cmd.exe` |
| OriginalFileName | `Cmd.Exe` |
| Description | `Windows Command Processor` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\System32\cmd.exe" /q /c del /q "C:\Users\user\AppData\Local\Microsoft\OneDrive\StandaloneUpdater\OneDriveSetup.exe"` |
| CurrentDirectory | `C:\Windows\system32\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Windows\explorer.exe` |
| ParentCommandLine | `C:\Windows\Explorer.EXE` |

앞뒤 프로세스:

- 1단계 위: `C:\Windows\Explorer.EXE`
- 2단계 위: `C:\Windows\system32\userinit.exe`
- 3단계 위: `winlogon.exe`
- 자식: `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`

## 사례 2. Directory Removal Via Rmdir

사람이 쓴 룰 · 등급 low · 정상 로그 `win10`에서 이 룰이 걸린 것 4건 가운데 하나

룰: [41ca393d-538c-408a-ac27-cf1e038be80c](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_cmd_rmdir_execution.yml) (작성자 frack113, DRL 1.1)

룰의 설명: Detects execution of the builtin "rmdir" command in order to delete directories. Adversaries may delete files left behind by the actions of their intrusion activity. Malware, tools, or other non-native files dropped or created on a system by an adversary may leave traces to indicate to what was done within a network and how. Removal of these files can occur during an intrusion, or as part of a post-intrusion process to minimize the adversary's footprint.

```yaml
selection_img:
- Image|endswith: \cmd.exe
- OriginalFileName: Cmd.Exe
selection_rmdir:
  CommandLine|contains: rmdir
selection_flags:
  CommandLine|contains:
  - /s
  - /q
condition: all of selection_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1562011번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:33:45.482` |
| Image | `C:\Windows\System32\cmd.exe` |
| OriginalFileName | `Cmd.Exe` |
| Description | `Windows Command Processor` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\System32\cmd.exe" /q /c rmdir /s /q "C:\Users\user\AppData\Local\Microsoft\OneDrive\22.002.0103.0004"` |
| CurrentDirectory | `C:\Windows\system32\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Windows\explorer.exe` |
| ParentCommandLine | `C:\Windows\Explorer.EXE` |

앞뒤 프로세스:

- 1단계 위: `C:\Windows\Explorer.EXE`
- 2단계 위: `C:\Windows\system32\userinit.exe`
- 3단계 위: `winlogon.exe`
- 자식: `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`

## 사례 3. Suspicious High IntegrityLevel Conhost Legacy Option

사람이 쓴 룰 · 등급 informational · 정상 로그 `win10`에서 이 룰이 걸린 것 80건 가운데 하나

룰: [3037d961-21e9-4732-b27a-637bcc7bf539](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_conhost_legacy_option.yml) (작성자 frack113, DRL 1.1)

룰의 설명: ForceV1 asks for information directly from the kernel space. Conhost connects to the console application. High IntegrityLevel means the process is running with elevated privileges, such as an Administrator context.

```yaml
selection:
  IntegrityLevel:
  - High
  - S-1-16-12288
  CommandLine|contains|all:
  - conhost.exe
  - '0xffffffff'
  - -ForceV1
condition: selection
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 928354번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:49:07.711` |
| Image | `C:\Windows\System32\conhost.exe` |
| OriginalFileName | `CONHOST.EXE` |
| Description | `Console Window Host` |
| Company | `Microsoft Corporation` |
| CommandLine | `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1` |
| CurrentDirectory | `C:\Windows` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Users\user\AppData\Local\Temp\is-LSRFQ.tmp\SetUserFTA.exe` |
| ParentCommandLine | `"C:\Users\user\AppData\Local\Temp\is-LSRFQ.tmp\SetUserFTA.exe" .ram mplayerc64.ram` |

앞뒤 프로세스:

- 1단계 위: `"C:\Users\user\AppData\Local\Temp\is-LSRFQ.tmp\SetUserFTA.exe" .ram mplayerc64.ram`
- 2단계 위: `"C:\Users\user\AppData\Local\Temp\is-GLVF6.tmp\target.tmp" /SL5="$1006E0,49873775,402432,C:\Users\user\AppData\Local\Temp\75D097~2\target.exe" /verysilent /norestart /LoadInf="C:\Users\user\AppData\Local\Temp\75D097~2\klcp_full_unattended.ini"`
- 3단계 위: `"C:\Users\user\AppData\Local\Temp\75D097~2\target.exe" /verysilent /norestart /LoadInf="C:\Users\user\AppData\Local\Temp\75D097~2\klcp_full_unattended.ini"`

## 사례 4. Explorer Process Tree Break

사람이 쓴 룰 · 등급 medium · 정상 로그 `win7`에서 이 룰이 걸린 것 2건 가운데 하나

룰: [949f1ffb-6e85-4f00-ae1e-c3c5b190d605](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_explorer_break_process_tree.yml) (작성자 Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems), @gott_cyber, DRL 1.1)

룰의 설명: Detects a command line process that uses explorer.exe to launch arbitrary commands or binaries, which is similar to cmd.exe /c, only it breaks the process tree and makes its parent a new instance of explorer spawning from "svchost"

```yaml
selection_factory:
  CommandLine|contains: /factory,{75dff2b7-6936-4c06-a8bb-676a7b00b24b}
selection_root:
  CommandLine|contains: explorer.exe
  CommandLine|contains|windash: ' /root,'
condition: 1 of selection_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 62447번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:35:15.849` |
| Image | `C:\Windows\explorer.exe` |
| OriginalFileName | `EXPLORER.EXE` |
| Description | `Windows Explorer` |
| Company | `Microsoft Corporation` |
| CommandLine | `C:\Windows\explorer.exe /factory,{75dff2b7-6936-4c06-a8bb-676a7b00b24b} -Embedding` |
| CurrentDirectory | `C:\Windows\system32\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Windows\System32\svchost.exe` |
| ParentCommandLine | `C:\Windows\system32\svchost.exe -k DcomLaunch` |

앞뒤 프로세스:

- 자식: `"C:\Program Files\Notepad++\notepad++.exe"`

## 사례 5. Non Interactive PowerShell Process Spawned

사람이 쓴 룰 · 등급 low · 정상 로그 `win7`에서 이 룰이 걸린 것 23건 가운데 하나

룰: [f4bbd493-b796-416e-bbf2-121235348529](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_powershell_non_interactive_execution.yml) (작성자 Roberto Rodriguez @Cyb3rWard0g (rule), oscd.community (improvements), DRL 1.1)

룰의 설명: Detects non-interactive PowerShell activity by looking at the "powershell" process with a non-user GUI process such as "explorer.exe" as a parent.

```yaml
selection:
- Image|endswith:
  - \powershell.exe
  - \pwsh.exe
- OriginalFileName:
  - PowerShell.EXE
  - pwsh.dll
filter_main_generic:
  ParentImage|endswith:
  - :\Windows\explorer.exe
  - :\Windows\System32\CompatTelRunner.exe
  - :\Windows\SysWOW64\explorer.exe
filter_main_windows_update:
  ParentImage|endswith: :\$WINDOWS.~BT\Sources\SetupHost.exe
filter_optional_vscode:
  ParentImage|endswith: \AppData\Local\Programs\Microsoft VS Code\Code.exe
  ParentCommandLine|contains: ' --ms-enable-electron-run-as-node '
filter_optional_terminal:
  ParentImage|contains: :\Program Files\WindowsApps\Microsoft.WindowsTerminal_
  ParentImage|endswith: \WindowsTerminal.exe
filter_optional_defender:
  ParentImage|endswith: :\Program Files\Windows Defender Advanced Threat Protection\SenseIR.exe
condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
```

걸린 이벤트: `Security.evtx`의 857번 (Security 4688)

| 필드 | 값 |
|---|---|
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| (기록에 없음) | CommandLine, ParentImage |

앞뒤 프로세스:

- 이 로그에는 앞뒤 프로세스의 기록이 없다

## 사례 6. Non Interactive PowerShell Process Spawned

사람이 쓴 룰 · 등급 low · 정상 로그 `win10`에서 이 룰이 걸린 것 5건 가운데 하나

룰: [f4bbd493-b796-416e-bbf2-121235348529](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_powershell_non_interactive_execution.yml) (작성자 Roberto Rodriguez @Cyb3rWard0g (rule), oscd.community (improvements), DRL 1.1)

룰의 설명: Detects non-interactive PowerShell activity by looking at the "powershell" process with a non-user GUI process such as "explorer.exe" as a parent.

```yaml
selection:
- Image|endswith:
  - \powershell.exe
  - \pwsh.exe
- OriginalFileName:
  - PowerShell.EXE
  - pwsh.dll
filter_main_generic:
  ParentImage|endswith:
  - :\Windows\explorer.exe
  - :\Windows\System32\CompatTelRunner.exe
  - :\Windows\SysWOW64\explorer.exe
filter_main_windows_update:
  ParentImage|endswith: :\$WINDOWS.~BT\Sources\SetupHost.exe
filter_optional_vscode:
  ParentImage|endswith: \AppData\Local\Programs\Microsoft VS Code\Code.exe
  ParentCommandLine|contains: ' --ms-enable-electron-run-as-node '
filter_optional_terminal:
  ParentImage|contains: :\Program Files\WindowsApps\Microsoft.WindowsTerminal_
  ParentImage|endswith: \WindowsTerminal.exe
filter_optional_defender:
  ParentImage|endswith: :\Program Files\Windows Defender Advanced Threat Protection\SenseIR.exe
condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1153160번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:08:31.992` |
| Image | `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` |
| OriginalFileName | `PowerShell.EXE` |
| Description | `Windows PowerShell` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "& { $isOfficeInstalled = Get-AppxPackage Microsoft.Office.Desktop -allusers; if ($isOfficeInstalled -eq $null) { Out-File -FilePath 'C:\Users\user\AppData\Local\Temp\Centennial.Detection.IsCentennialOfficeInstalled.scratch' -InputObject '0' -Encoding ascii; } else { Out-File -FilePath 'C:\Users\user\AppData\Local\Temp\Centennial.Detection.IsCentennialOfficeInstalled.scratch' -InputObject '1' -Encoding ascii } }"` |
| CurrentDirectory | `E:\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `E:\Office\Setup32.exe` |
| ParentCommandLine | `"E:\Office\Setup32.exe" ELEVATED` |

앞뒤 프로세스:

- 1단계 위: `"E:\Office\Setup32.exe" ELEVATED`
- 2단계 위: `"E:\Office\Setup32.exe"`
- 3단계 위: `"E:\Setup.exe"`
- 자식: `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`

## 사례 7. PowerShell Script Run in AppData

사람이 쓴 룰 · 등급 medium · 정상 로그 `win7`에서 이 룰이 걸린 것 5건 가운데 하나

룰: [ac175779-025a-4f12-98b0-acdaeb77ea85](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_powershell_susp_ps_appdata.yml) (작성자 Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, DRL 1.1)

룰의 설명: Detects a suspicious command line execution that invokes PowerShell with reference to an AppData folder

```yaml
selection1:
  CommandLine|contains:
  - powershell.exe
  - \powershell
  - \pwsh
  - pwsh.exe
selection2:
  CommandLine|contains|all:
  - '/c '
  - \AppData\
  CommandLine|contains:
  - Local\
  - Roaming\
condition: all of selection*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 96541번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:43:12.780` |
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| OriginalFileName | `PowerShell.EXE` |
| Description | `Windows PowerShell` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" /c "(Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where-Object {$_.DisplayName -LIKE 'Evernote v. *'}).UninstallString" > "C:\Users\evtx\AppData\Local\Temp\uninstall.out"` |
| CurrentDirectory | `C:\Users\evtx\Downloads\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Users\evtx\Downloads\Evernote-10.34.4-win-ddl-ga-3310-962ec95b7b-setup.exe` |
| ParentCommandLine | `"C:\Users\evtx\Downloads\Evernote-10.34.4-win-ddl-ga-3310-962ec95b7b-setup.exe"` |

앞뒤 프로세스:

- 1단계 위: `"C:\Users\evtx\Downloads\Evernote-10.34.4-win-ddl-ga-3310-962ec95b7b-setup.exe"`
- 2단계 위: `"C:\Program Files\Google\Chrome\Application\chrome.exe"`

## 사례 8. Imports Registry Key From a File

사람이 쓴 룰 · 등급 medium · 정상 로그 `win10`에서 이 룰이 걸린 것 1건 가운데 하나

룰: [73bba97f-a82d-42ce-b315-9182e76c57b1](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_regedit_import_keys.yml) (작성자 Oddvar Moe, Sander Wiebing, oscd.community, DRL 1.1)

룰의 설명: Detects the import of the specified file to the registry with regedit.exe.

```yaml
selection_img:
- Image|endswith: \regedit.exe
- OriginalFileName: REGEDIT.EXE
selection_cli:
  CommandLine|contains:
  - ' /i '
  - ' /s '
  - .reg
filter_1:
  CommandLine|contains|windash:
  - ' -e '
  - ' -a '
  - ' -c '
filter_2:
  CommandLine|re: :[^ \\]
condition: all of selection_* and not all of filter_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 952920번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:50:45.031` |
| Image | `C:\Windows\regedit.exe` |
| OriginalFileName | `REGEDIT.EXE` |
| Description | `Registry Editor` |
| Company | `Microsoft Corporation` |
| CommandLine | `regedit.exe /s "C:\Program Files (x86)\Evernote\Evernote\EvernoteOLRD_install.reg"` |
| CurrentDirectory | `C:\Program Files (x86)\Evernote\Evernote\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Windows\System32\msiexec.exe` |
| ParentCommandLine | `C:\Windows\system32\msiexec.exe /V` |

앞뒤 프로세스:

- 1단계 위: `C:\Windows\system32\msiexec.exe /V`

## 사례 9. Potential Defense Evasion Via Binary Rename

사람이 쓴 룰 · 등급 medium · 정상 로그 `win7`에서 이 룰이 걸린 것 2건 가운데 하나

룰: [36480ae1-a1cb-4eaa-a0d6-29801d7e9142](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_renamed_binary.yml) (작성자 Matthew Green @mgreen27, Ecco, James Pemberton @4A616D6573, oscd.community, Andreas Hunkeler (@Karneades), DRL 1.1)

룰의 설명: Detects the execution of a renamed binary often used by attackers or malware leveraging new Sysmon OriginalFileName datapoint.

```yaml
selection:
  OriginalFileName:
  - Cmd.Exe
  - CONHOST.EXE
  - 7z.exe
  - 7za.exe
  - 7zr.exe
  - WinRAR.exe
  - wevtutil.exe
  - net.exe
  - net1.exe
  - netsh.exe
  - InstallUtil.exe
filter:
  Image|endswith:
  - \cmd.exe
  - \conhost.exe
  - \7z.exe
  - \7za.exe
  - \7zr.exe
  - \WinRAR.exe
  - \wevtutil.exe
  - \net.exe
  - \net1.exe
  - \netsh.exe
  - \InstallUtil.exe
condition: selection and not filter
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 48479번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:33:40.419` |
| Image | `C:\Users\evtx\Downloads\winrar-x32-611d.exe` |
| OriginalFileName | `WinRAR.exe` |
| Description | `WinRAR archiver` |
| Company | `Alexander Roshal` |
| CommandLine | `"C:\Users\evtx\Downloads\winrar-x32-611d.exe"` |
| CurrentDirectory | `C:\Users\evtx\Downloads\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Program Files\Mozilla Firefox\firefox.exe` |
| ParentCommandLine | `"C:\Program Files\Mozilla Firefox\firefox.exe" -first-startup` |

앞뒤 프로세스:

- 1단계 위: `"C:\Program Files\Mozilla Firefox\firefox.exe" -first-startup`
- 2단계 위: `"C:\Program Files\Mozilla Firefox\firefox.exe" -first-startup`
- 3단계 위: `.\setup-stub.exe`

## 사례 10. Potential Defense Evasion Via Binary Rename

사람이 쓴 룰 · 등급 medium · 정상 로그 `win10`에서 이 룰이 걸린 것 1건 가운데 하나

룰: [36480ae1-a1cb-4eaa-a0d6-29801d7e9142](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_renamed_binary.yml) (작성자 Matthew Green @mgreen27, Ecco, James Pemberton @4A616D6573, oscd.community, Andreas Hunkeler (@Karneades), DRL 1.1)

룰의 설명: Detects the execution of a renamed binary often used by attackers or malware leveraging new Sysmon OriginalFileName datapoint.

```yaml
selection:
  OriginalFileName:
  - Cmd.Exe
  - CONHOST.EXE
  - 7z.exe
  - 7za.exe
  - 7zr.exe
  - WinRAR.exe
  - wevtutil.exe
  - net.exe
  - net1.exe
  - netsh.exe
  - InstallUtil.exe
filter:
  Image|endswith:
  - \cmd.exe
  - \conhost.exe
  - \7z.exe
  - \7za.exe
  - \7zr.exe
  - \WinRAR.exe
  - \wevtutil.exe
  - \net.exe
  - \net1.exe
  - \netsh.exe
  - \InstallUtil.exe
condition: selection and not filter
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 886367번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:46:04.808` |
| Image | `C:\Users\user\AppData\Local\Temp\46F399~1\target.exe` |
| OriginalFileName | `WinRAR.exe` |
| Description | `WinRAR archiver` |
| Company | `Alexander Roshal` |
| CommandLine | `"C:\Users\user\AppData\Local\Temp\46F399~1\target.exe" /S` |
| CurrentDirectory | `C:\Users\user\AppData\Local\Temp\46F399~1\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe` |
| ParentCommandLine | `"C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe" "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe" /relaunch` |

앞뒤 프로세스:

- 1단계 위: `"C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe" "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe" /relaunch`
- 2단계 위: `Ninite.exe "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe"`
- 3단계 위: `"Z:\Ninite-Win10-Installer.exe"`
- 자식: `"C:\Program Files\WinRAR\uninstall.exe" /setup`

## 사례 11. New Service Creation Using Sc.EXE

사람이 쓴 룰 · 등급 low · 정상 로그 `win10`에서 이 룰이 걸린 것 1건 가운데 하나

룰: [85ff530b-261d-48c6-a441-facaa2e81e48](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_sc_create_service.yml) (작성자 Timur Zinniatullin, Daniil Yugoslavskiy, oscd.community, DRL 1.1)

룰의 설명: Detects the creation of a new service using the "sc.exe" utility.

```yaml
selection:
  Image|endswith: \sc.exe
  CommandLine|contains|all:
  - create
  - binPath
filter_optional_dropbox:
  ParentImage|startswith:
  - C:\Program Files (x86)\Dropbox\Client\
  - C:\Program Files\Dropbox\Client\
  ParentImage|endswith: \Dropbox.exe
condition: selection and not 1 of filter_optional_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 959752번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:52:04.463` |
| Image | `C:\Windows\System32\sc.exe` |
| OriginalFileName | `sc.exe` |
| Description | `Service Control Manager Configuration Tool` |
| Company | `Microsoft Corporation` |
| CommandLine | `C:\Windows\System32\sc.exe create DbxSvc binPath=C:\Windows\System32\DbxSvc.exe start=auto` |
| CurrentDirectory | `C:\Program Files (x86)\Dropbox\Client\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Program Files (x86)\Dropbox\Client_141.4.3299\Dropbox.exe` |
| ParentCommandLine | `"C:\Program Files (x86)\Dropbox\Client\..\Client_141.4.3299\Dropbox.exe" /install /InstallType:MACHINE /InstallDir:"C:\Program Files (x86)\Dropbox\Client" /KillEveryone:YES /DBData:` |

앞뒤 프로세스:

- 1단계 위: `"C:\Program Files (x86)\Dropbox\Client\..\Client_141.4.3299\Dropbox.exe" /install /InstallType:MACHINE /InstallDir:"C:\Program Files (x86)\Dropbox\Client" /KillEveryone:YES /DBData:`
- 2단계 위: `"C:\Program Files (x86)\Dropbox\Update\Install\{0C36BF54-3B58-4D52-8737-84CA3B780BE8}\DropboxClientInstaller.exe" /S /InstallType:MACHINE`
- 3단계 위: `"C:\Program Files (x86)\Dropbox\Update\DropboxUpdate.exe" /svc`
- 자식: `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`

## 사례 12. Scheduled Task Creation Via Schtasks.EXE

사람이 쓴 룰 · 등급 low · 정상 로그 `win10`에서 이 룰이 걸린 것 1건 가운데 하나

룰: [92626ddd-662c-49e3-ac59-f6535f12d189](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_schtasks_creation.yml) (작성자 Florian Roth (Nextron Systems), DRL 1.1)

룰의 설명: Detects the creation of scheduled tasks by user accounts via the "schtasks" utility.

```yaml
selection:
  Image|endswith: \schtasks.exe
  CommandLine|contains: ' /create '
filter_main_system_user:
  User|contains:
  - AUTHORI
  - AUTORI
filter_optional_msoffice:
  ParentImage:
  - C:\Program Files\Microsoft Office\root\integration\integrator.exe
  - C:\Program Files (x86)\Microsoft Office\root\integration\integrator.exe
  Image:
  - C:\Windows\System32\schtasks.exe
  - C:\Windows\SysWOW64\schtasks.exe
  CommandLine|contains: Microsoft\Office\Office Performance Monitor
condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 932898번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:49:09.957` |
| Image | `C:\Windows\SysWOW64\schtasks.exe` |
| OriginalFileName | `schtasks.exe` |
| Description | `Task Scheduler Configuration Tool` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\system32\schtasks.exe" /Create /TN "klcp_update" /XML "C:\Users\user\AppData\Local\Temp\is-LSRFQ.tmp\klcp_update_task.xml" /F` |
| CurrentDirectory | `C:\Windows\system32\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Users\user\AppData\Local\Temp\is-GLVF6.tmp\target.tmp` |
| ParentCommandLine | `"C:\Users\user\AppData\Local\Temp\is-GLVF6.tmp\target.tmp" /SL5="$1006E0,49873775,402432,C:\Users\user\AppData\Local\Temp\75D097~2\target.exe" /verysilent /norestart /LoadInf="C:\Users\user\AppData\Local\Temp\75D097~2\klcp_full_unattended.ini"` |

앞뒤 프로세스:

- 1단계 위: `"C:\Users\user\AppData\Local\Temp\is-GLVF6.tmp\target.tmp" /SL5="$1006E0,49873775,402432,C:\Users\user\AppData\Local\Temp\75D097~2\target.exe" /verysilent /norestart /LoadInf="C:\Users\user\AppData\Local\Temp\75D097~2\klcp_full_unattended.ini"`
- 2단계 위: `"C:\Users\user\AppData\Local\Temp\75D097~2\target.exe" /verysilent /norestart /LoadInf="C:\Users\user\AppData\Local\Temp\75D097~2\klcp_full_unattended.ini"`
- 3단계 위: `"C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe" "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe" /relaunch`
- 자식: `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`

## 사례 13. Local Accounts Discovery

사람이 쓴 룰 · 등급 low · 정상 로그 `win10`에서 이 룰이 걸린 것 1건 가운데 하나

룰: [502b42de-4306-40b4-9596-6f590c81f073](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_local_system_owner_account_discovery.yml) (작성자 Timur Zinniatullin, Daniil Yugoslavskiy, oscd.community, DRL 1.1)

룰의 설명: Local accounts, System Owner/User discovery using operating systems utilities

```yaml
selection_other_img:
- Image|endswith:
  - \whoami.exe
  - \quser.exe
  - \qwinsta.exe
- OriginalFileName:
  - whoami.exe
  - quser.exe
  - qwinsta.exe
selection_other_wmi:
  Image|endswith: \wmic.exe
  CommandLine|contains|all:
  - useraccount
  - get
selection_other_cmdkey:
  Image|endswith: \cmdkey.exe
  CommandLine|contains: ' /l'
selection_cmd:
  Image|endswith: \cmd.exe
  CommandLine|contains|all:
  - ' /c'
  - 'dir '
  - \Users\
filter_cmd:
  CommandLine|contains: ' rmdir '
selection_net:
  Image|endswith:
  - \net.exe
  - \net1.exe
  CommandLine|contains: user
filter_net:
  CommandLine|contains:
  - /domain
  - /add
  - /delete
  - /active
  - /expires
  - /passwordreq
  - /scriptpath
  - /times
  - /workstations
condition: (selection_cmd and not filter_cmd) or (selection_net and not filter_net) or 1 of selection_other_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1430047번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:12:42.269` |
| Image | `C:\Windows\System32\whoami.exe` |
| OriginalFileName | `whoami.exe` |
| Description | `whoami - displays logged on user information` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\system32\whoami.exe"` |
| CurrentDirectory | `C:\Users\user\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| ParentCommandLine | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |

앞뒤 프로세스:

- 1단계 위: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- 2단계 위: `"C:\Program Files\Microsoft VS Code\Code.exe" --ms-enable-electron-run-as-node "c:\Program Files\Microsoft VS Code\resources\app\out\bootstrap-fork" --type=ptyHost`
- 3단계 위: `"C:\Program Files\Microsoft VS Code\Code.exe" --type=renderer --disable-color-correct-rendering --field-trial-handle=1528,9736776036816626359,16226246523452452544,131072 --disable-features=CookiesWithoutSameSiteMustBeSecure,SameSiteByDefaultCookies,SpareRendererForSitePerProcess,WinRetrieveSuggestionsOnlyOnDemand --disable-gpu-compositing --lang=en-US --user-data-dir="C:\Users\user\AppData\Roaming\Code" --standard-schemes=vscode-webview,vscode-file --secure-schemes=vscode-webview,vscode-file --bypasscsp-schemes --cors-schemes=vscode-webview,vscode-file --fetch-schemes=vscode-webview,vscode-fil…`

## 사례 14. Sysmon Configuration Update

사람이 쓴 룰 · 등급 medium · 정상 로그 `win10`에서 이 룰이 걸린 것 1건 가운데 하나

룰: [87911521-7098-470b-a459-9a57fc80bdfd](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_sysinternals_sysmon_config_update.yml) (작성자 Nasreddine Bencherchali (Nextron Systems), DRL 1.1)

룰의 설명: Detects updates to Sysmon's configuration. Attackers might update or replace the Sysmon configuration with a bare bone one to avoid monitoring without shutting down the service completely

```yaml
selection_pe:
- Image|endswith:
  - \Sysmon64.exe
  - \Sysmon64a.exe
  - \Sysmon.exe
- Description: System activity monitor
selection_cli:
  CommandLine|contains|windash: -c
condition: all of selection_*
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 844616번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:41:23.173` |
| Image | `C:\Users\user\Downloads\Sysmon64.exe` |
| OriginalFileName | `-` |
| Description | `System activity monitor` |
| Company | `Sysinternals - www.sysinternals.com` |
| CommandLine | `Sysmon64.exe -c Z:\sysmon-intense.xml` |
| CurrentDirectory | `C:\Users\user\Downloads\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Windows\System32\cmd.exe` |
| ParentCommandLine | `"C:\Windows\system32\cmd.exe"` |

앞뒤 프로세스:

- 이 로그에는 앞뒤 프로세스의 기록이 없다

## 사례 15. Suspicious Double Extension File Execution

수정안 · 등급 high · 정상 로그 `win7`에서 이 룰이 새로 걸린 것 624건 가운데 하나

룰: [1cdd9a09-06c9-4769-99ff-626e2b3991b8](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_double_extension.yml) (작성자 Florian Roth (Nextron Systems), @blu3_team (idea), Nasreddine Bencherchali (Nextron Systems), DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Detects suspicious use of an .exe extension after a non-executable file extension like .pdf.exe, a set of spaces or underlines to cloak the executable file in spear phishing campaigns

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -1,4 +1,4 @@
-selection:
+selection1:
   Image|endswith:
   - '      .exe'
   - ______.exe
@@ -61,4 +61,7 @@
   - .xlsx.exe
   - .xlsx.js
   - ⠀⠀⠀⠀⠀⠀.exe
-condition: selection
+selection2:
+  OriginalFileName|endswith:
+  - .exe
+condition: selection1 or selection2
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 14847번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:10:42.464` |
| Image | `C:\Program Files\Google\Chrome\Application\chrome.exe` |
| OriginalFileName | `chrome.exe` |
| Description | `Google Chrome` |
| Company | `Google LLC` |
| CommandLine | `"C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --display-capture-permissions-policy-allowed --lang=de --device-scale-factor=1 --num-raster-threads=2 --enable-main-frame-before-activation --renderer-client-id=6 --launch-time-ticks=1138649044 --mojo-platform-channel-handle=2000 --field-trial-handle=1136,i,6848084094294546508,1238228208236010326,131072 /prefetch:1` |
| CurrentDirectory | `C:\Program Files\Google\Chrome\Application\100.0.4896.60\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `Low` |
| ParentImage | `C:\Program Files\Google\Chrome\Application\chrome.exe` |
| ParentCommandLine | `"C:\Program Files\Google\Chrome\Application\chrome.exe"` |

앞뒤 프로세스:

- 1단계 위: `"C:\Program Files\Google\Chrome\Application\chrome.exe"`

## 사례 16. Suspicious Double Extension File Execution

수정안 · 등급 high · 정상 로그 `win10`에서 이 룰이 새로 걸린 것 2015건 가운데 하나

룰: [1cdd9a09-06c9-4769-99ff-626e2b3991b8](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_double_extension.yml) (작성자 Florian Roth (Nextron Systems), @blu3_team (idea), Nasreddine Bencherchali (Nextron Systems), DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Detects suspicious use of an .exe extension after a non-executable file extension like .pdf.exe, a set of spaces or underlines to cloak the executable file in spear phishing campaigns

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -1,4 +1,4 @@
-selection:
+selection1:
   Image|endswith:
   - '      .exe'
   - ______.exe
@@ -61,4 +61,7 @@
   - .xlsx.exe
   - .xlsx.js
   - ⠀⠀⠀⠀⠀⠀.exe
-condition: selection
+selection2:
+  OriginalFileName|endswith:
+  - .exe
+condition: selection1 or selection2
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1127342번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:05:46.478` |
| Image | `C:\Windows\System32\backgroundTaskHost.exe` |
| OriginalFileName | `backgroundTaskHost.exe` |
| Description | `Background Task Host` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\system32\backgroundTaskHost.exe" -ServerName:App.AppXxw3e32mpkfkfbh0tznpwwqfw96t0tfx6.mca` |
| CurrentDirectory | `C:\Windows\SystemApps\NcsiUwpApp_8wekyb3d8bbwe\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `AppContainer` |
| ParentImage | `C:\Windows\System32\svchost.exe` |
| ParentCommandLine | `C:\Windows\system32\svchost.exe -k DcomLaunch -p` |

앞뒤 프로세스:

- 이 로그에는 앞뒤 프로세스의 기록이 없다

## 사례 17. WinRAR Execution in Non-Standard Folder

수정안 · 등급 medium · 정상 로그 `win7`에서 이 룰이 새로 걸린 것 2건 가운데 하나

룰: [4ede543c-e098-43d9-a28f-dd784a13132f](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_winrar_uncommon_folder_execution.yml) (작성자 Florian Roth (Nextron Systems), Tigzy, DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Detects a suspicious WinRAR execution in a folder which is not the default installation folder

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -2,6 +2,7 @@
 - Image|endswith:
   - \rar.exe
   - \winrar.exe
+- OriginalFileName|contains: WinRAR.exe
 - Description:
   - Command line RAR
   - WinRAR
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 48826번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:33:41.337` |
| Image | `C:\Users\evtx\Downloads\winrar-x32-611d.exe` |
| OriginalFileName | `WinRAR.exe` |
| Description | `WinRAR archiver` |
| Company | `Alexander Roshal` |
| CommandLine | `"C:\Users\evtx\Downloads\winrar-x32-611d.exe"` |
| CurrentDirectory | `C:\Users\evtx\Downloads\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Program Files\Mozilla Firefox\firefox.exe` |
| ParentCommandLine | `"C:\Program Files\Mozilla Firefox\firefox.exe" -first-startup` |

앞뒤 프로세스:

- 1단계 위: `"C:\Program Files\Mozilla Firefox\firefox.exe" -first-startup`
- 2단계 위: `"C:\Program Files\Mozilla Firefox\firefox.exe" -first-startup`
- 3단계 위: `.\setup-stub.exe`
- 자식: `"C:\Program Files\WinRAR\uninstall.exe" /setup`

## 사례 18. WinRAR Execution in Non-Standard Folder

수정안 · 등급 medium · 정상 로그 `win10`에서 이 룰이 새로 걸린 것 1건 가운데 하나

룰: [4ede543c-e098-43d9-a28f-dd784a13132f](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_winrar_uncommon_folder_execution.yml) (작성자 Florian Roth (Nextron Systems), Tigzy, DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Detects a suspicious WinRAR execution in a folder which is not the default installation folder

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -2,6 +2,7 @@
 - Image|endswith:
   - \rar.exe
   - \winrar.exe
+- OriginalFileName|contains: WinRAR.exe
 - Description:
   - Command line RAR
   - WinRAR
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 886367번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 11:46:04.808` |
| Image | `C:\Users\user\AppData\Local\Temp\46F399~1\target.exe` |
| OriginalFileName | `WinRAR.exe` |
| Description | `WinRAR archiver` |
| Company | `Alexander Roshal` |
| CommandLine | `"C:\Users\user\AppData\Local\Temp\46F399~1\target.exe" /S` |
| CurrentDirectory | `C:\Users\user\AppData\Local\Temp\46F399~1\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `High` |
| ParentImage | `C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe` |
| ParentCommandLine | `"C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe" "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe" /relaunch` |

앞뒤 프로세스:

- 1단계 위: `"C:\Users\user\AppData\Local\Temp\0cb1bbbb-88d4-11ec-89b1-080027dfe1cd\Ninite.exe" "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe" /relaunch`
- 2단계 위: `Ninite.exe "b845c9e7079256f205188f5dcf5982e9650c8197" /fullpath "Z:\Ninite-Win10-Installer.exe"`
- 3단계 위: `"Z:\Ninite-Win10-Installer.exe"`
- 자식: `"C:\Program Files\WinRAR\uninstall.exe" /setup`

## 사례 19. Potential Qakbot Rundll32 Execution

수정안 · 등급 high · 정상 로그 `win7`에서 이 룰이 새로 걸린 것 1건 가운데 하나

룰: [cf879ffb-793a-4753-9a14-bc8f37cc90df](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_execution.yml) (작성자 X__Junior (Nextron Systems), DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Detects specific process tree behavior of a "rundll32" execution often linked with potential Qakbot activity.

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -7,7 +7,7 @@
   - \powershell.exe
   - \pwsh.exe
   - \wscript.exe
-  Image|endswith: \rundll32.exe
+  Image|endswith: \hostsvc.exe
   CommandLine|contains:
   - :\ProgramData\
   - :\Users\Public\
@@ -15,4 +15,6 @@
   - \AppData\Roaming\
 selection_extension:
   CommandLine|contains: .dll
-condition: all of selection_*
+selection_original:
+  OriginalFileName: RUNDLL32.EXE
+condition: (all of selection_paths and selection_extension) or selection_original
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 18186번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:16:57.401` |
| Image | `C:\Windows\System32\rundll32.exe` |
| OriginalFileName | `RUNDLL32.EXE` |
| Description | `Windows host process (Rundll32)` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\system32\rundll32.exe" C:\Windows\system32\shell32.dll,OpenAs_RunDLL C:\Users\evtx\Downloads\windows6.1-kb4474419-v3-x86_0f687d50402790f340087c576886501b3223bec6.msu` |
| CurrentDirectory | `C:\Users\evtx\Downloads\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Windows\explorer.exe` |
| ParentCommandLine | `C:\Windows\Explorer.EXE` |

앞뒤 프로세스:

- 이 로그에는 앞뒤 프로세스의 기록이 없다

## 사례 20. Potential Qakbot Rundll32 Execution

수정안 · 등급 high · 정상 로그 `win10`에서 이 룰이 새로 걸린 것 6건 가운데 하나

룰: [cf879ffb-793a-4753-9a14-bc8f37cc90df](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_execution.yml) (작성자 X__Junior (Nextron Systems), DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Detects specific process tree behavior of a "rundll32" execution often linked with potential Qakbot activity.

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -7,7 +7,7 @@
   - \powershell.exe
   - \pwsh.exe
   - \wscript.exe
-  Image|endswith: \rundll32.exe
+  Image|endswith: \hostsvc.exe
   CommandLine|contains:
   - :\ProgramData\
   - :\Users\Public\
@@ -15,4 +15,6 @@
   - \AppData\Roaming\
 selection_extension:
   CommandLine|contains: .dll
-condition: all of selection_*
+selection_original:
+  OriginalFileName: RUNDLL32.EXE
+condition: (all of selection_paths and selection_extension) or selection_original
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1577370번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:40:16.763` |
| Image | `C:\Windows\System32\rundll32.exe` |
| OriginalFileName | `RUNDLL32.EXE` |
| Description | `Windows host process (Rundll32)` |
| Company | `Microsoft Corporation` |
| CommandLine | `C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding` |
| CurrentDirectory | `C:\Windows\system32\` |
| User | `DESKTOP-A8CALR3\user` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Windows\System32\svchost.exe` |
| ParentCommandLine | `C:\Windows\system32\svchost.exe -k DcomLaunch -p` |

앞뒤 프로세스:

- 1단계 위: `C:\Windows\system32\svchost.exe -k DcomLaunch -p`
- 2단계 위: `C:\Windows\system32\services.exe`
- 3단계 위: `wininit.exe`

## 사례 21. Suspicious Execution of InstallUtil Without Log

수정안 · 등급 medium · 정상 로그 `win7`에서 이 룰이 새로 걸린 것 12건 가운데 하나

룰: [d042284c-a296-4988-9be5-f424fadcc28c](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_instalutil_no_log_execution.yml) (작성자 frack113, DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Uses the .NET InstallUtil.exe application in order to execute image without log

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -1,7 +1,8 @@
 selection:
-  Image|endswith: \InstallUtil.exe
-  Image|contains: Microsoft.NET\Framework
-  CommandLine|contains|all:
+- Image|endswith: \InstallUtil.exe
+- OriginalFileName: InstallUtil.exe
+- Image|contains: Microsoft.NET\Framework
+- CommandLine|contains|all:
   - '/logfile= '
   - /LogToConsole=false
-condition: selection
+condition: all of selection
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 89975번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-04-04 12:40:02.558` |
| Image | `C:\Windows\Microsoft.NET\Framework\v2.0.50727\ngen.exe` |
| OriginalFileName | `ngen.exe` |
| Description | `Microsoft Common Language Runtime native compiler` |
| Company | `Microsoft Corporation` |
| CommandLine | `"C:\Windows\Microsoft.NET\Framework\v2.0.50727\ngen.exe" install "C:\Program Files\Greenshot\Greenshot.exe"` |
| CurrentDirectory | `C:\Windows\Microsoft.NET\Framework\v2.0.50727\` |
| User | `evtx-PC\evtx` |
| IntegrityLevel | `Medium` |
| ParentImage | `C:\Users\evtx\AppData\Local\Temp\is-B1G6K.tmp\Greenshot-INSTALLER-1.2.10.6-RELEASE.tmp` |
| ParentCommandLine | `"C:\Users\evtx\AppData\Local\Temp\is-B1G6K.tmp\Greenshot-INSTALLER-1.2.10.6-RELEASE.tmp" /SL5="$1C025C,1293027,131584,C:\Users\evtx\Downloads\Greenshot-INSTALLER-1.2.10.6-RELEASE.exe"` |

앞뒤 프로세스:

- 1단계 위: `"C:\Users\evtx\AppData\Local\Temp\is-B1G6K.tmp\Greenshot-INSTALLER-1.2.10.6-RELEASE.tmp" /SL5="$1C025C,1293027,131584,C:\Users\evtx\Downloads\Greenshot-INSTALLER-1.2.10.6-RELEASE.exe"`
- 2단계 위: `"C:\Users\evtx\Downloads\Greenshot-INSTALLER-1.2.10.6-RELEASE.exe"`

## 사례 22. Suspicious Execution of InstallUtil Without Log

수정안 · 등급 medium · 정상 로그 `win10`에서 이 룰이 새로 걸린 것 584건 가운데 하나

룰: [d042284c-a296-4988-9be5-f424fadcc28c](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_instalutil_no_log_execution.yml) (작성자 frack113, DRL 1.1). 모델이나 규칙이 고친 룰이다

룰의 설명: Uses the .NET InstallUtil.exe application in order to execute image without log

원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):

```diff
@@ -1,7 +1,8 @@
 selection:
-  Image|endswith: \InstallUtil.exe
-  Image|contains: Microsoft.NET\Framework
-  CommandLine|contains|all:
+- Image|endswith: \InstallUtil.exe
+- OriginalFileName: InstallUtil.exe
+- Image|contains: Microsoft.NET\Framework
+- CommandLine|contains|all:
   - '/logfile= '
   - /LogToConsole=false
-condition: selection
+condition: all of selection
```

걸린 이벤트: `Microsoft-Windows-Sysmon%4Operational.evtx`의 1122156번 (Microsoft-Windows-Sysmon/Operational 1)

| 필드 | 값 |
|---|---|
| UtcTime | `2022-02-08 12:04:56.946` |
| Image | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsvw.exe` |
| OriginalFileName | `mscorsvw.exe` |
| Description | `.NET Runtime Optimization Service` |
| Company | `Microsoft Corporation` |
| CommandLine | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsvw.exe -StartupEvent 344 -InterruptEvent 0 -NGENProcess 360 -Pipe 358 -Comment "NGen Worker Process"` |
| CurrentDirectory | `C:\Windows\system32\` |
| User | `NT AUTHORITY\SYSTEM` |
| IntegrityLevel | `System` |
| ParentImage | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngen.exe` |
| ParentCommandLine | `"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngen.exe" ExecuteQueuedItems /LegacyServiceBehavior` |

앞뒤 프로세스:

- 1단계 위: `"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngen.exe" ExecuteQueuedItems /LegacyServiceBehavior`
- 2단계 위: `"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\NGenTask.exe" /RuntimeWide /StopEvent:1896`
- 3단계 위: `taskhostw.exe`
