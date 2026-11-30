@ECHO OFF
REM Enterprise SOC read-only event export launcher. Wazuh passes the request as JSON on stdin.
REM The Wazuh agent is 32-bit; Sysnative starts native 64-bit PowerShell.
SET "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
IF EXIST "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" SET "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
REM Prefer the copy distributed by the manager through the agent group's shared folder.
SET "SCRIPT=%~dp0soc-exercise.ps1"
IF EXIST "%~dp0..\..\shared\soc-exercise.ps1" SET "SCRIPT=%~dp0..\..\shared\soc-exercise.ps1"
"%PS%" -NoLogo -NoProfile -NonInteractive -File "%SCRIPT%"
