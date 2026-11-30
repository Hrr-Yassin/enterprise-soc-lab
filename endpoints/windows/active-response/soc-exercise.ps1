# Export selected records from monitored Windows channels to the private agent ledger.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$Root = 'C:\ProgramData\SocLab'
$Ledger = Join-Path $Root 'logs\exercise.jsonl'

function Write-Ledger([hashtable]$Record) {
    $line = ConvertTo-Json -InputObject @{ soc_exercise = $Record } -Compress -Depth 6
    [IO.File]::AppendAllText($Ledger, $line + "`n", [Text.UTF8Encoding]::new($false))
}

$CaptureChannels = @('Security', 'System', 'Directory Service', 'Microsoft-Windows-NTLM/Operational',
    'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-Windows Defender/Operational', 'Windows PowerShell')

function Export-Capture([string]$Run, [string[]]$Items) {
    # Replay corpus capture: the original event XML and rendered message for selected records.
    foreach ($item in $Items) {
        $channel, $record = $item -split '#', 2
        # Only channels the SOC already collects, and only numeric record IDs.
        if ($channel -notin $CaptureChannels -or $record -notmatch '^\d{1,12}$') { continue }
        $event = Get-WinEvent -LogName $channel -FilterXPath "*[System[EventRecordID=$record]]" -MaxEvents 1 `
            -ErrorAction SilentlyContinue
        if (-not $event) { continue }
        $message = try { $event.FormatDescription() } catch { $null }
        Write-Ledger @{ run = $Run; phase = 'capture'; scenario = 'CAPTURE'; host = $env:COMPUTERNAME; status = 'ok'
            started = [DateTime]::UtcNow.ToString('o'); finished = [DateTime]::UtcNow.ToString('o')
            details = @{ channel = $channel; record = $record
                xml_b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($event.ToXml()))
                message_b64 = if ($message) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($message)) } else { '' } } }
    }
}

$message = [Console]::In.ReadLine() | ConvertFrom-Json
$arguments = @($message.parameters.extra_args)
if ($arguments.Count -lt 3 -or $arguments[1] -ne 'capture') {
    throw 'Expected a run ID and a capture request with at least one record'
}
$runId = [string]$arguments[0]
if ($runId -notmatch '^[0-9a-f]{8}$') { throw 'Invalid run identifier' }
$records = @($arguments[2..($arguments.Count - 1)] | ForEach-Object { [string]$_ })
Export-Capture $runId $records
