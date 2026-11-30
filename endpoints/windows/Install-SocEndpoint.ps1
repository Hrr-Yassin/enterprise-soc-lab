#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Integrate an existing lab Windows host with the Enterprise SOC: Sysmon, Wazuh agent,
  additive audit policy, PowerShell script block logging and the allowlisted exercise action.
.DESCRIPTION
  Idempotent. Verifies the Authenticode publisher of every binary before use. Audit policy
  changes only enable subcategories; nothing is disabled. The Wazuh agent keeps automatic
  enrollment disabled and uses a key issued through the manager's private API.
#>
param(
    [Parameter(Mandatory)][string]$MediaPath,
    [Parameter(Mandatory)][ValidateSet('DomainController', 'Workstation')][string]$Role,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]+$')][string]$ManagerAddress,
    [string]$ClientKeyFile
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Agent = 'C:\Program Files (x86)\ossec-agent'
$Root = 'C:\ProgramData\SocLab'
$summary = [ordered]@{ host = $env:COMPUTERNAME; role = $Role; started = [DateTime]::UtcNow.ToString('o') }

function Invoke-Native([string]$FilePath, [string[]]$Arguments) {
    # Windows PowerShell 5.1 turns native stderr into terminating errors under remoting. Judge by exit code.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $output = @(& $FilePath @Arguments 2>&1 | ForEach-Object { "$_" }) }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $FilePath) exited ${LASTEXITCODE}: $($output -join ' ')" }
    $output
}

function Assert-Publisher([string]$Path, [string]$Publisher) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $subject = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '' }
    if ($signature.Status -ne 'Valid' -or $subject -notmatch [regex]::Escape($Publisher)) {
        throw "Untrusted signature on $(Split-Path -Leaf $Path): $($signature.Status) $subject"
    }
    @{ status = [string]$signature.Status; subject = $subject;
       sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
}

function New-PrivateDirectory([string]$Path) {
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

# 1. Verify the media before anything is installed.
$msi = Join-Path $MediaPath 'wazuh-agent-4.14.10-1.msi'
$sysmon = Join-Path $MediaPath 'Sysmon64.exe'
$summary.signatures = @{
    wazuh_agent = Assert-Publisher $msi 'Wazuh, Inc'
    sysmon = Assert-Publisher $sysmon 'Microsoft Corporation'
}

# 2. Private lab directories. Approved-path controls use Program Files.
foreach ($path in $Root, "$Root\logs", "$Root\watched", "$Root\media") { New-PrivateDirectory $path }
New-Item -ItemType Directory -Force -Path 'C:\Program Files\SocLab' | Out-Null
if (-not (Test-Path "$Root\watched\inventory.txt")) {
    Set-Content -LiteralPath "$Root\watched\inventory.txt" -Value 'baseline' -Encoding ascii
}
Copy-Item -LiteralPath (Join-Path $MediaPath 'sysmon.xml') -Destination "$Root\sysmon.xml" -Force

# 3. Sysmon: install, or apply the reviewed configuration to an existing install.
$sysmonService = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if ($sysmonService) {
    Invoke-Native $sysmon @('-c', "$Root\sysmon.xml") | Out-Null
} else {
    Invoke-Native $sysmon @('-accepteula', '-i', "$Root\sysmon.xml") | Out-Null
}
$summary.sysmon = (Get-Item -LiteralPath "$env:SystemRoot\Sysmon64.exe").VersionInfo.FileVersion

# 4. Additive audit policy (subcategory GUIDs are locale independent).
$audit = [ordered]@{
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'Logon', $true
    '{0CCE921B-69AE-11D9-BED3-505054503030}' = 'Special Logon', $false
    '{0CCE9217-69AE-11D9-BED3-505054503030}' = 'Account Lockout', $false
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = 'Credential Validation', $true
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'User Account Management', $true
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'Security Group Management', $true
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'Other Object Access Events', $true
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = 'Security System Extension', $false
    '{0CCE922F-69AE-11D9-BED3-505054503030}' = 'Audit Policy Change', $false
    '{0CCE9230-69AE-11D9-BED3-505054503030}' = 'Authentication Policy Change', $false
}
if ($Role -eq 'DomainController') {
    $audit['{0CCE9242-69AE-11D9-BED3-505054503030}'] = 'Kerberos Authentication Service', $true
    $audit['{0CCE9240-69AE-11D9-BED3-505054503030}'] = 'Kerberos Service Ticket Operations', $true
    $audit['{0CCE923C-69AE-11D9-BED3-505054503030}'] = 'Directory Service Changes', $false
    $audit['{0CCE9236-69AE-11D9-BED3-505054503030}'] = 'Computer Account Management', $false
} else {
    # Workstations need subcategory settings to take precedence over legacy categories.
    New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy `
        -Value 1 -PropertyType DWord -Force | Out-Null
}
$summary.audit = foreach ($guid in $audit.Keys) {
    $name, $failure = $audit[$guid]
    $arguments = @('/set', "/subcategory:$guid", '/success:enable')
    if ($failure) { $arguments += '/failure:enable' }
    Invoke-Native 'auditpol.exe' $arguments | Out-Null
    "$name=success$(if ($failure) { '+failure' })"
}

# 5. PowerShell script block logging.
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $policy -Force | Out-Null
New-ItemProperty -Path $policy -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null

# 6. Validation fixtures used by the exercise action.
if (-not [Diagnostics.EventLog]::SourceExists('SocLabExercise')) {
    New-EventLog -LogName 'SOC-Validation' -Source 'SocLabExercise'
}
New-Item -Path 'HKLM:\SOFTWARE\SocLab\Config' -Force | Out-Null
if ($Role -eq 'Workstation' -and -not (Get-LocalUser -Name 'socval-member' -ErrorAction SilentlyContinue)) {
    $bytes = [byte[]]::new(48)
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force
    New-LocalUser -Name 'socval-member' -Password $secret -AccountNeverExpires `
        -Description 'Disabled SOC validation fixture' | Out-Null
    Disable-LocalUser -Name 'socval-member'
}

# 8. Wazuh agent with the project configuration and a privately transferred key.
if (-not (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue)) {
    $log = "$Root\logs\wazuh-msi.log"
    $process = Start-Process -FilePath msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart /l*v `"$log`"" `
        -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Wazuh agent MSI returned $($process.ExitCode)" }
}
Stop-Service -Name WazuhSvc -ErrorAction SilentlyContinue
$config = Get-Content -LiteralPath (Join-Path $MediaPath 'ossec-agent.conf') -Raw
$config = $config.Replace('<address>192.0.2.1</address>', "<address>$ManagerAddress</address>")
Set-Content -LiteralPath "$Agent\ossec.conf" -Value $config -Encoding ASCII
foreach ($name in 'soc-exercise.cmd', 'soc-exercise.ps1') {
    Copy-Item -LiteralPath (Join-Path $MediaPath $name) -Destination "$Agent\active-response\bin\$name" -Force
}
if ($ClientKeyFile) {
    $record = (Get-Content -LiteralPath $ClientKeyFile -Raw).Trim()
    if ($record -notmatch '^\d{3,} [A-Za-z0-9._-]+ any [0-9a-fA-F]{32,128}$') { throw 'Unexpected agent key format' }
    [IO.File]::WriteAllText("$Agent\client.keys", $record + "`n", [Text.ASCIIEncoding]::new())
    Remove-Item -LiteralPath $ClientKeyFile -Force
}
Set-Service -Name WazuhSvc -StartupType Automatic
Start-Service -Name WazuhSvc
$summary.wazuh_agent = (Get-Item -LiteralPath "$Agent\wazuh-agent.exe").VersionInfo.ProductVersion
$summary.services = @{
    WazuhSvc = [string](Get-Service WazuhSvc).Status
    Sysmon64 = [string](Get-Service Sysmon64).Status
}
$summary.finished = [DateTime]::UtcNow.ToString('o')
ConvertTo-Json -InputObject $summary -Depth 5
