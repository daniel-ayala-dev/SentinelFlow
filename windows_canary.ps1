# Windows PowerShell 5.1. Loaded only in the optional Security reader.
# Audit access, never change the discretionary ACL. The three paths are fixed.
$script:trapRoot = Join-Path $PSScriptRoot 'Access Keys'
$script:trapPaths = @{}
$script:trapPaths[$script:trapRoot] = 'folder'
$script:trapPaths[(Join-Path $script:trapRoot 'api-keys.txt')] = 'keys'
$script:trapPaths[(Join-Path $script:trapRoot 'passwords.txt')] = 'passwords'
$script:auditGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$script:trapState = 'starting'
$script:policy = 'unknown'
$script:nextHealth = [DateTime]::MinValue

function Get-FileAuditFlag {
    # Read the native flag independently of auditpol CSV locale and formatting.
    if (!('SentinelFlow.FileAudit' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace SentinelFlow {
    public static class FileAudit {
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool AuditQuerySystemPolicy(ref Guid category, uint count, out IntPtr data);
        [DllImport("advapi32.dll")]
        static extern void AuditFree(IntPtr data);
        public static int Read(Guid category) {
            IntPtr data;
            if (!AuditQuerySystemPolicy(ref category,1,out data)) return -1;
            try { return Marshal.ReadInt32(data,16); }
            finally { AuditFree(data); }
        }
    }
}
'@
    }
    $flags = [SentinelFlow.FileAudit]::Read([Guid]$script:auditGuid)
    if ($flags -ge 0) { return (($flags -band 1) -ne 0) }
    $lines = @(& "$env:SystemRoot\System32\auditpol.exe" /get "/subcategory:$script:auditGuid" /r)
    if ($LASTEXITCODE -ne 0) { throw 'Policy query failed' }
    foreach ($line in $lines) {
        if ($line -like "*$script:auditGuid*" -and $line -match '[,;]"?([0-4])"?\s*$') {
            return (([int]$Matches[1] -band 1) -ne 0)
        }
    }
    throw 'Unknown audit policy format'
}

function Test-CanaryRule($acl) {
    foreach ($rule in $acl.GetAuditRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.IdentityReference.Value -eq 'S-1-1-0' -and
            ($rule.FileSystemRights -band 1) -and ($rule.AuditFlags -band 1) -and
            !($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { return $true }
    }
    return $false
}

function Confirm-Canary([bool]$install) {
    $script:trapState = 'missing'
    # Check metadata only. Enumerating the folder or reading the files would raise alerts.
    foreach ($path in @($PSScriptRoot, $script:trapRoot) + @($script:trapPaths.Keys)) {
        $attr = [IO.File]::GetAttributes($path)
        if ($attr -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
        if (($path -in @($PSScriptRoot,$script:trapRoot)) -ne [bool]($attr -band [IO.FileAttributes]::Directory)) {
            throw 'Unexpected object type'
        }
    }
    $script:trapState = 'rules'
    $sid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $rule = [Security.AccessControl.FileSystemAuditRule]::new($sid,
        [Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AuditFlags]::Success)
    foreach ($path in $script:trapPaths.Keys) {
        $acl = Get-Acl -LiteralPath $path -Audit
        if (Test-CanaryRule $acl) { continue }
        if (!$install) { throw 'Audit rule missing' }
        if ($path -ne $script:trapRoot -and (Get-Item -Force -LiteralPath $path).LinkType) { throw 'Linked file' }
        $acl.AddAuditRule($rule)
        # .NET writes only modified access control sections.
        if ($path -eq $script:trapRoot) { [IO.Directory]::SetAccessControl($path,$acl) }
        else { [IO.File]::SetAccessControl($path,$acl) }
        if (!(Test-CanaryRule (Get-Acl -LiteralPath $path -Audit))) { throw 'Rule verification failed' }
    }
    $script:trapState = 'policy'
    if (!(Get-FileAuditFlag)) {
        if (!$install) { throw 'Audit disabled' }
        $null = & "$env:SystemRoot\System32\auditpol.exe" /set "/subcategory:$script:auditGuid" /success:enable
        if ($LASTEXITCODE -ne 0 -or !(Get-FileAuditFlag)) { throw 'Audit not enabled' }
        $script:policy = 'enabled'
    } elseif ($script:policy -eq 'unknown') { $script:policy = 'existing' }
    $script:trapState = 'armed'
    $script:nextHealth = [DateTime]::UtcNow.AddSeconds(60)
}

function Start-Canary([bool]$install) {
    Confirm-Canary $install
    $script:trapState = 'error'
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new('Security',
        [System.Diagnostics.Eventing.Reader.PathType]::LogName, '*[System[EventID=4663]]')
    $script:watcher = [System.Diagnostics.Eventing.Reader.EventLogWatcher]::new($query)
    $fields = @('ObjectName','AccessMask','ProcessName','ProcessId') | ForEach-Object { "Event/EventData/Data[@Name='$_']" }
    $script:properties = [System.Diagnostics.Eventing.Reader.EventLogPropertySelector]::new([string[]]$fields)
    Register-ObjectEvent -InputObject $script:watcher -EventName EventRecordWritten -SourceIdentifier 'SentinelFlowDecoy' | Out-Null
    $script:watcher.Enabled = $true
    $script:trapState = 'armed'
}

function Read-Canary {
    $rows = [Collections.Generic.List[object]]::new()
    if ($script:watcher -and [DateTime]::UtcNow -ge $script:nextHealth) {
        $script:nextHealth = [DateTime]::UtcNow.AddSeconds(60)
        try { Confirm-Canary $false } catch {}
    }
    foreach ($notice in @(Get-Event -SourceIdentifier 'SentinelFlowDecoy' -ErrorAction SilentlyContinue)) {
        if ($rows.Count -ge 64) { break }
        $record = $notice.SourceEventArgs.EventRecord
        try {
            if (!$record) { $script:trapState = 'error'; continue }
            $fields = $record.GetPropertyValues($script:properties)
            $target = $script:trapPaths[[string]$fields[0]]
            if (!$target -or !([long]$fields[1] -band 1)) { continue }
            $name = [IO.Path]::GetFileName([string]$fields[2])
            if ($name -notmatch '^[a-zA-Z0-9_().+ -]{1,72}$') { $name = 'other' }
            $rows.Add(@{target=$target; app=$name; pid=[long]$fields[3]; record=[long]$record.RecordId
                at=([DateTimeOffset]$record.TimeCreated).ToUnixTimeMilliseconds()})
        } catch { $script:trapState = 'error' }
        finally {
            if ($record) { $record.Dispose() }
            Remove-Event -EventIdentifier $notice.EventIdentifier -ErrorAction SilentlyContinue
        }
    }
    return @{channel='canary'; state=$script:trapState; policy=$script:policy; events=$rows; errorLine=[int]$script:trapErrorLine
        checked=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()}
}

function Stop-Canary {
    if ($script:watcher) {
        $script:watcher.Enabled = $false
        Unregister-Event -SourceIdentifier 'SentinelFlowDecoy' -ErrorAction SilentlyContinue
        $script:watcher.Dispose()
    }
    if ($script:properties) { $script:properties.Dispose() }
}
