# Loaded only by the ordinary local collector. The elevated reader never reads
# launch definitions. Commands are compared locally without executing them.
$keyFile = Join-Path $PSScriptRoot '.behavior-key'
if (!(Test-Path -LiteralPath $keyFile)) {
    $key = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($key) } finally { $rng.Dispose() }
    [IO.File]::WriteAllBytes($keyFile, $key)
}
$key = [IO.File]::ReadAllBytes($keyFile)
if ($key.Length -ne 32) { throw 'Invalid local comparison key' }
$script:signer = [Security.Cryptography.HMACSHA256]::new($key)

function Get-LocalTag([string]$value) {
    $bytes = $script:signer.ComputeHash([Text.Encoding]::UTF8.GetBytes($value))
    return ([BitConverter]::ToString($bytes,0,16)).Replace('-','').ToLowerInvariant()
}

function Add-LaunchPlan($source, $ref, $image, $argsText, $definition, $last, $enabled) {
    if ($script:plans.items.Count -ge 512) { $script:plans.state='partial'; return }
    $leaf = ([string]$image).Trim('"').Split('\')[-1].Split('/')[-1]
    if ($leaf -notmatch '^[a-zA-Z0-9_().+ -]{1,64}\.(exe|cmd|bat|vbs|js|ps1|com|lnk)$') {
        $leaf = 'other'
    }
    $mode = 'app'
    if ($leaf -match '^(powershell|pwsh|cmd|wscript|cscript|mshta|pythonw?|node)\.exe$' -or
        $leaf -match '\.(cmd|bat|vbs|js|ps1)$') {
        $mode = 'script'
        if ($argsText -match '(?i)(^|\s)(-command|-c|/c|-e)(\s|$)') { $mode='inline' }
    }
    if ($leaf -match '\.lnk$') { $mode='shortcut'; $leaf='shortcut' }
    $script:plans.items.Add(@{
        source=$source; ref=$ref; app=$leaf.ToLowerInvariant(); mode=$mode
        tag=(Get-LocalTag $definition); last=[math]::Max([long]0,[long]$last); enabled=[bool]$enabled
        hour=if ($last -gt 0) { [DateTimeOffset]::FromUnixTimeMilliseconds($last).ToLocalTime().Hour } else { 0 }
    })
}

function Add-TaskPlan($task, $id, $last) {
    $definition = $task.Definition
    $parts = @()
    $image = ''
    $arguments = ''
    foreach ($action in $definition.Actions) {
        $parts += @($action.Type,$action.Path,$action.Arguments,$action.WorkingDirectory,$action.ClassId)
        if (!$image -and $action.Path) { $image = $action.Path; $arguments = $action.Arguments }
    }
    foreach ($trigger in $definition.Triggers) {
        $parts += @($trigger.Type,$trigger.StartBoundary,$trigger.Enabled,$trigger.Repetition.Interval)
    }
    Add-LaunchPlan 'task' $id.ToString('x12') $image $arguments ($parts -join [char]0) $last $task.Enabled
}

function Read-StartupPlans {
    foreach ($root in @('HKCU:\Software','HKLM:\Software','HKLM:\Software\WOW6432Node')) {
        foreach ($kind in @('Run','RunOnce')) {
            $keyName = "$root\Microsoft\Windows\CurrentVersion\$kind"
            try {
                if (!(Test-Path -LiteralPath $keyName)) { continue }
                $reg = Get-Item -LiteralPath $keyName
                foreach ($name in $reg.GetValueNames()) {
                    if (!$name) { continue }
                    $command = $reg.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($command -isnot [string] -or !$command.Trim()) { continue }
                    $image = ''
                    if ($command -match '^\s*"([^"]+)"') { $image = $Matches[1] }
                    elseif ($command -match '^\s*(.+?\.(exe|cmd|bat|vbs|js|ps1|com))(\s|$)') { $image = $Matches[1] }
                    $ref = (Get-LocalTag "$keyName\$name").Substring(0,12)
                    Add-LaunchPlan 'run' $ref $image $command $command 0 $true
                }
            } catch { $script:plans.state='partial' }
        }
    }
    foreach ($folder in @('Startup','CommonStartup')) {
        try {
            $path = [Environment]::GetFolderPath($folder)
            if (!$path -or !(Test-Path -LiteralPath $path)) { continue }
            foreach ($file in Get-ChildItem -LiteralPath $path -Force -File) {
                if ($file.Name -eq 'desktop.ini') { continue }
                $ref = (Get-LocalTag "$folder\$($file.Name)").Substring(0,12)
                $stamp = "$($file.Length)|$($file.LastWriteTimeUtc.Ticks)"
                Add-LaunchPlan 'folder' $ref $file.Name '' $stamp 0 $true
            }
        } catch { $script:plans.state='partial' }
    }
}
