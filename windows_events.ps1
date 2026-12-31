# Fixed, local event filters. The optional UAC reader sends filtered metadata
# through a one-way pipe. It never loads the agent token or accepts commands.
param(
    [switch]$Once,
    [switch]$RequestSecurity,
    [switch]$Behavior,
    [switch]$Investigate,
    [switch]$SetupCanary,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$SecurityPipe,
    [int]$AgentPid
)
$ErrorActionPreference = 'Stop'
$script:cursor = @{}
$script:taskTimes = @{}
$script:epoch = [DateTimeOffset]::UtcNow.AddHours(-1).ToUnixTimeMilliseconds()

function Read-Channel([string]$channel, [string]$log, [string]$filter) {
    $packet = @{channel=$channel; state='connected'; events=@()}
    $reader = $null
    $selector = $null
    try {
        $after = [long]$script:cursor[$channel]
        if ($after) {
            # Record IDs can restart at one when a log is cleared.
            $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
            $info = $session.GetLogInformation($log, [System.Diagnostics.Eventing.Reader.PathType]::LogName)
            if (($info.OldestRecordNumber + $info.RecordCount) -le $after) {
                $after = 0
                $script:cursor[$channel] = 0
            }
        }
        $xpath = "*[System[TimeCreated[timediff(@SystemTime) <= 3600000] and EventRecordID > $after and ($filter)]]"
        $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
            $log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath
        )
        $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        if ($channel -eq 'security') {
            $selector = [System.Diagnostics.Eventing.Reader.EventLogPropertySelector]::new(
                [string[]]@("Event/EventData/Data[@Name='IpAddress']")
            )
        }
        for ($i=0; $i -lt 64; $i++) {
            $event = $reader.ReadEvent()
            if ($null -eq $event) { break }
            try {
                $item = @{
                    code=[int]$event.Id
                    record=[long]$event.RecordId
                    at=([DateTimeOffset]$event.TimeCreated).ToUnixTimeMilliseconds()
                    level=[int]$event.Level
                }
                if ($channel -eq 'security' -and $event.Id -eq 4625) {
                    $address = $null
                    $value = $event.GetPropertyValues($selector)[0]
                    if ([Net.IPAddress]::TryParse([string]$value, [ref]$address)) {
                        if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
                        if (![Net.IPAddress]::IsLoopback($address) -and $address.ToString() -notin @('0.0.0.0','::')) {
                            $item.source = $address.ToString().Split('%')[0]
                        }
                    }
                }
                $packet.events += $item
                $script:cursor[$channel] = $item.record
            } finally { $event.Dispose() }
        }
    } catch {
        $errorType = $_.Exception.GetBaseException()
        $packet.state = if ($errorType -is [UnauthorizedAccessException] -or $errorType.HResult -eq -2147024891) {
            'denied'
        } else { 'error' }
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $selector) { $selector.Dispose() }
    }
    $packet.checked = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    return $packet
}

function Read-Security {
    Read-Channel 'security' 'Security' 'EventID=4625 or EventID=4740 or EventID=1102 or EventID=4698 or EventID=4699 or EventID=4702'
}

function Read-TaskFolder($folder, $packet, $hash) {
    try {
        foreach ($task in $folder.GetTasks(0)) {
            try {
                $packet.visible++
                $last = ([DateTimeOffset]$task.LastRunTime).ToUnixTimeMilliseconds()
                $bytes = $hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($task.Path))
                $id = [BitConverter]::ToInt64($bytes, 0) -band [long]0xFFFFFFFFFFFF
                if ($script:scanPlans) {
                    try { Add-TaskPlan $task $id $last }
                    catch { $script:plans.state='partial' }
                }
                if ($last -lt $script:epoch) { continue }
                if ($last -le $script:taskTimes[$id] -or $packet.events.Count -ge 64) { continue }
                $packet.events += @{code=0; level=4; record=$id; at=$last}
                $script:taskTimes[$id] = $last
            } catch { $packet.state = 'partial' }
        }
        foreach ($child in $folder.GetFolders(0)) { Read-TaskFolder $child $packet $hash }
    } catch { $packet.state = 'partial' }
}

function Read-Tasks {
    $packet = @{channel='tasks'; state='connected'; events=@(); visible=0}
    if ($script:scanPlans) {
        $script:plans = @{channel='plans';state='connected';items=[Collections.Generic.List[object]]::new()}
        Read-StartupPlans
    }
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        Read-TaskFolder $scheduler.GetFolder('\') $packet $hash
    } catch { $packet.state = 'error' }
    finally { $hash.Dispose() }
    $packet.checked = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    if ($script:scanPlans) {
        if ($packet.state -ne 'connected') { $script:plans.state = 'partial' }
        $script:plans.checked = $packet.checked
        Write-Packet $script:plans
    }
    return $packet
}

if ($SecurityPipe) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', "SentinelFlow-$SecurityPipe",
        [IO.Pipes.PipeDirection]::Out, [IO.Pipes.PipeOptions]::None,
        [Security.Principal.TokenImpersonationLevel]::Anonymous)
    try {
        $pipe.Connect(8000)
        $writer = [IO.StreamWriter]::new($pipe)
        $writer.AutoFlush = $true
        $watching = $false
        if ($Behavior) {
            try {
                Register-WmiEvent -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier 'SentinelFlowStarts' | Out-Null
                $watching = $true
            } catch { $watching = $false }
        }
        if ($Investigate) {
            . (Join-Path $PSScriptRoot 'windows_canary.ps1')
            try { Start-Canary ([bool]$SetupCanary) }
            catch { $script:trapErrorLine = $_.InvocationInfo.ScriptLineNumber }
        }
        $nextSecurity = [datetime]::MinValue
        while ($pipe.IsConnected) {
            if ($Investigate) {
                $access = Read-Canary
                if ($access.events.Count -or [datetime]::UtcNow -ge $nextSecurity) {
                    $writer.WriteLine(($access | ConvertTo-Json -Compress -Depth 5))
                }
                if ([datetime]::UtcNow -lt $nextSecurity) {
                    $null = Wait-Event -SourceIdentifier 'SentinelFlowDecoy' -Timeout 1
                    continue
                }
                $nextSecurity = [datetime]::UtcNow.AddSeconds(5)
            }
            $batch = Read-Security
            $writer.WriteLine(($batch | ConvertTo-Json -Compress -Depth 5))
            if ($Behavior) {
                $starts = @{channel='starts';state='error';events=@();dropped=0}
                if ($watching) {
                    $starts.state = 'connected'
                    foreach ($notice in @(Get-Event -SourceIdentifier 'SentinelFlowStarts' -ErrorAction SilentlyContinue)) {
                        try {
                            $e = $notice.SourceEventArgs.NewEvent
                            if ($starts.events.Count -ge 512) { $starts.dropped++; continue }
                            $name = [string]$e.ProcessName
                            if ($name -notmatch '^[a-zA-Z0-9_().+ -]{1,72}$') { $name = 'other' }
                            $starts.events += @{
                                pid=[long]$e.ProcessID; parent=[long]$e.ParentProcessID; app=$name
                                at=([DateTimeOffset]::FromFileTime([long]$e.TIME_CREATED)).ToUnixTimeMilliseconds()
                            }
                        } catch { $starts.dropped++ }
                        finally { Remove-Event -EventIdentifier $notice.EventIdentifier -ErrorAction SilentlyContinue }
                    }
                }
                $starts.checked = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                $writer.WriteLine(($starts | ConvertTo-Json -Compress -Depth 5))
            }
            if (($batch.state -ne 'connected' -and !$watching) -or $Once) { break }
            if (!$Investigate) { Start-Sleep -Seconds 6 }
        }
    } finally {
        if ($Investigate -and (Get-Command Stop-Canary -ErrorAction SilentlyContinue)) { Stop-Canary }
        if ($watching) { Unregister-Event -SourceIdentifier 'SentinelFlowStarts' -ErrorAction SilentlyContinue }
        $pipe.Dispose()
    }
    exit
}

function Write-Packet($packet) {
    [Console]::WriteLine(($packet | ConvertTo-Json -Compress -Depth 5))
}

function Write-StandardLogs {
    Write-Packet (Read-Channel 'defender' 'Microsoft-Windows-Windows Defender/Operational' (
        'EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5000 or EventID=5001 or EventID=5007 or EventID=5008 or EventID=2000 or EventID=2010 or EventID=1150'
    ))
    Write-Packet (Read-Channel 'system' 'System' (
        "Level=1 or Level=2 or (Provider[@Name='Service Control Manager'] and (EventID=7045 or EventID=7040))"
    ))
}

$pipe = $null
$stream = $null
$launch = $null
$connection = $null
$script:scanPlans = $false
if ($Behavior) {
    try {
        . (Join-Path $PSScriptRoot 'windows_behavior.ps1')
        $script:scanPlans = $true
    } catch { Write-Packet @{channel='plans';state='error';items=@();checked=0} }
}
$nextTasks = [datetime]::MinValue
try {
    $security = Read-Security
    Write-Packet $security
    if ($RequestSecurity -and ($security.state -eq 'denied' -or $Behavior)) {
        # The agent can deliver all non-privileged sources during the UAC prompt.
        Write-StandardLogs
        Write-Packet (Read-Tasks)
        $nextTasks = [datetime]::UtcNow.AddSeconds(30)
        try {
            $nonce = [Guid]::NewGuid().ToString('N')
            $pipe = [IO.Pipes.NamedPipeServerStream]::new("SentinelFlow-$nonce",
                [IO.Pipes.PipeDirection]::In, 1, [IO.Pipes.PipeTransmissionMode]::Byte,
                [IO.Pipes.PipeOptions]::Asynchronous)
            $connection = $pipe.WaitForConnectionAsync()
            $arguments = @('-NoProfile','-NonInteractive','-File',('"' + $PSCommandPath + '"'),'-SecurityPipe',$nonce)
            if ($Behavior) { $arguments += '-Behavior' }
            if ($Investigate) { $arguments += '-Investigate' }
            if ($SetupCanary) { $arguments += '-SetupCanary' }
            # Keep the ordinary channels updating while the Windows prompt is pending.
            $launch = [PowerShell]::Create()
            [void]$launch.AddCommand('Start-Process').AddParameter('FilePath',"$PSHOME\powershell.exe").AddParameter('ArgumentList',[string[]]$arguments).AddParameter('Verb','RunAs').AddParameter('WindowStyle','Hidden')
            $request = $launch.BeginInvoke()
        } catch {
            if ($null -ne $pipe) { $pipe.Dispose() }
            $connection = $null
            $stream = $null
        }
    }
    do {
        if ($AgentPid -and !(Get-Process -Id $AgentPid -ErrorAction SilentlyContinue)) { break }
        if ($null -ne $connection -and $connection.IsCompleted) {
            if ($pipe.IsConnected) {
                $stream = [IO.StreamReader]::new($pipe)
                $line = $stream.ReadLineAsync()
            }
            $connection = $null
        }
        if ($null -ne $stream) {
            while ($line.IsCompleted) {
                $packet = $line.GetAwaiter().GetResult()
                if (!$packet) { $stream.Dispose(); $stream = $null; break }
                [Console]::WriteLine($packet)
                $line = $stream.ReadLineAsync()
            }
        } elseif (!$Once) {
            Write-Packet (Read-Security)
        }
        Write-StandardLogs
        if ([datetime]::UtcNow -ge $nextTasks) {
            Write-Packet (Read-Tasks)
            $nextTasks = [datetime]::UtcNow.AddSeconds(30)
        }
        if (!$Once) {
            # Forward packets as they arrive, including bursts with multiple channels.
            $timer = [Diagnostics.Stopwatch]::StartNew()
            while ($timer.ElapsedMilliseconds -lt 6000) {
                if ($null -eq $stream) {
                    if ($null -ne $connection -and $connection.IsCompleted) { break }
                    Start-Sleep -Milliseconds 300
                    continue
                }
                if (!$line.Wait(300)) { continue }
                $packet = $line.GetAwaiter().GetResult()
                if (!$packet) { $stream.Dispose(); $stream=$null; break }
                [Console]::WriteLine($packet)
                $line = $stream.ReadLineAsync()
            }
        }
    } until ($Once)
} finally {
    if ($null -ne $pipe) { $pipe.Dispose() }
    if ($null -ne $launch) { $launch.Dispose() }
}
