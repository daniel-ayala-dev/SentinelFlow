# Resolve a scheduled-task reference locally. No task action is run, changed or sent.
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{12}$')][string]$Reference)
$ErrorActionPreference = 'Stop'
$digest = [Security.Cryptography.SHA256]::Create()
function Find-TaskReference($folder) {
    try {
        foreach ($task in $folder.GetTasks(0)) {
            $bytes = $digest.ComputeHash([Text.Encoding]::UTF8.GetBytes($task.Path))
            $key = ([BitConverter]::ToInt64($bytes, 0) -band [long]0xFFFFFFFFFFFF).ToString('x12')
            if ($key -ne $Reference) { continue }
            [pscustomobject]@{
                Name = $task.Name
                Reference = $key
                LastRun = $task.LastRunTime
                Enabled = $task.Enabled
            }
        }
        foreach ($child in $folder.GetFolders(0)) { Find-TaskReference $child }
    } catch [System.UnauthorizedAccessException] { return }
}
try {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $matchesFound = @(Find-TaskReference $scheduler.GetFolder('\'))
    if (!$matchesFound.Count) { Write-Warning 'No visible task currently matches this reference.' }
    $matchesFound
} finally { $digest.Dispose() }
