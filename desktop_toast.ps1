# User-session only. A short JSON message arrives over stdin, never as a command line.
$ErrorActionPreference='Stop'
try {
    $null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
    $null=[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]
    $null=[Windows.UI.Notifications.ToastNotification,Windows.UI.Notifications,ContentType=WindowsRuntime]
    $id='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    $manager=[Windows.UI.Notifications.ToastNotificationManager]
    $notifier=$manager::CreateToastNotifier($id)
    if ($null -ne $notifier.Setting -and $notifier.Setting.ToString() -ne 'Enabled') {
        [Console]::WriteLine('disabled')
        exit 2
    }
    $payload=[Console]::ReadLine() | ConvertFrom-Json
    if ($payload.tag -notmatch '^sf[0-9]{1,14}$') { throw 'Unexpected tag' }
    $xml=[Windows.Data.Xml.Dom.XmlDocument]::new()
    $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/><text placement="attribution">SentinelFlow</text></binding></visual></toast>')
    $fields=$xml.GetElementsByTagName('text')
    $fields.Item(0).InnerText='SentinelFlow | '+[string]$payload.title
    $fields.Item(1).InnerText=[string]$payload.body
    $toast=[Windows.UI.Notifications.ToastNotification]::new($xml)
    $toast.Tag=[string]$payload.tag
    $toast.Group='SentinelFlow'
    $toast.ExpirationTime=[DateTimeOffset]::Now.AddHours(12)
    $notifier.Show($toast)
    # Only look for our own group and exact tag. No other notification text is read.
    try {
        for($i=0;$i -lt 4;$i++){
            Start-Sleep -Milliseconds 180
            $found=$manager::History.GetHistory($id) | Where-Object { $_.Group -eq 'SentinelFlow' -and $_.Tag -eq $toast.Tag }
            if ($found) { [Console]::WriteLine('history'); exit 0 }
        }
    } catch {}
    [Console]::WriteLine('submitted')
} catch {
    [Console]::WriteLine("error $($_.InvocationInfo.ScriptLineNumber) $($_.Exception.GetBaseException().Message)")
    exit 1
}
