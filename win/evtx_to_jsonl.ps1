<#
.SYNOPSIS
  evtx -> JSON Lines 변환 (rcrecon win_evtjson, 모듈개발규약 6절).
.EXAMPLE
  powershell -File evtx_to_jsonl.ps1 -EvtxDir C:\c\evtx -OutDir C:\derived\x [-Only 'Sysmon*']
#>
param(
    [Parameter(Mandatory = $true)][string]$EvtxDir,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Only = '*'
)
$ErrorActionPreference = 'Stop'

function Get-Sha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLower() }
    finally { $fs.Dispose(); $sha.Dispose() }
}
function Fmt-Utc([datetime]$d) { $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [System.Globalization.CultureInfo]::InvariantCulture) }

$evtxFull = (Resolve-Path -LiteralPath $EvtxDir).Path.TrimEnd('\')
$collRoot = (Split-Path -Parent $evtxFull).TrimEnd('\')
# 원본 보존: OutDir 이 수집본 폴더(evtx 폴더의 부모) 안이거나 같으면, 폴더를 만들기 전에 중단한다
$outFull = [System.IO.Path]::GetFullPath($OutDir).TrimEnd('\')
if (($outFull + '\').StartsWith($collRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "OutDir 이 원본 수집본 폴더 안입니다: $outFull (수집본: $collRoot)"
}
if (-not (Test-Path -LiteralPath $outFull)) { New-Item -ItemType Directory -Path $outFull | Out-Null }

$scriptPath = $MyInvocation.MyCommand.Path
$scriptSha = Get-Sha256 $scriptPath
$utf8 = New-Object System.Text.UTF8Encoding($false)
$started = (Get-Date).ToUniversalTime()
$files = @(Get-ChildItem -LiteralPath $evtxFull -Filter '*.evtx' -File | Where-Object { $_.Name -like $Only } | Sort-Object Name)

$logFiles = New-Object System.Collections.ArrayList
$errors = New-Object System.Collections.ArrayList

foreach ($f in $files) {
    $outPath = Join-Path $outFull ($f.Name + '.jsonl')
    $srcSha = Get-Sha256 $f.FullName
    $count = 0
    $ferr = 0
    $sw = New-Object System.IO.StreamWriter($outPath, $false, $utf8)
    $sw.NewLine = "`n"
    try {
        $events = Get-WinEvent -Path $f.FullName -Oldest -ErrorAction Stop
        foreach ($ev in $events) {
            try {
                $x = [xml]$ev.ToXml()
                $e = $x.Event
                $sys = $e.System
                $tc = $sys.TimeCreated.SystemTime
                $t = [datetime]::Parse($tc, [System.Globalization.CultureInfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal)
                $data = [ordered]@{}
                $nodes = @()
                if ($e.EventData) {
                    $nodes = @($e.EventData.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
                } elseif ($e.UserData) {
                    $root = $e.UserData.ChildNodes | Where-Object { $_.NodeType -eq 'Element' } | Select-Object -First 1
                    if ($root) {
                        $nodes = @($root.SelectNodes('.//*') | Where-Object { -not ($_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }) })
                    }
                }
                $i = 0
                foreach ($n in $nodes) {
                    $name = $null
                    if ($n.Attributes -and $n.Attributes['Name']) { $name = $n.Attributes['Name'].Value }
                    if (-not $name) { if ($n.LocalName -eq 'Data' -or $e.EventData) { $name = '_' + $i } else { $name = $n.LocalName } }
                    $i++
                    $k = $name; $d = 2
                    while ($data.Contains($k)) { $k = $name + '_' + $d; $d++ }
                    $data[$k] = [string]$n.InnerText
                }
                # EventID 는 Qualifiers 속성이 없으면 문자열로, 있으면 요소로 나온다
                $eidNode = $sys.EventID
                if ($eidNode -is [string]) { $eid = $eidNode } else { $eid = $eidNode.InnerText }
                $obj = [ordered]@{
                    channel      = [string]$sys.Channel
                    provider     = [string]$sys.Provider.Name
                    event_id     = [int]$eid
                    record_id    = [int64]$sys.EventRecordID
                    level        = [int]$sys.Level
                    computer     = [string]$sys.Computer
                    time_created = (Fmt-Utc $t)
                    data         = $data
                }
                $sw.Write(($obj | ConvertTo-Json -Compress -Depth 4))
                $sw.Write("`n")
                $count++
            } catch {
                $ferr++
                [void]$errors.Add(@{ file = $f.Name; record = $ev.RecordId; error = $_.Exception.Message })
            }
        }
    } catch {
        if ($_.Exception.Message -notmatch 'No events were found') {
            $ferr++
            [void]$errors.Add(@{ file = $f.Name; record = $null; error = $_.Exception.Message })
        }
    } finally { $sw.Dispose() }
    [void]$logFiles.Add([ordered]@{ evtx_path = $f.FullName; evtx_sha256 = $srcSha; output = $f.Name + '.jsonl'; event_count = $count; error_count = $ferr })
    Write-Host ("{0}: {1} events, {2} errors" -f $f.Name, $count, $ferr)
}

# manifest.csv
$rows = New-Object System.Collections.ArrayList
[void]$rows.Add('rel_path,is_dir,size,ctime_utc,mtime_utc,atime_utc,sha256')
foreach ($o in (Get-ChildItem -LiteralPath $outFull -Filter '*.jsonl' -File | Sort-Object Name)) {
    $sha = Get-Sha256 $o.FullName
    $nm = $o.Name -replace '"', '""'
    [void]$rows.Add(('"{0}",false,{1},{2},{3},{4},{5}' -f $nm, $o.Length, (Fmt-Utc $o.CreationTimeUtc), (Fmt-Utc $o.LastWriteTimeUtc), (Fmt-Utc $o.LastAccessTimeUtc), $sha))
}
[System.IO.File]::WriteAllText((Join-Path $outFull 'manifest.csv'), (($rows -join "`n") + "`n"), $utf8)

$log = [ordered]@{
    tool              = 'evtx_to_jsonl.ps1'
    converted_utc     = (Fmt-Utc $started)
    script_sha256     = $scriptSha
    powershell        = $PSVersionTable.PSVersion.ToString()
    evtx_dir          = $evtxFull
    only              = $Only
    files             = $logFiles
    errors            = $errors
}
[System.IO.File]::WriteAllText((Join-Path $outFull 'convert_log.json'), (($log | ConvertTo-Json -Depth 5) + "`n"), $utf8)
