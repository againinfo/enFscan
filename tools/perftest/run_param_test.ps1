# fscan 
#  -time  -mt 

param(
    [Parameter(Mandatory=$true)]
    [string]$Target,

    [string]$Ports = "22,80,443,3389,8080",
    [int]$Threads = 600,
    [string]$OutputDir = "results/param_tests"
)

$fscanPath = Join-Path $PSScriptRoot "..\..\fscan.exe"
if (-not (Test-Path $fscanPath)) {
    $fscanPath = "fscan.exe"
}

# 
$fullOutputDir = Join-Path $PSScriptRoot $OutputDir
New-Item -ItemType Directory -Force -Path $fullOutputDir | Out-Null

Write-Host "=== fscan  ===" -ForegroundColor Cyan
Write-Host ": $Target"
Write-Host ": $Ports"
Write-Host ": $Threads"
Write-Host ""

# ==================== 1: -time  ====================
Write-Host ">>> 1: -time  <<<" -ForegroundColor Yellow
$timeValues = @(1, 2, 3, 5)
$timeResults = @()

foreach ($t in $timeValues) {
    Write-Host "[time=$t] " -NoNewline

    $output = & $fscanPath -h $Target -p $Ports -t $Threads -time $t -np -nopoc -perf -no 2>&1 | Out-String

    if ($output -match '\[PERF_STATS_JSON\](.*?)\[/PERF_STATS_JSON\]') {
        $stats = $Matches[1] | ConvertFrom-Json
        $timeResults += [PSCustomObject]@{
            time_seconds = $t
            duration_ms = $stats.scan_duration_ms
            packets_per_sec = [math]::Round($stats.packets_per_second, 2)
            tcp_success = $stats.tcp_success
            tcp_failed = $stats.tcp_failed
            success_rate = [math]::Round($stats.success_rate, 2)
        }
        Write-Host ": $([math]::Round($stats.scan_duration_ms/1000, 2))s, $([math]::Round($stats.packets_per_second, 1)) pps, : $([math]::Round($stats.success_rate, 1))%" -ForegroundColor Green
    } else {
        Write-Host "" -ForegroundColor Red
    }
}

$timeResults | Export-Csv -Path (Join-Path $fullOutputDir "time_results.csv") -NoTypeInformation
Write-Host ""

# ==================== 2: -mt  ====================
Write-Host ">>> 2: -mt  <<<" -ForegroundColor Yellow
$mtValues = @(5, 10, 20, 50, 100)
$mtResults = @()

foreach ($mt in $mtValues) {
    Write-Host "[mt=$mt] " -NoNewline

    # : -mt POC -nopoc 
    $output = & $fscanPath -h $Target -p $Ports -t $Threads -mt $mt -np -nopoc -perf -no 2>&1 | Out-String

    if ($output -match '\[PERF_STATS_JSON\](.*?)\[/PERF_STATS_JSON\]') {
        $stats = $Matches[1] | ConvertFrom-Json
        $mtResults += [PSCustomObject]@{
            module_threads = $mt
            duration_ms = $stats.scan_duration_ms
            packets_per_sec = [math]::Round($stats.packets_per_second, 2)
            tcp_success = $stats.tcp_success
            tcp_failed = $stats.tcp_failed
            success_rate = [math]::Round($stats.success_rate, 2)
        }
        Write-Host ": $([math]::Round($stats.scan_duration_ms/1000, 2))s, $([math]::Round($stats.packets_per_second, 1)) pps" -ForegroundColor Green
    } else {
        Write-Host "" -ForegroundColor Red
    }
}

$mtResults | Export-Csv -Path (Join-Path $fullOutputDir "mt_results.csv") -NoTypeInformation

Write-Host ""
Write-Host "===  ===" -ForegroundColor Cyan
Write-Host ": $fullOutputDir" -ForegroundColor Yellow

# 
Write-Host ""
Write-Host ">>> -time  <<<" -ForegroundColor Cyan
$timeResults | Format-Table -AutoSize

Write-Host ">>> -mt  <<<" -ForegroundColor Cyan
$mtResults | Format-Table -AutoSize
