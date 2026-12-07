# SPDX-License-Identifier: GPL-3.0-or-later
param([Parameter(Mandatory)] [string] $RepositoryRoot, [switch] $ExerciseRouteChange)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $RepositoryRoot 'src\powershell\UplinkNotifications.ps1')

function Assert-True([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

# Drive the active branch of the real controller loop with a monotonic test clock.
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $RepositoryRoot 'src\powershell\Controller.ps1'),[ref]$tokens,[ref]$errors)
Assert-True ($errors.Count -eq 0) 'controller parses'
$activeBranch=$ast.Find({param($node)
    $node -is [Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text -eq '-not $desired' -and
        $node.Clauses[-1].Item1.Extent.Text -match 'Get-StackState|lastHealth'
},$true)
Assert-True ($null -ne $activeBranch) 'found the controller stack-state decision'
$runPass=[scriptblock]::Create($activeBranch.Extent.Text)
$desired=$true
$reloadFile=Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$uplinkNotifications=[pscustomobject]@{ Pending=$false }
$uplinkNotifications | Add-Member ScriptMethod TakePending { $pending=$this.Pending; $this.Pending=$false; return $pending }
$lastHealth=[TimeSpan]::FromSeconds(100)
$nextUplinkValidation=[TimeSpan]::Zero
$now=100
$checks=@()
$rounds=@()
$repairs=0
$problem=$null
function Get-ControllerElapsed { [TimeSpan]::FromSeconds($script:now) }
function Get-StackState { 'Active' }
$eventDuringRound=$false
function Invoke-ProgramSplitHealthRound {
    $script:rounds+=@($script:now)
    if ($script:eventDuringRound) { $script:uplinkNotifications.Pending=$true }
}
function Write-ControllerLog([string] $Message) {}
function Invoke-DispatcherValidation {
    $script:checks+=@($script:now)
    if ($script:problem) {
        $errorRecord=[Exception]::new($script:problem)
        $errorRecord.Data['ProgramSplitStage']='Transport'
        throw $errorRecord
    }
}
function Invoke-HealthFailure($Failure) { $script:repairs++ }

& $runPass
Assert-True ($checks.Count -eq 0) 'idle pass does no dispatcher work'
# Immediately after t=100 the route returns. The next normal pass is at t=102.
$uplinkNotifications.Pending=$true
$problem='The active physical route, source address, or DNS resolver changed.'
$now=102; & $runPass
Assert-True (($checks -join ',') -eq '102' -and $repairs -eq 1) 'uplink recovery reaches dispatcher validation and binding repair on the next two-second pass'
$problem='Local split-DNS health probe failed: resolver unavailable'
$uplinkNotifications.Pending=$true
$now=104; & $runPass
Assert-True ($checks.Count -eq 1 -and $uplinkNotifications.Pending) 'another interface event stays pending during debounce'
$now=106; & $runPass
Assert-True ($checks.Count -eq 2 -and $repairs -eq 1) 'the trailing event is checked without promoting a resolver outage to repair'
$problem=$null
foreach ($now in 108,110,112,114,116,118,120,122,124,126,128,130) {
    $uplinkNotifications.Pending=$true
    & $runPass
}
Assert-True (($checks -join ',') -eq '102,106,110,114,118,122,126') 'a notification storm coalesces at a bounded rate'
Assert-True (($rounds -join ',') -eq '130' -and -not $uplinkNotifications.Pending) 'the periodic round wins when both are due and consumes the covered event'
$eventDuringRound=$true
$now=160; & $runPass
$now=162; & $runPass
Assert-True ($checks[-1] -eq 162) 'a change during full validation survives for the following pass'
$eventDuringRound=$false
$uplinkNotifications=$null
$now=190; & $runPass
Assert-True (($rounds -join ',') -eq '130,160,190') 'the periodic round still runs with no notification subscription'

# Registration and teardown are read-only. On a disposable Windows CI runner also
# exercise a real IP Helper callback using a temporary host route on loopback.
$watcher=New-ProgramSplitUplinkNotifications
try {
    if ($ExerciseRouteChange) {
        $index=(Get-NetIPAddress -IPAddress '127.0.0.1' -AddressFamily IPv4 -ErrorAction Stop).InterfaceIndex
        $prefix='192.0.2.251/32'
        $uplinkNotifications=$watcher
        $checks=@()
        $lastHealth=[TimeSpan]::FromSeconds(200)
        $nextUplinkValidation=[TimeSpan]::Zero
        $null=$watcher.TakePending()
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $route=New-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -NextHop '0.0.0.0' -PolicyStore ActiveStore -ErrorAction Stop
        try {
            do {
                Start-Sleep -Seconds 2
                $now=200+$timer.Elapsed.TotalSeconds
                & $runPass
            } until ($checks.Count -or $timer.Elapsed.TotalSeconds -ge 6)
            Assert-True ($checks.Count -eq 1 -and ($checks[0]-200) -lt 7) 'a real route notification schedules dispatcher validation before the periodic round'
        } finally { $route | Remove-NetRoute -Confirm:$false }
    }
} finally { $watcher.Dispose() }
Write-Output 'PASS: IPv4 notification subscription, prompt dispatcher revalidation, bounded debounce, and independent periodic recovery.'
