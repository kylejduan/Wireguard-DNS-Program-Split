# SPDX-License-Identifier: GPL-3.0-or-later
# Compare with a trusted checkout of v0.6.4 in a fresh Windows PowerShell process.
# The optional stack comparison reads the running service, local NRPT and routes.
param(
    [Parameter(Mandatory)] [string] $BaselineRoot,
    [switch] $IncludeRunningStack,
    [string] $RepositoryRoot = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Measure-Pair([string] $Check, [scriptblock] $Before, [scriptblock] $After, [int] $Count) {
    $expected = & $Before
    if (-not $expected -or (& $After) -ne $expected) { throw "$Check warm-up mismatch" }
    $blocks = @($Before, $After)
    for ($round = 0; $round -lt 6; ++$round) {
        foreach ($index in @(($round % 2), (1 - ($round % 2)))) {
            $block = $blocks[$index]
            $watch = [Diagnostics.Stopwatch]::StartNew()
            for ($i = 0; $i -lt $Count; ++$i) {
                if ((& $block) -ne $expected) { throw "$Check result changed" }
            }
            $watch.Stop()
            [pscustomobject]@{
                Check = $Check
                Round = $round + 1
                Version = @('baseline', 'candidate')[$index]
                ElapsedMsPerCheck = $watch.Elapsed.TotalMilliseconds / $Count
            }
            if ($Check -eq 'Sockets') {
                while ($tcp.Pending()) { $tcp.AcceptTcpClient().Dispose() }
            }
            Start-Sleep -Milliseconds 100
        }
    }
}

function Read-ControllerFunction([string] $Root, [string] $Name) {
    # Extract a definition without starting either controller.
    $path = Join-Path $Root 'src\powershell\Controller.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
    $node = $ast.Find({
        param($item)
        $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -eq $Name
    }, $true)
    [scriptblock]::Create($node.Extent.Text)
}

function Read-EnabledCheck([string] $Root) {
    $path = Join-Path $Root 'src\powershell\Controller.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
    $node = $ast.Find({
        param($item)
        $item -is [Management.Automation.Language.AssignmentStatementAst] -and $item.Left.Extent.Text -eq '$desired'
    }, $true)
    [scriptblock]::Create($node.Extent.Text + [Environment]::NewLine + '$desired')
}

# Extract only the initial policy-file guard. Never execute physical recovery.
function Read-PolicyGuard([string] $Root) {
    $path = Join-Path $Root 'src\powershell\NetworkRecovery.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
    $node = $ast.Find({
        param($item)
        $item -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $item.Name -eq 'Test-ProgramSplitPhysicalRecovery'
    }, $true)
    $test = $node.Body.EndBlock.Statements[0].Clauses[0].Item1.Extent.Text
    [scriptblock]::Create('param($Root)' + [Environment]::NewLine + $test)
}

. (Join-Path $BaselineRoot 'src\powershell\Common.ps1')
$beforeTcp = ${function:Test-ProgramSplitOwnedTcpListener}
$beforeClear = ${function:Clear-ProgramSplitStoppedMarker}
$beforeRoute = ${function:Get-ProgramSplitPhysicalDefault}
. (Join-Path $RepositoryRoot 'src\powershell\Common.ps1')
$udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
$tcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $udpPort = $udp.Client.LocalEndPoint.Port
    $tcp.Start()
    $tcpPort = $tcp.LocalEndpoint.Port
    Measure-Pair 'Sockets' {
        $endpoint = Get-NetUDPEndpoint -LocalAddress '127.0.0.1' -LocalPort $udpPort -ErrorAction SilentlyContinue |
            Where-Object { $_.OwningProcess -eq $PID }
        $endpoint -and (& $beforeTcp -ProcessId $PID -Port $tcpPort)
    } {
        (Test-ProgramSplitOwnedUdpEndpoint -ProcessId $PID -Port $udpPort) -and
            (Test-ProgramSplitOwnedTcpListener -ProcessId $PID -Port $tcpPort)
    } 3
} finally {
    $tcp.Stop()
    $udp.Dispose()
}

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wgps-markers-' + [guid]::NewGuid())
$enabledFile = Join-Path $fixture 'enabled'
$stoppedFile = Join-Path $fixture 'stack-stopped'
[IO.Directory]::CreateDirectory($fixture) | Out-Null
try {
    [IO.File]::WriteAllText($enabledFile, 'enabled')
    $beforeEnabled = Read-EnabledCheck $BaselineRoot
    $afterEnabled = Read-EnabledCheck $RepositoryRoot
    $beforePolicy = Read-PolicyGuard $BaselineRoot
    $afterPolicy = Read-PolicyGuard $RepositoryRoot
    $afterClear = ${function:Clear-ProgramSplitStoppedMarker}
    Measure-Pair 'ControllerFiles' {
        if (-not (& $beforeEnabled) -or -not (& $beforePolicy $fixture)) { return $false }
        & $beforeClear -Path $stoppedFile
        return $true
    } {
        if (-not (& $afterEnabled) -or -not (& $afterPolicy $fixture)) { return $false }
        & $afterClear -Path $stoppedFile
        return $true
    } 50
} finally {
    Remove-Item -LiteralPath $fixture -Recurse -Force
}

if (-not $IncludeRunningStack) { return }
Measure-Pair 'PhysicalRoute' {
    (& $beforeRoute -AdapterName WireGuardSplit).InterfaceIndex
} {
    (Get-ProgramSplitPhysicalDefault -AdapterName WireGuardSplit).InterfaceIndex
} 3

$state = Join-Path ([IO.Path]::GetTempPath()) ('wgps-bench-' + [guid]::NewGuid())
$configuration = [pscustomobject]@{
    ServiceName = 'WireGuardTunnel$WireGuardSplit'
    NrptDisplayName = 'WireGuard Program Split local dispatcher'
}
$activeFile = Join-Path $state 'active'
$tunnelRetryFile = Join-Path $state 'tunnel-retry'
$filtersInstalledFile = Join-Path $state 'wfp-filters.installed'
$dispatcherSupervisedFile = Join-Path $state 'dns-dispatcher.supervised'
[IO.Directory]::CreateDirectory($state) | Out-Null
try {
    foreach ($path in @($activeFile, $filtersInstalledFile, $dispatcherSupervisedFile, (Join-Path $state 'dns-etw-session.txt'))) {
        [IO.File]::WriteAllText($path, 'fixture')
    }
    . (Read-ControllerFunction $RepositoryRoot 'Test-OwnedNrptRulePresent')
    . (Read-ControllerFunction $BaselineRoot 'Get-StackState')
    $beforeStack = ${function:Get-StackState}
    . (Read-ControllerFunction $RepositoryRoot 'Get-StackState')
    if ((& $beforeStack) -ne 'Active') { throw 'Expected an active local stack' }
    Measure-Pair 'Stack' $beforeStack ${function:Get-StackState} 40
} finally {
    Remove-Item -LiteralPath $state -Recurse -Force
}
