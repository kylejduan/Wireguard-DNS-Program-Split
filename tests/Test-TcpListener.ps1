# SPDX-License-Identifier: GPL-3.0-or-later
param([Parameter(Mandatory)] [string] $RepositoryRoot)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-True([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

. (Join-Path $RepositoryRoot 'src\powershell\Common.ps1')

# Ephemeral fixtures only. A CIM fallback must not hide a broken native query.
$udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
$any = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Any, 0))
try {
    $udpPort = $udp.Client.LocalEndPoint.Port
    Assert-True ((Get-ProgramSplitLoopbackOwnerMatch $PID $udpPort) -eq $true) 'IP Helper finds the real UDP owner'
    Assert-True (Test-ProgramSplitOwnedUdpEndpoint $PID $udpPort) 'owned loopback UDP endpoint passes'
    Assert-True ((Get-ProgramSplitLoopbackOwnerMatch ($PID + 1) $udpPort) -eq $false) 'foreign UDP owner fails'
    Assert-True ((Get-ProgramSplitLoopbackOwnerMatch $PID $any.Client.LocalEndPoint.Port) -eq $false) 'wildcard UDP is not loopback'
} finally { $udp.Dispose(); $any.Dispose() }
Assert-True ((Get-ProgramSplitLoopbackOwnerMatch $PID $udpPort) -eq $false) 'UDP ownership is rechecked after close'

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    Assert-True ((Get-ProgramSplitLoopbackOwnerMatch $PID $port -Tcp) -eq $true) 'IP Helper finds the real TCP listener'
    Assert-True ((Get-ProgramSplitLoopbackOwnerMatch ($PID + 1) $port -Tcp) -eq $false) 'foreign TCP owner fails'
    Assert-True (Test-ProgramSplitOwnedTcpListener -ProcessId $PID -Port $port) 'real owned listener accepts connections'
    Assert-True (-not (Test-ProgramSplitOwnedTcpListener -ProcessId 0 -Port $port)) 'foreign listener is rejected'
    $listener.Stop()
    Assert-True (-not (Test-ProgramSplitOwnedTcpListener -ProcessId $PID -Port $port)) 'closed listener is rejected'

    # Reproduce State=0 metadata independently of the host build. An owned endpoint
    # without a listener still must fail, so metadata alone can never pass the probe.
    $listener.Start()
    $script:testListenerPort = $listener.LocalEndpoint.Port
    # Simulate unavailable native tables. The fallback still requires the right owner and a live connection.
    function Get-ProgramSplitLoopbackOwnerMatch { param($ProcessId, $Port, [switch] $Tcp) return $null }
    function Get-NetUDPEndpoint {
        param($LocalAddress, $LocalPort, $ErrorAction)
        if ($LocalAddress -eq '127.0.0.1' -and $LocalPort -eq 53) { [pscustomobject]@{ OwningProcess = $PID } }
    }
    Assert-True (Test-ProgramSplitOwnedUdpEndpoint $PID) 'CIM fallback accepts the loopback UDP owner'
    Assert-True (-not (Test-ProgramSplitOwnedUdpEndpoint ($PID + 1))) 'CIM fallback rejects a foreign UDP owner'
    function Get-NetTCPConnection {
        param($LocalAddress, $LocalPort, $ErrorAction)
        [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = $LocalPort; OwningProcess = $PID; State = 0; RemoteAddress='0.0.0.0'; RemotePort=0 }
    }
    Assert-True (Test-ProgramSplitOwnedTcpListener -ProcessId $PID -Port $script:testListenerPort) 'unknown state does not reject a working owned listener'
    Assert-True (-not (Test-ProgramSplitOwnedTcpListener -ProcessId 0 -Port $script:testListenerPort)) 'unknown state still requires the right process'
    $listener.Stop()
    Assert-True (-not (Test-ProgramSplitOwnedTcpListener -ProcessId $PID -Port $script:testListenerPort)) 'stale owned metadata cannot pass after listener closes'
    Remove-Item Function:\Get-NetTCPConnection
    Write-Output 'PASS: IPv4 UDP/TCP ownership, fallback, foreign owner, closed socket, unknown state and stale metadata.'
} finally { $listener.Stop() }
