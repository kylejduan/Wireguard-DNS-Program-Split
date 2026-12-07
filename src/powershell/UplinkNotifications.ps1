# SPDX-License-Identifier: GPL-3.0-or-later
function New-ProgramSplitUplinkNotifications {
    if (-not ('ProgramSplit.UplinkNotifications' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
namespace ProgramSplit {
    public sealed class UplinkNotifications : IDisposable {
        // Only the controller thread handles network state or calls PowerShell. Concurrent
        // notifications coalesce into one bit, including while a previous check is running.
        private int pending;
        private readonly Callback callback;
        private IntPtr interfaces, addresses, routes;

        private delegate void Callback(IntPtr context, IntPtr row, int notificationType);
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint NotifyIpInterfaceChange(ushort family, Callback callback, IntPtr context, byte initial, out IntPtr handle);
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint NotifyUnicastIpAddressChange(ushort family, Callback callback, IntPtr context, byte initial, out IntPtr handle);
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint NotifyRouteChange2(ushort family, Callback callback, IntPtr context, byte initial, out IntPtr handle);
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint CancelMibChangeNotify2(IntPtr handle);

        public UplinkNotifications() {
            const ushort AF_INET = 2;
            callback = delegate { Interlocked.Exchange(ref pending, 1); };
            try {
                Check(NotifyIpInterfaceChange(AF_INET, callback, IntPtr.Zero, 0, out interfaces));
                Check(NotifyUnicastIpAddressChange(AF_INET, callback, IntPtr.Zero, 0, out addresses));
                Check(NotifyRouteChange2(AF_INET, callback, IntPtr.Zero, 0, out routes));
            } catch {
                Dispose();
                throw;
            }
        }

        private static void Check(uint status) {
            if (status != 0) throw new Win32Exception((int)status);
        }
        public bool TakePending() { return Interlocked.Exchange(ref pending, 0) != 0; }

        private static void Cancel(ref IntPtr handle) {
            if (handle != IntPtr.Zero) {
                CancelMibChangeNotify2(handle);
                handle = IntPtr.Zero;
            }
        }
        public void Dispose() {
            // Cancellation runs outside the callback and waits for callbacks in progress.
            Cancel(ref routes);
            Cancel(ref addresses);
            Cancel(ref interfaces);
            GC.KeepAlive(callback);
        }
    }
}
'@
    }
    return [ProgramSplit.UplinkNotifications]::new()
}

function Invoke-ProgramSplitScheduledHealth($Changes) {
    $now = Get-ControllerElapsed
    if ($now - $script:lastHealth -ge [TimeSpan]::FromSeconds(30)) {
        # The full check covers pending changes. A change during it stays latched.
        if ($Changes) { $null = $Changes.TakePending() }
        Invoke-ProgramSplitHealthRound
        $script:lastHealth = Get-ControllerElapsed
    } elseif ($Changes -and $now -ge $script:nextUplinkValidation -and $Changes.TakePending()) {
        try { Invoke-DispatcherValidation }
        catch {
            # Only a verified binding change takes the existing in-place reload path here.
            # All other failures are diagnosed on the independent full-health schedule.
            if ($_.Exception.Data['ProgramSplitStage'] -eq 'Transport' -and
                $_.Exception.Message -like '*physical route, source address, or DNS resolver changed*') {
                Write-ControllerLog ("IPv4 notification triggered direct DNS revalidation: " + $_.Exception.Message)
                Invoke-HealthFailure $_
            }
        }
        $script:nextUplinkValidation = (Get-ControllerElapsed) + [TimeSpan]::FromSeconds(4)
    }
}
