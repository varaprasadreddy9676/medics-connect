[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'WINDOWS_DESKTOP_BLOCKED_PLATFORM: Use a supported Windows x64 test session.'
}
if (-not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
    throw 'WINDOWS_DESKTOP_BLOCKED_SESSION: Launch the test from an already signed-in interactive Windows desktop.'
}

if (-not ('DeviceConnect.DesktopTest.InteractiveSession' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace DeviceConnect.DesktopTest
{
    public static class InteractiveSession
    {
        [DllImport("user32.dll")]
        private static extern IntPtr GetProcessWindowStation();

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        private static extern IntPtr GetThreadDesktop(uint threadId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);

        [DllImport("user32.dll")]
        private static extern bool CloseDesktop(IntPtr desktop);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool GetUserObjectInformation(
            IntPtr handle, int index, StringBuilder buffer, uint bytes, out uint needed);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
        private static extern bool WTSQuerySessionInformation(
            IntPtr server, uint session, int info, out IntPtr buffer, out uint bytes);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr buffer);

        private static bool HasName(IntPtr handle, string name)
        {
            var buffer = new StringBuilder(128);
            uint needed;
            return handle != IntPtr.Zero && GetUserObjectInformation(handle, 2, buffer, 256, out needed) &&
                String.Equals(buffer.ToString(), name, StringComparison.OrdinalIgnoreCase);
        }

        public static bool HasUnlockedInputDesktop()
        {
            if (!IsConnected() || !HasName(GetProcessWindowStation(), "WinSta0") ||
                !HasName(GetThreadDesktop(GetCurrentThreadId()), "Default"))
                return false;
            var active = OpenInputDesktop(0, false, 0x0001); // DESKTOP_READOBJECTS
            if (active == IntPtr.Zero)
                return false;
            try { return HasName(active, "Default"); }
            finally { CloseDesktop(active); }
        }

        private static bool IsConnected()
        {
            const int connectState = 8;
            const int active = 0;
            IntPtr buffer;
            uint bytes;
            if (!WTSQuerySessionInformation(IntPtr.Zero, UInt32.MaxValue, connectState, out buffer, out bytes))
                return false;
            try { return buffer != IntPtr.Zero && bytes >= 4 && Marshal.ReadInt32(buffer) == active; }
            finally { WTSFreeMemory(buffer); }
        }
    }
}
'@
}
if (-not [DeviceConnect.DesktopTest.InteractiveSession]::HasUnlockedInputDesktop()) {
    throw 'WINDOWS_DESKTOP_BLOCKED_INPUT: The active input desktop is locked, disconnected, or inaccessible.'
}
Write-Host 'Windows GUI prerequisite passed. The test can access the existing interactive input desktop.'
