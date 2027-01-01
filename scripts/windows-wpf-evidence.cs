using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace DeviceConnect.DesktopTest
{
    public static class WpfEvidence
    {
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out Rect bounds);
        [DllImport("user32.dll")] private static extern bool PrintWindow(IntPtr window, IntPtr target, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassName(IntPtr window, StringBuilder value, int length);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr window, StringBuilder value, int length);

        [StructLayout(LayoutKind.Sequential)]
        private struct Rect { public int Left, Top, Right, Bottom; }

        public static string Save(IntPtr window, uint pid, string title, string output)
        {
            if (!IsExactForeground(window, pid, title))
                return "WPF_WINDOW_IDENTITY_OR_FOREGROUND_UNVERIFIED";
            Rect bounds;
            if (!GetWindowRect(window, out bounds))
                return "WPF_WINDOW_BOUNDS_UNAVAILABLE";
            var width = bounds.Right - bounds.Left;
            var height = bounds.Bottom - bounds.Top;
            if (width < 200 || width > 4096 || height < 100 || height > 2160)
                return "WPF_WINDOW_BOUNDS_UNSUPPORTED";

            using (var bitmap = new Bitmap(width, height, PixelFormat.Format24bppRgb))
            using (var graphics = Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Black);
                var target = graphics.GetHdc();
                bool rendered;
                try
                {
                    // PW_RENDERFULLCONTENT requests the composited window. No screen-copy fallback.
                    rendered = PrintWindow(window, target, 2);
                }
                finally { graphics.ReleaseHdc(target); }
                if (!IsExactForeground(window, pid, title))
                    return "WPF_WINDOW_CHANGED_DURING_CAPTURE";
                if (!rendered || !ContainsContent(bitmap))
                    return "WPF_RENDERER_RETURNED_NO_CONTENT";

                var temporary = output + ".tmp";
                try
                {
                    using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        bitmap.Save(stream, ImageFormat.Png);
                    File.Move(temporary, output);
                }
                finally { File.Delete(temporary); }
                return "CAPTURED";
            }
        }

        private static bool ContainsContent(Bitmap bitmap)
        {
            // Check the window interior so blank rendering with a system title bar does not count.
            var colors = new HashSet<int>();
            var bright = 0;
            for (var y = bitmap.Height / 5; y < bitmap.Height * 9 / 10; y += 6)
            for (var x = bitmap.Width / 12; x < bitmap.Width * 11 / 12; x += 6)
            {
                var pixel = bitmap.GetPixel(x, y);
                colors.Add(pixel.ToArgb());
                if (Math.Max(pixel.R, Math.Max(pixel.G, pixel.B)) > 100)
                    bright++;
            }
            return colors.Count >= 12 && bright >= 12;
        }

        private static bool IsExactForeground(IntPtr window, uint pid, string title)
        {
            uint actual;
            if (window == IntPtr.Zero || GetForegroundWindow() != window || !IsWindowVisible(window) ||
                GetWindowThreadProcessId(window, out actual) == 0 || actual != pid)
                return false;
            var value = new StringBuilder(256);
            if (GetClassName(window, value, value.Capacity) == 0 ||
                !value.ToString().StartsWith("HwndWrapper[", StringComparison.Ordinal))
                return false;
            value.Clear();
            return GetWindowText(window, value, value.Capacity) != 0 && value.ToString() == title;
        }
    }
}
