using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace DeviceConnect.DesktopTest
{
    // Windows x64 only. Use the real chooser and verify its focused edit before sending any path input.
    public static class FilePicker
    {
        public const string Title = "Open signed simulator package";
        private const string OwnerTitle = "Synthetic first-run setup";
        private const uint KeyUp = 0x0002;
        private const uint Unicode = 0x0004;
        private delegate bool WindowCallback(IntPtr window, IntPtr state);

        [DllImport("user32.dll")] private static extern bool EnumWindows(WindowCallback callback, IntPtr state);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] private static extern IntPtr GetWindow(IntPtr window, uint command);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr window, StringBuilder value, int length);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassName(IntPtr window, StringBuilder value, int length);
        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
        [DllImport("user32.dll")] private static extern bool IsChild(IntPtr window, IntPtr child);
        [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr window);
        [DllImport("user32.dll")] private static extern int GetDlgCtrlID(IntPtr window);
        [DllImport("user32.dll")] private static extern bool GetGUIThreadInfo(uint thread, ref GuiThreadInfo info);
        [DllImport("user32.dll")] private static extern uint SendInput(uint count, Input[] inputs, int size);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, IntPtr capacity, StringBuilder buffer,
            uint flags, uint timeout, out UIntPtr result);

        public static IntPtr FindOwned(uint pid)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((window, state) =>
            {
                if (!IsOwned(window, pid))
                    return true;
                found = window;
                return false;
            }, IntPtr.Zero);
            return found;
        }

        public static bool TryFocus(uint pid, IntPtr dialog)
        {
            if (!IsOwned(dialog, pid))
                return false;
            if (GetForegroundWindow() != dialog)
                SetForegroundWindow(dialog);
            return IsForeground(pid, dialog);
        }

        public static bool FocusFileName(uint pid, IntPtr dialog)
        {
            // The Windows English File name mnemonic is Alt+N.
            return IsForeground(pid, dialog) && Send(
                Event(0x12, 0, 0), Event(0x4E, 0, 0), Event(0x4E, 0, KeyUp), Event(0x12, 0, KeyUp));
        }

        public static IntPtr FocusedEdit(uint pid, IntPtr dialog)
        {
            if (!IsForeground(pid, dialog))
                return IntPtr.Zero;
            var info = new GuiThreadInfo { Size = (uint)Marshal.SizeOf(typeof(GuiThreadInfo)) };
            uint ignored;
            var thread = GetWindowThreadProcessId(dialog, out ignored);
            if (!GetGUIThreadInfo(thread, ref info) || !IsChild(dialog, info.Focus) || WindowClass(info.Focus) != "Edit")
                return IntPtr.Zero;
            return GetWindowThreadProcessId(info.Focus, out ignored) != 0 && ignored == pid ? info.Focus : IntPtr.Zero;
        }

        public static bool HasFileNameControlId(IntPtr dialog, IntPtr edit)
        {
            for (var window = edit; window != IntPtr.Zero && IsChild(dialog, window); window = GetParent(window))
            {
                var id = GetDlgCtrlID(window);
                if (id == 1148 || id == 1152 || WindowClass(window) == "FileNameControlHost")
                    return true;
                if (window == edit && id == 1001)
                {
                    var parentClass = WindowClass(GetParent(edit));
                    if (parentClass == "ComboBox" || parentClass == "ComboBoxEx32")
                        return true;
                }
            }
            return false;
        }

        public static bool TypePath(uint pid, IntPtr dialog, IntPtr edit, string path)
        {
            if (path.Length < 1 || path.Length > 1024 || FocusedEdit(pid, dialog) != edit || edit == IntPtr.Zero)
                return false;

            var input = new List<Input>
            {
                Event(0x11, 0, 0), Event(0x41, 0, 0), Event(0x41, 0, KeyUp), Event(0x11, 0, KeyUp)
            };
            foreach (var character in path)
            {
                input.Add(Event(0, character, Unicode));
                input.Add(Event(0, character, Unicode | KeyUp));
            }
            return FocusedEdit(pid, dialog) == edit && Send(input.ToArray());
        }

        public static bool MatchesPath(uint pid, IntPtr dialog, IntPtr edit, string path)
        {
            if (edit == IntPtr.Zero || FocusedEdit(pid, dialog) != edit)
                return false;
            var text = new StringBuilder(1026);
            UIntPtr ignored;
            return SendMessageTimeout(edit, 0x000D, (IntPtr)text.Capacity, text, 0x0002, 1000, out ignored) != IntPtr.Zero &&
                String.Equals(text.ToString(), path, StringComparison.Ordinal);
        }

        public static bool Submit(uint pid, IntPtr dialog, IntPtr edit, string path)
        {
            return MatchesPath(pid, dialog, edit, path) && FocusedEdit(pid, dialog) == edit &&
                Send(Event(0x0D, 0, 0), Event(0x0D, 0, KeyUp));
        }

        private static bool IsForeground(uint pid, IntPtr dialog)
        {
            return GetForegroundWindow() == dialog && IsOwned(dialog, pid);
        }

        private static bool IsOwned(IntPtr window, uint pid)
        {
            uint actual;
            if (window == IntPtr.Zero || GetWindowThreadProcessId(window, out actual) == 0 || actual != pid ||
                !IsWindowVisible(window) || WindowClass(window) != "#32770" || WindowTitle(window) != Title)
                return false;
            var owner = GetWindow(window, 4); // GW_OWNER
            return owner != IntPtr.Zero && GetWindowThreadProcessId(owner, out actual) != 0 &&
                actual == pid && WindowTitle(owner) == OwnerTitle;
        }

        private static string WindowClass(IntPtr window)
        {
            var value = new StringBuilder(64);
            GetClassName(window, value, value.Capacity);
            return value.ToString();
        }

        private static string WindowTitle(IntPtr window)
        {
            var value = new StringBuilder(96);
            GetWindowText(window, value, value.Capacity);
            return value.ToString();
        }

        private static bool Send(params Input[] inputs)
        {
            return Marshal.SizeOf(typeof(Input)) == 40 && SendInput((uint)inputs.Length, inputs, 40) == inputs.Length;
        }

        private static Input Event(ushort key, ushort scan, uint flags)
        {
            return new Input { Type = 1, Keyboard = new Keyboard { Key = key, Scan = scan, Flags = flags } };
        }

        [StructLayout(LayoutKind.Explicit, Size = 40)]
        private struct Input
        {
            [FieldOffset(0)] public uint Type;
            [FieldOffset(8)] public Keyboard Keyboard;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Keyboard
        {
            public ushort Key, Scan;
            public uint Flags, Time;
            public UIntPtr ExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct GuiThreadInfo
        {
            public uint Size, Flags;
            public IntPtr Active, Focus, Capture, MenuOwner, MoveSize, Caret;
            public int Left, Top, Right, Bottom;
        }
    }
}
