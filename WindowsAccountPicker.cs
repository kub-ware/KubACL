using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.Principal;

namespace KubACL;

internal sealed record Account(SecurityIdentifier Sid, string Name, bool IsGroup);

internal static class WindowsAccountPicker
{
    private static readonly Guid PickerClass = new("17d6ccd8-3b7b-11d2-b9e0-00c04fd8dbf7");

    public static Account? Pick(nint owner, string? server)
    {
        const uint targetComputer = 0x01;
        const uint joinedDomains = 0x02 | 0x04;
        const uint otherDomains = 0x08 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200;
        const uint startingScope = 0x01;
        const uint returnSidPath = 0x10;
        const uint returnBuiltInPath = 0x20;
        const uint defaultUsersAndGroups = 0x40 | 0x80;
        const uint directoryUsersAndSecurityGroups = 0x02 | 0x04 | 0x08 | 0x20 | 0x80 | 0x200;
        const uint localUsersAndSecurityGroups = 0x80000037;
        const uint scopeFlags = returnSidPath | returnBuiltInPath | defaultUsersAndGroups;

        ScopeInfo[] scopes =
        [
            new(targetComputer, scopeFlags | startingScope, directoryUsersAndSecurityGroups, localUsersAndSecurityGroups),
            new(joinedDomains | otherDomains, scopeFlags, directoryUsersAndSecurityGroups, localUsersAndSecurityGroups),
        ];

        var picker = (IDsObjectPicker)Activator.CreateInstance(Type.GetTypeFromCLSID(PickerClass, true)!)!;
        nint attribute = 0;
        nint target = 0;
        try
        {
            attribute = Marshal.StringToCoTaskMemUni("objectSid");
            target = Marshal.StringToCoTaskMemUni(server);
            Initialize(picker, scopes, target, attribute);
            int result = picker.InvokeDialog(owner, out IDataObject? data);
            Marshal.ThrowExceptionForHR(result);
            if (data is null)
                return null;

            try
            {
                return ReadSelection(data, server);
            }
            finally
            {
                Marshal.ReleaseComObject(data);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(target);
            Marshal.FreeCoTaskMem(attribute);
            Marshal.ReleaseComObject(picker);
        }
    }

    private static unsafe void Initialize(IDsObjectPicker picker, ScopeInfo[] scopes, nint target, nint attribute)
    {
        fixed (ScopeInfo* scope = scopes)
        {
            var info = new InitInfo
            {
                Size = (uint)sizeof(InitInfo),
                Target = target,
                ScopeCount = (uint)scopes.Length,
                Scopes = (nint)scope,
                AttributeCount = 1,
                AttributeNames = (nint)(&attribute),
            };
            Marshal.ThrowExceptionForHR(picker.Initialize(ref info));
        }
    }

    private static Account? ReadSelection(IDataObject data, string? server)
    {
        var format = new FORMATETC
        {
            cfFormat = unchecked((short)RegisterClipboardFormat("CFSTR_DSOP_DS_SELECTION_LIST")),
            dwAspect = DVASPECT.DVASPECT_CONTENT,
            lindex = -1,
            tymed = TYMED.TYMED_HGLOBAL,
        };
        data.GetData(ref format, out STGMEDIUM medium);
        try
        {
            nint list = GlobalLock(medium.unionmember);
            if (list == 0)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            try
            {
                if (Marshal.ReadInt32(list) == 0)
                    return null;

                // DS_SELECTION_LIST starts with two ULONGs followed by the first DS_SELECTION.
                var selection = Marshal.PtrToStructure<Selection>(list + 8);
                string name = Marshal.PtrToStringUni(selection.Name) ?? "";
                string objectClass = Marshal.PtrToStringUni(selection.ObjectClass) ?? "";
                string path = Marshal.PtrToStringUni(selection.Path) ?? "";
                string upn = Marshal.PtrToStringUni(selection.Upn) ?? "";

                SecurityIdentifier sid;
                if (Marshal.ReadInt32(list, 4) > 0 && selection.Attributes != 0 &&
                    Marshal.GetObjectForNativeVariant(selection.Attributes) is byte[] bytes)
                {
                    sid = new SecurityIdentifier(bytes, 0);
                }
                else
                {
                    // The WinNT provider can return VT_EMPTY for objectSid. Use the scoped name then.
                    sid = ResolvePickerName(path, upn, name, server);
                }

                return new Account(sid, AccountNames.Resolve(sid, server, name),
                    !objectClass.Equals("user", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                GlobalUnlock(medium.unionmember);
            }
        }
        finally
        {
            ReleaseStgMedium(ref medium);
        }
    }

    private static SecurityIdentifier ResolvePickerName(string path, string upn, string name, string? server)
    {
        const string sidPrefix = "LDAP://<SID=";
        if (path.StartsWith(sidPrefix, StringComparison.OrdinalIgnoreCase) && path.EndsWith('>'))
            return new SecurityIdentifier(Convert.FromHexString(path.AsSpan(sidPrefix.Length, path.Length - sidPrefix.Length - 1)), 0);

        string account = upn.Length > 0 ? upn : name;
        if (path.StartsWith("WinNT://", StringComparison.OrdinalIgnoreCase))
        {
            var parts = path[8..].Split('/');
            if (parts.Length >= 2)
                account = $"{parts[^2]}\\{parts[^1].Split(',')[0]}";
        }
        else if (upn.Length == 0 && (path.StartsWith("LDAP://", StringComparison.OrdinalIgnoreCase) ||
                                    path.StartsWith("GC://", StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException($"Für das Verzeichnisobjekt {name} lieferte Windows keine eindeutige SID.");
        }

        uint length = 0;
        uint domainLength = 0;
        LookupAccountName(server, account, null, ref length, null, ref domainLength, out _);
        if (length == 0)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        var bytes = new byte[(int)length];
        var domain = new char[(int)domainLength];
        if (!LookupAccountName(server, account, bytes, ref length, domain, ref domainLength, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return new SecurityIdentifier(bytes, 0);
    }

    [ComImport, Guid("0c87e64e-3b7a-11d2-b9e0-00c04fd8dbf7"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IDsObjectPicker
    {
        [PreserveSig] int Initialize(ref InitInfo info);
        [PreserveSig] int InvokeDialog(nint owner, [MarshalAs(UnmanagedType.Interface)] out IDataObject? data);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ScopeInfo(uint type, uint flags, uint directoryFilter, uint localFilter)
    {
        public uint Size = (uint)Marshal.SizeOf<ScopeInfo>();
        public uint Type = type;
        public uint Flags = flags;
        public uint BothModes = directoryFilter;
        public uint MixedModeOnly;
        public uint NativeModeOnly;
        public uint Downlevel = localFilter;
        public nint Controller;
        public nint Path;
        public int Result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct InitInfo
    {
        public uint Size;
        public nint Target;
        public uint ScopeCount;
        public nint Scopes;
        public uint Options;
        public uint AttributeCount;
        public nint AttributeNames;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Selection
    {
        public nint Name;
        public nint Path;
        public nint ObjectClass;
        public nint Upn;
        public nint Attributes;
        public uint ScopeType;
    }

    [DllImport("user32.dll", EntryPoint = "RegisterClipboardFormatW", CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormat(string format);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint GlobalLock(nint handle);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalUnlock(nint handle);

    [DllImport("ole32.dll")]
    private static extern void ReleaseStgMedium(ref STGMEDIUM medium);

    [DllImport("advapi32.dll", EntryPoint = "LookupAccountNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupAccountName(string? server, string name, [Out] byte[]? sid,
        ref uint length, [Out] char[]? domain, ref uint domainLength, out uint use);
}
