using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace KubACL;

internal sealed record FolderMatch(FolderEntry Folder, string RelativePath, uint Mask)
{
    public string Rights => DirectoryRights.Summary(Mask);
    public string RightsDetails => DirectoryRights.Details(Mask);
}

internal sealed record FilterResult(List<FolderMatch> Matches, List<ScanIssue> Issues);

internal sealed record PermissionRow(string Account, string Sid, string Effect, string Rights,
    string RightsDetails, string Origin, string AppliesTo, bool MatchesSelection)
{
    public string AccountDetails => Sid.Length > 0 ? $"{Account}\n{Sid}" : Account;
}

internal sealed record PermissionDetails(string Owner, string Message, List<PermissionRow> Rows)
{
    public static PermissionDetails Load(FolderScan scan, FolderEntry folder, Account? selected, bool includeIndividualRights = true)
    {
        if (folder.Descriptor is null)
            return new("", folder.ReadError ?? "Berechtigungen konnten nicht gelesen werden.", []);

        var security = new RawSecurityDescriptor(folder.Descriptor, 0);
        string owner = security.Owner is { } ownerSid ? scan.ResolveName(ownerSid) : "Unbekannt";
        if (security.DiscretionaryAcl is not { } acl)
            return new(owner, "Offene DACL: Windows gewährt Zugriff über die DACL an alle Konten.", []);

        var rows = new List<PermissionRow>();
        foreach (GenericAce entry in acl)
        {
            string origin = entry.IsInherited ? "Geerbt" : "Explizit";
            if (entry is not KnownAce rule)
            {
                rows.Add(new("Unbekannt", "", entry.AceType.ToString(), "—", "", origin, Scope(entry), false));
                continue;
            }

            SecurityIdentifier sid = rule.SecurityIdentifier;
            string effect = (rule as QualifiedAce)?.AceQualifier switch
            {
                AceQualifier.AccessAllowed => "Zulassen",
                AceQualifier.AccessDenied => "Verweigern",
                _ => entry.AceType.ToString(),
            };
            uint mask = unchecked((uint)rule.AccessMask);
            rows.Add(new(scan.ResolveName(sid), sid.Value, effect, DirectoryRights.Summary(mask, includeIndividualRights),
                includeIndividualRights ? DirectoryRights.Details(mask) : "", origin, Scope(entry),
                selected is not null && sid.Equals(selected.Sid)));
        }

        string message = rows.Count == 0 ? "Die DACL enthält keine Einträge." : "";
        return new(owner, message, rows);
    }

    private static string Scope(GenericAce entry)
    {
        var targets = new List<string>();
        if (!entry.AceFlags.HasFlag(AceFlags.InheritOnly))
            targets.Add("Ordner");
        if (entry.AceFlags.HasFlag(AceFlags.ContainerInherit))
            targets.Add("Unterordner");
        if (entry.AceFlags.HasFlag(AceFlags.ObjectInherit))
            targets.Add("Dateien");
        string suffix = entry.AceFlags.HasFlag(AceFlags.NoPropagateInherit) ? " (eine Ebene)" : "";
        if (entry is QualifiedAce { IsCallback: true })
            suffix += " (bedingt)";
        return targets.Count == 0 ? "—" : string.Join(", ", targets) + suffix;
    }
}

internal static class DirectoryRights
{
    public const uint FullControl = 0x001F01FF;
    public const uint Synchronize = 0x00100000;
    private const uint GenericRead = 0x00120089;
    private const uint GenericWrite = 0x00120116;
    private const uint GenericExecute = 0x001200A0;
    private const uint Modify = GenericRead | GenericWrite | GenericExecute | 0x00010000;
    private const uint ListAndTraverse = GenericRead | GenericExecute;

    private static readonly (uint Mask, string Name)[] Names =
    [
        (0x000001, "Ordnerinhalt auflisten"),
        (0x000002, "Dateien erstellen"),
        (0x000004, "Unterordner erstellen"),
        (0x000008, "Erweiterte Attribute lesen"),
        (0x000010, "Erweiterte Attribute schreiben"),
        (0x000020, "Ordner durchsuchen"),
        (0x000040, "Unterordner und Dateien löschen"),
        (0x000080, "Attribute lesen"),
        (0x000100, "Attribute schreiben"),
        (0x010000, "Löschen"),
        (0x020000, "Berechtigungen lesen"),
        (0x040000, "Berechtigungen ändern"),
        (0x080000, "Besitz übernehmen"),
        (Synchronize, "Synchronisieren"),
    ];

    public static uint ExpandGeneric(uint mask)
    {
        uint expanded = mask & 0x0FFFFFFF;
        if ((mask & 0x80000000) != 0) expanded |= GenericRead;
        if ((mask & 0x40000000) != 0) expanded |= GenericWrite;
        if ((mask & 0x20000000) != 0) expanded |= GenericExecute;
        if ((mask & 0x10000000) != 0) expanded |= FullControl;
        return expanded;
    }

    public static string Summary(uint mask, bool includeIndividualRights = true) => (ExpandGeneric(mask) & ~Synchronize) switch
    {
        0 when mask == 0 => "Keine",
        0 when includeIndividualRights => "Synchronisieren",
        FullControl & ~Synchronize => "Vollzugriff",
        Modify & ~Synchronize => "Ändern",
        ListAndTraverse & ~Synchronize => "Lesen und Ausführen",
        GenericRead & ~Synchronize => "Lesen",
        GenericWrite & ~Synchronize => "Schreiben",
        _ when includeIndividualRights => string.Join(", ", IndividualNames(mask & ~Synchronize)),
        _ => "Spezielle Berechtigungen",
    };

    public static string Details(uint mask) => $"{string.Join("\n", IndividualNames(mask))}\nZugriffsmaske 0x{mask:X8}";

    private static IEnumerable<string> IndividualNames(uint mask)
    {
        uint expanded = ExpandGeneric(mask);
        foreach (var (flag, name) in Names)
            if ((expanded & flag) != 0)
                yield return name;
        uint remaining = expanded & ~FullControl;
        if (remaining != 0)
            yield return $"Weitere Rechte 0x{remaining:X8}";
    }
}

internal static class PermissionFilter
{
    public static FilterResult Run(FolderScan scan, Account account, IProgress<int> progress, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        using var access = new AccessEvaluator(account, useCurrentToken: scan.Server is null);
        var result = new FilterResult([], []);
        var stopwatch = Stopwatch.StartNew();
        int total = scan.Folders.Count;
        for (int index = 0; index < total; index++)
        {
            cancellation.ThrowIfCancellationRequested();
            int position = index + 1;
            if (position == 1 || position == total || stopwatch.ElapsedMilliseconds >= 150)
            {
                progress.Report(position);
                stopwatch.Restart();
            }

            var folder = scan.Folders[index];
            if (folder.Descriptor is null)
                continue;

            try
            {
                uint mask = access.GrantedRights(folder.Descriptor);
                if ((mask & ~DirectoryRights.Synchronize) != 0)
                {
                    string relativePath = Path.GetRelativePath(scan.Root.Path, folder.Path);
                    result.Matches.Add(new(folder, relativePath == "." ? "(Startordner)" : relativePath, mask));
                }
            }
            catch (Exception error) when (error is Win32Exception or NotSupportedException)
            {
                result.Issues.Add(new(folder.Path, $"Zugriff konnte nicht bewertet werden. {error.Message}"));
            }
        }
        return result;
    }
}

internal sealed class AccessEvaluator : IDisposable
{
    private readonly ResourceManagerHandle manager;
    private readonly ClientContextHandle context;

    public AccessEvaluator(Account account, bool useCurrentToken)
    {
        const uint noAudit = 1;
        const uint skipTokenGroups = 2;

        if (!AuthzInitializeResourceManager(noAudit, 0, 0, 0, null, out manager))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            using var current = WindowsIdentity.GetCurrent();
            if (useCurrentToken && !account.IsGroup && current.User is { } currentSid && account.Sid.Equals(currentSid))
            {
                if (!AuthzInitializeContextFromToken(0, current.AccessToken, manager, 0, default, 0, out context))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            else
            {
                var bytes = new byte[account.Sid.BinaryLength];
                account.Sid.GetBinaryForm(bytes, 0);
                uint flags = account.IsGroup ? skipTokenGroups : 0;
                if (!AuthzInitializeContextFromSid(flags, bytes, manager, 0, default, 0, out context))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }
        catch
        {
            manager.Dispose();
            throw;
        }
    }

    public unsafe uint GrantedRights(byte[] descriptor)
    {
        var security = new RawSecurityDescriptor(descriptor, 0);
        if (security.DiscretionaryAcl is not { } acl)
            return DirectoryRights.FullControl;

        bool remapped = false;
        foreach (GenericAce entry in acl)
        {
            if (entry.AceFlags.HasFlag(AceFlags.InheritOnly))
                continue;
            if (entry is not QualifiedAce rule || rule.IsCallback ||
                entry is ObjectAce { ObjectAceFlags: var flags } && flags.HasFlag(ObjectAceFlags.ObjectAceTypePresent))
                throw new NotSupportedException("Die DACL enthält bedingte oder objektspezifische Einträge.");

            uint mask = unchecked((uint)rule.AccessMask);
            uint mapped = DirectoryRights.ExpandGeneric(mask);
            if (mapped != mask)
            {
                rule.AccessMask = unchecked((int)mapped);
                remapped = true;
            }
        }

        if (remapped)
        {
            descriptor = new byte[security.BinaryLength];
            security.GetBinaryForm(descriptor, 0);
        }

        const uint maximumAllowed = 0x02000000;
        var request = new AccessRequest { DesiredAccess = maximumAllowed };
        uint granted = 0, audit = 0, error = 0;
        var reply = new AccessReply { Count = 1, Granted = &granted, SaclEvaluation = &audit, Error = &error };
        if (!AuthzAccessCheck(0, context, ref request, 0, descriptor, 0, 0, ref reply, 0))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (error == 5) // ERROR_ACCESS_DENIED in the per-result reply is a completed check.
            return 0;
        if (error != 0)
            throw new Win32Exception((int)error);
        return granted & DirectoryRights.FullControl;
    }

    public void Dispose()
    {
        context.Dispose();
        manager.Dispose();
    }

    private sealed class ResourceManagerHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ResourceManagerHandle() : base(true) { }
        protected override bool ReleaseHandle() => AuthzFreeResourceManager(handle);
    }

    private sealed class ClientContextHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ClientContextHandle() : base(true) { }
        protected override bool ReleaseHandle() => AuthzFreeContext(handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AccessRequest
    {
        public uint DesiredAccess;
        public nint PrincipalSelf;
        public nint ObjectTypes;
        public uint ObjectTypeCount;
        public nint OptionalArguments;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct AccessReply
    {
        public uint Count;
        public uint* Granted;
        public uint* SaclEvaluation;
        public uint* Error;
    }

    [DllImport("authz.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuthzInitializeResourceManager(uint flags, nint accessCheck, nint computeGroups,
        nint freeGroups, string? name, out ResourceManagerHandle manager);

    [DllImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuthzInitializeContextFromSid(uint flags, byte[] sid, ResourceManagerHandle manager,
        nint expires, Luid identifier, nint groups, out ClientContextHandle context);

    [DllImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuthzInitializeContextFromToken(uint flags, SafeAccessTokenHandle token, ResourceManagerHandle manager,
        nint expires, Luid identifier, nint groups, out ClientContextHandle context);

    [DllImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuthzAccessCheck(uint flags, ClientContextHandle context, ref AccessRequest request, nint audit,
        byte[] descriptor, nint optionalDescriptors, uint optionalCount, ref AccessReply reply, nint results);

    [DllImport("authz.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuthzFreeResourceManager(nint manager);

    [DllImport("authz.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuthzFreeContext(nint context);
}
