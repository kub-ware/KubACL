using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace KubACL;

internal sealed record ScanIssue(string Path, string Description);

internal sealed class FolderEntry(string path)
{
    public string Path { get; } = path;
    public string Name { get; } = System.IO.Path.GetFileName(path) is { Length: > 0 } name ? name : path;
    public List<FolderEntry> Children { get; } = [];
    public byte[]? Descriptor { get; set; }
    public string? ReadError { get; set; }
}

internal sealed record FolderScan(FolderEntry Root, string? Server, List<FolderEntry> Folders, List<ScanIssue> Issues)
{
    private readonly ConcurrentDictionary<SecurityIdentifier, string> names = new();

    public string ResolveName(SecurityIdentifier sid) => names.GetOrAdd(sid, key => AccountNames.Resolve(key, Server));
}

internal static class FolderScanner
{
    public static FolderScan Scan(string path, IProgress<int> progress, CancellationToken cancellation)
    {
        string rootPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var directory = new DirectoryInfo(rootPath);
        if (!directory.Attributes.HasFlag(FileAttributes.Directory))
            throw new IOException("Der angegebene Pfad ist kein Ordner.");

        var root = new FolderEntry(directory.FullName);
        var scan = new FolderScan(root, FindServer(rootPath), [], []);
        var pending = new Stack<(DirectoryInfo Directory, FolderEntry Entry)>();
        pending.Push((directory, root));
        var stopwatch = Stopwatch.StartNew();

        while (pending.TryPop(out var current))
        {
            cancellation.ThrowIfCancellationRequested();
            var entry = current.Entry;
            scan.Folders.Add(entry);
            if (stopwatch.ElapsedMilliseconds >= 150)
            {
                progress.Report(scan.Folders.Count);
                stopwatch.Restart();
            }

            try
            {
                entry.Descriptor = ReadDescriptor(entry.Path);
            }
            catch (Win32Exception error)
            {
                entry.ReadError = $"Berechtigungen konnten nicht gelesen werden. {error.Message}";
                scan.Issues.Add(new(entry.Path, entry.ReadError));
            }

            // Leave nested junctions and symbolic links out of the scan to avoid loops and crossing roots.
            var children = new List<DirectoryInfo>();
            try
            {
                foreach (var child in current.Directory.EnumerateDirectories())
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (child.Attributes.HasFlag(FileAttributes.ReparsePoint))
                        scan.Issues.Add(new(child.FullName, "Verknüpfung oder Bereitstellungspunkt übersprungen."));
                    else
                        children.Add(child);
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                scan.Issues.Add(new(entry.Path, $"Unterordner konnten nicht vollständig gelesen werden. {error.Message}"));
            }

            children.Sort((left, right) => StringComparer.OrdinalIgnoreCase.Compare(left.Name, right.Name));
            foreach (var child in children)
                entry.Children.Add(new(child.FullName));
            for (int index = children.Count - 1; index >= 0; --index)
                pending.Push((children[index], entry.Children[index]));
        }

        return scan;
    }

    private static byte[] ReadDescriptor(string path)
    {
        const int fileObject = 1;
        const uint ownerGroupAndDacl = 0x07;
        uint result = GetNamedSecurityInfo(path, fileObject, ownerGroupAndDacl, 0, 0, 0, 0, out nint descriptor);
        if (result != 0)
            throw new Win32Exception((int)result);

        try
        {
            var bytes = new byte[(int)GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return bytes;
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    private static string? FindServer(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            path = @"\\" + path[8..];
        else if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
            path = path[4..];

        if (path.Length >= 2 && path[1] == ':')
        {
            uint length = 512;
            var remoteName = new char[length];
            int result = WNetGetConnection(path[..2], remoteName, ref length);
            if (result == 234) // ERROR_MORE_DATA
            {
                remoteName = new char[length];
                result = WNetGetConnection(path[..2], remoteName, ref length);
            }
            if (result == 0)
                path = new string(remoteName).TrimEnd('\0');
        }

        return path.StartsWith(@"\\", StringComparison.Ordinal) ? path[2..].Split('\\', 2)[0] : null;
    }

    [DllImport("advapi32.dll", EntryPoint = "GetNamedSecurityInfoW", CharSet = CharSet.Unicode)]
    private static extern uint GetNamedSecurityInfo(string name, int type, uint information, nint owner,
        nint group, nint dacl, nint sacl, out nint descriptor);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(nint descriptor);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint memory);

    [DllImport("mpr.dll", EntryPoint = "WNetGetConnectionW", CharSet = CharSet.Unicode)]
    private static extern int WNetGetConnection(string localName, [Out] char[] remoteName, ref uint length);
}

internal static class AccountNames
{
    public static string Resolve(SecurityIdentifier sid, string? server, string? fallback = null)
    {
        if (server is not null && TryResolveRemote(sid, server) is { } remoteName)
            return remoteName;

        try
        {
            return sid.Translate(typeof(NTAccount)).Value;
        }
        catch (IdentityNotMappedException)
        {
            return string.IsNullOrWhiteSpace(fallback) ? sid.Value : fallback;
        }
    }

    private static string? TryResolveRemote(SecurityIdentifier sid, string server)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        uint nameLength = 0, domainLength = 0;
        LookupAccountSid(server, bytes, null, ref nameLength, null, ref domainLength, out _);
        if (nameLength == 0)
            return null;

        var name = new char[nameLength];
        var domain = new char[domainLength];
        if (!LookupAccountSid(server, bytes, name, ref nameLength, domain, ref domainLength, out _))
            return null;

        string domainName = new string(domain).TrimEnd('\0');
        string accountName = new string(name).TrimEnd('\0');
        return domainName.Length > 0 ? $"{domainName}\\{accountName}" : accountName;
    }

    [DllImport("advapi32.dll", EntryPoint = "LookupAccountSidW", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupAccountSid(string server, byte[] sid, [Out] char[]? name,
        ref uint nameLength, [Out] char[]? domain, ref uint domainLength, out uint use);
}
