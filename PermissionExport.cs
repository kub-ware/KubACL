using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;

namespace KubACL;

internal static class PermissionExport
{
    private static readonly string[] AclHeaders =
        ["Ordner", "Besitzer", "Benutzer oder Gruppe", "SID", "Typ", "Rechte", "Ursprung", "Gilt für", "Hinweis"];
    private static readonly string[] FilteredHeaders =
        ["Ordner", "Benutzer oder Gruppe", "SID", "NTFS-Zugriff"];

    private const string HtmlLightTheme = """
        color-scheme: light;
        --page: #f0f4f6;
        --text: #172b3b;
        --surface: #fff;
        --line: #d8e2e7;
        --control-border: #a9bec8;
        --muted: #536773;
        --accent: #00665e;
        --selected: #e1f5ee;
        --selected-border: #80b3a5;
        --heading: #eaf1f4;
        --stripe: #f7fafb;
        """;

    private const string HtmlDarkTheme = """
        color-scheme: dark;
        --page: #111a21;
        --text: #e5eef2;
        --surface: #1a2832;
        --line: #3a5160;
        --control-border: #708a97;
        --muted: #b2c6d0;
        --accent: #8ce0c2;
        --selected: #1b3d3a;
        --selected-border: #5b9f90;
        --heading: #263b48;
        --stripe: #20313c;
        """;

    public static int Write(string path, FolderScan scan, FolderEntry scope, Account? account, FilterResult? filter,
        IProgress<(int Position, int Total)> progress, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if ((account is null) != (filter is null))
            throw new ArgumentException("Der Kontofilter für den Export ist unvollständig.");

        bool csv = Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".csv" => true,
            ".html" or ".htm" => false,
            _ => throw new ArgumentException("Für den Export bitte die Dateiendung .csv oder .html verwenden."),
        };

        string scopePrefix = DirectoryPrefix(scope.Path);
        bool InScope(string candidate) =>
            candidate.Equals(scope.Path, StringComparison.Ordinal) || candidate.StartsWith(scopePrefix, StringComparison.Ordinal);

        var folders = filter is null
            ? scan.Folders.Where(folder => InScope(folder.Path)).Select(folder => (Folder: folder, Match: (FolderMatch?)null)).ToList()
            : filter.Matches.Where(match => InScope(match.Folder.Path)).Select(match => (match.Folder, Match: (FolderMatch?)match)).ToList();
        string[] headers = filter is null ? AclHeaders : FilteredHeaders;
        int issueCount = scan.Issues.Count(issue => InScope(issue.Path)) +
            (filter?.Issues.Count(issue => InScope(issue.Path)) ?? 0);

        string destination = Path.GetFullPath(path);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".kubacl-{Guid.NewGuid():N}.tmp");
        bool overwrite = File.Exists(destination);
        bool removeTemporary = false;
        var stopwatch = Stopwatch.StartNew();
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                removeTemporary = true;
                // The BOM lets Excel detect UTF-8 when a CSV is opened directly.
                using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: csv));
                if (csv)
                    WriteCsvRow(writer, headers);
                else
                    WriteHtmlStart(writer, scope, account, folders.Count, issueCount);

                var openFolders = new Stack<string>();
                for (int index = 0; index < folders.Count; index++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    int position = index + 1;
                    if (position == 1 || position == folders.Count || stopwatch.ElapsedMilliseconds >= 150)
                    {
                        progress.Report((position, folders.Count));
                        stopwatch.Restart();
                    }

                    var (folder, match) = folders[index];
                    if (!csv)
                        WriteHtmlFolderStart(writer, folder, scope, scopePrefix, openFolders, headers.AsSpan(1));

                    if (match is not null && account is not null)
                    {
                        string rights = DirectoryRights.Summary(match.Mask, includeIndividualRights: false);
                        WriteRow(writer, csv, [folder.Path, account.Name, account.Sid.Value, rights]);
                    }
                    else
                    {
                        WriteAclRows(writer, csv, scan, folder);
                    }

                    if (!csv)
                        writer.WriteLine("</tbody></table></div>");
                }

                if (!csv)
                {
                    while (openFolders.TryPop(out _))
                        writer.WriteLine("</details>");
                    WriteHtmlEnd(writer);
                }
            }

            cancellation.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite);
            removeTemporary = false;
            return folders.Count;
        }
        finally
        {
            if (removeTemporary)
            {
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    // Preserve the original export failure or cancellation.
                }
            }
        }
    }

    private static void WriteAclRows(TextWriter writer, bool csv, FolderScan scan, FolderEntry folder)
    {
        PermissionDetails details;
        try
        {
            details = PermissionDetails.Load(scan, folder, null, includeIndividualRights: false);
        }
        catch (Exception error) when (error is ArgumentException or Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
            details = new("", $"Berechtigungen konnten nicht dargestellt werden. {error.Message}", []);
        }

        if (details.Rows.Count == 0)
        {
            WriteRow(writer, csv, [folder.Path, details.Owner, "", "", "", "", "", "", details.Message]);
            return;
        }

        foreach (var row in details.Rows)
        {
            WriteRow(writer, csv, [folder.Path, details.Owner, row.Account, row.Sid, row.Effect, row.Rights,
                row.Origin, row.AppliesTo, details.Message]);
        }
    }

    private static void WriteRow(TextWriter writer, bool csv, string[] values)
    {
        if (csv)
            WriteCsvRow(writer, values);
        else
            WriteHtmlRow(writer, values.AsSpan(1), header: false);
    }

    private static void WriteCsvRow(TextWriter writer, string[] values)
    {
        for (int index = 0; index < values.Length; index++)
        {
            if (index > 0)
                writer.Write(';');

            string value = values[index];
            ReadOnlySpan<char> trimmed = value.AsSpan().TrimStart();
            writer.Write('"');
            if ((value.Length > 0 && value[0] is ('\t' or '\r' or '\n')) ||
                (!trimmed.IsEmpty && trimmed[0] is ('=' or '+' or '-' or '@')))
            {
                writer.Write('\'');
            }
            writer.Write(value.Replace("\"", "\"\""));
            writer.Write('"');
        }
        writer.WriteLine();
    }

    private static string DirectoryPrefix(string path) =>
        Path.EndsInDirectorySeparator(path) ? path : path + Path.DirectorySeparatorChar;

    private static void WriteHtmlStart(TextWriter writer, FolderEntry scope, Account? account, int folderCount, int issueCount)
    {
        writer.WriteLine($$"""
            <!doctype html>
            <html lang="de"><head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>KubACL · NTFS-Berechtigungen</title>
            <style>
            :root { {{HtmlLightTheme}} }
            :root[data-theme="dark"] { {{HtmlDarkTheme}} }
            @media (prefers-color-scheme: dark) {
              :root:not([data-theme]) { {{HtmlDarkTheme}} }
            }
            body { margin: 0; background: var(--page); color: var(--text); font: 15px/1.45 "Segoe UI", system-ui, sans-serif; }
            main { max-width: 120rem; padding: 1.5rem; margin: auto; }
            .report-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: .6rem; margin-bottom: .7rem; }
            h1 { margin: 0; font-size: 1.7rem; }
            p { margin: .35rem 0; overflow-wrap: anywhere; }
            [hidden] { display: none !important; }
            .toolbar { display: flex; flex-wrap: wrap; gap: .6rem; align-items: end; margin-top: 1.25rem; }
            .search-field { display: grid; gap: .2rem; flex: 1 1 16rem; max-width: 30rem; font-weight: 600; }
            .toolbar input, .toolbar button, .theme-toggle { font: inherit; color: inherit; min-height: 2.4rem; box-sizing: border-box;
                                                             border: 1px solid var(--control-border); border-radius: .4rem;
                                                             background: var(--surface); padding: .35rem .7rem; }
            .toolbar input { width: 100%; font-weight: 400; }
            .toolbar input::placeholder { color: var(--muted); }
            .toolbar button, .theme-toggle { cursor: pointer; font-weight: 600; }
            .toolbar button:hover, .theme-toggle:hover, .theme-toggle[aria-pressed="true"] {
              background: var(--selected); border-color: var(--selected-border);
            }
            .toolbar output { color: var(--muted); align-self: center; }
            .tree { margin-top: 1.25rem; }
            .folder { margin-block: .5rem; }
            .folder > .folder { margin-inline-start: .7rem; padding-inline-start: .65rem; border-inline-start: 1px solid var(--line); }
            summary { background: var(--surface); border: 1px solid var(--line); border-radius: .4rem; cursor: pointer;
                      font-weight: 600; padding: .5rem .7rem; overflow-wrap: anywhere; }
            summary::marker { color: var(--accent); }
            .folder[open] > summary { background: var(--selected); border-color: var(--selected-border); }
            summary:focus-visible, .permissions:focus-visible, .toolbar :is(input, button):focus-visible, .theme-toggle:focus-visible {
              outline: 2px solid var(--accent); outline-offset: 2px;
            }
            .permissions { overflow-x: auto; margin: .45rem 0 .7rem; border: 1px solid var(--line); border-radius: .4rem; }
            table { width: 100%; border-collapse: collapse; background: var(--surface); }
            .acl table { min-width: 64rem; }
            .filtered table { min-width: 34rem; }
            th, td { text-align: left; vertical-align: top; padding: .55rem .7rem; white-space: nowrap;
                     border-bottom: 1px solid var(--line); }
            th { background: var(--heading); }
            .acl td:last-child { white-space: normal; min-width: 10rem; overflow-wrap: anywhere; }
            tbody tr:nth-child(even) { background: var(--stripe); }
            @media print {
              :root[data-theme], :root:not([data-theme]) { {{HtmlLightTheme}} }
              body { background: #fff; font-size: 9pt; }
              main { padding: 0; }
              .toolbar, .theme-toggle { display: none; }
              .permissions { overflow: visible; }
              .acl table, .filtered table { min-width: 0; }
              th, td { white-space: normal; padding: .3rem; }
              tr { break-inside: avoid; }
            }
            </style></head><body><main>
            <header class="report-header">
              <h1>NTFS-Berechtigungen</h1>
              <button id="theme-toggle" class="theme-toggle" type="button" aria-pressed="false" hidden>Dunkelmodus</button>
            </header>
            """);
        writer.WriteLine($"<p><strong>Ordner</strong> {WebUtility.HtmlEncode(scope.Path)}</p>");
        writer.WriteLine($"<p><strong>Kontofilter</strong> {WebUtility.HtmlEncode(account?.Name ?? "Alle Benutzer und Gruppen")}</p>");
        writer.WriteLine($"<p><strong>Exportierte Ordner</strong> {folderCount:N0}</p>");
        if (issueCount > 0)
            writer.WriteLine($"<p><strong>Hinweise zur Vollständigkeit im Exportbereich</strong> {issueCount:N0}</p>");
        if (folderCount == 0)
            writer.WriteLine("<p>Im gewählten Bereich gibt es keine Treffer für den aktuellen Filter.</p>");
        writer.WriteLine("""
            <div id="report-tools" class="toolbar" hidden>
              <label class="search-field" for="report-search">Bericht filtern
                <input id="report-search" type="search" placeholder="Ordnerpfad, Konto oder Recht" autocomplete="off">
              </label>
              <button id="expand-folders" type="button">Alle aufklappen</button>
              <button id="collapse-folders" type="button">Alle zuklappen</button>
              <output id="report-search-status" for="report-search" aria-live="polite"></output>
            </div>
            """);
        string reportType = account is null ? "acl" : "filtered";
        writer.WriteLine($"<section id=\"folder-tree\" class=\"tree {reportType}\" aria-label=\"Ordnerbaum\">");
    }

    private static void WriteHtmlFolderStart(TextWriter writer, FolderEntry folder, FolderEntry scope, string scopePrefix,
        Stack<string> openFolders, ReadOnlySpan<string> headers)
    {
        // Scan and filter results are already ordered depth-first. A filtered report can skip ancestors.
        while (openFolders.TryPeek(out string? ancestor) && !folder.Path.StartsWith(ancestor, StringComparison.Ordinal))
        {
            openFolders.Pop();
            writer.WriteLine("</details>");
        }

        bool isScope = folder == scope;
        string prefix = openFolders.TryPeek(out string? parent) ? parent : scopePrefix;
        string label = isScope ? scope.Name : folder.Path[prefix.Length..];
        writer.WriteLine(isScope ? "<details class=\"folder\" open>" : "<details class=\"folder\">");
        writer.WriteLine($"<summary title=\"{WebUtility.HtmlEncode(folder.Path)}\">{WebUtility.HtmlEncode(label)}</summary>");
        openFolders.Push(DirectoryPrefix(folder.Path));

        writer.WriteLine("<div class=\"permissions\" tabindex=\"0\" aria-label=\"Berechtigungen\"><table><thead>");
        WriteHtmlRow(writer, headers, header: true);
        writer.WriteLine("</thead><tbody>");
    }

    private static void WriteHtmlRow(TextWriter writer, ReadOnlySpan<string> values, bool header)
    {
        writer.Write("<tr>");
        string tag = header ? "th" : "td";
        foreach (string value in values)
        {
            writer.Write(header ? "<th scope=\"col\">" : "<td>");
            writer.Write(WebUtility.HtmlEncode(value));
            writer.Write($"</{tag}>");
        }
        writer.WriteLine("</tr>");
    }

    private static void WriteHtmlEnd(TextWriter writer)
    {
        writer.WriteLine("""
            </section></main>
            <script>
            (() => {
              const themeButton = document.getElementById("theme-toggle");
              const page = document.documentElement;
              const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");

              function darkModeActive() {
                const chosenTheme = page.getAttribute("data-theme");
                return chosenTheme === null ? systemTheme.matches : chosenTheme === "dark";
              }

              function updateThemeButton() {
                themeButton.setAttribute("aria-pressed", String(darkModeActive()));
              }

              themeButton.addEventListener("click", () => {
                page.setAttribute("data-theme", darkModeActive() ? "light" : "dark");
                updateThemeButton();
              });
              systemTheme.addEventListener("change", updateThemeButton);
              updateThemeButton();
              themeButton.hidden = false;

              const folders = Array.from(document.getElementById("folder-tree").querySelectorAll("details.folder"));
              if (folders.length === 0) return;

              const search = document.getElementById("report-search");
              const status = document.getElementById("report-search-status");
              const count = new Intl.NumberFormat("de-DE");
              let index;
              let previouslyOpen = null;
              let pendingSearch = null;

              function searchEntry(folder) {
                const summary = folder.firstElementChild;
                const permissions = summary.nextElementSibling;
                return {
                  folder, permissions,
                  path: summary.title.toLowerCase(),
                  rows: Array.from(permissions.querySelectorAll("tbody tr"), row => ({
                    row,
                    text: Array.from(row.cells, cell => cell.textContent).join(" ").toLowerCase()
                  }))
                };
              }

              function applySearch() {
                clearTimeout(pendingSearch);
                pendingSearch = null;
                const query = search.value.trim().toLowerCase();
                if (!query) {
                  if (previouslyOpen === null) return;

                  for (const { folder, permissions, rows } of index) {
                    folder.hidden = permissions.hidden = false;
                    folder.open = previouslyOpen.has(folder);
                    for (const { row } of rows) row.hidden = false;
                  }
                  previouslyOpen = null;
                  status.textContent = "";
                  return;
                }

                index ??= folders.map(searchEntry);
                previouslyOpen ??= new Set(folders.filter(folder => folder.open));
                const terms = query.split(/\s+/);
                const ancestors = new Set();
                let matches = 0;

                // Walk from children to parents so every match keeps its path through the tree visible.
                for (let i = index.length - 1; i >= 0; i--) {
                  const { folder, permissions, path, rows } = index[i];
                  const remaining = terms.filter(term => !path.includes(term));
                  let folderMatches = remaining.length === 0;
                  for (const { row, text } of rows) {
                    const rowMatches = remaining.every(term => text.includes(term));
                    row.hidden = !rowMatches;
                    folderMatches ||= rowMatches;
                  }

                  const ancestor = ancestors.has(folder);
                  permissions.hidden = !folderMatches;
                  folder.hidden = !folderMatches && !ancestor;
                  folder.open = ancestor;
                  if (!folder.hidden) ancestors.add(folder.parentElement);
                  if (folderMatches) matches++;
                }

                const unit = folders.length === 1 ? " Ordner" : " Ordnern";
                status.textContent = count.format(matches) + " von " + count.format(folders.length) + unit;
              }

              function setExpansion(open) {
                if (pendingSearch !== null) applySearch();
                for (const folder of folders) {
                  if (!folder.hidden) folder.open = open;
                }
              }

              document.getElementById("expand-folders").addEventListener("click", () => setExpansion(true));
              document.getElementById("collapse-folders").addEventListener("click", () => setExpansion(false));
              search.addEventListener("input", () => {
                clearTimeout(pendingSearch);
                pendingSearch = setTimeout(applySearch, 160);
              });
              document.getElementById("report-tools").hidden = false;
            })();
            </script>
            </body></html>
            """);
    }
}
