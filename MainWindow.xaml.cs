using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;
using Microsoft.Win32;

namespace KubACL;

public partial class MainWindow : Window
{
    private FolderScan? scan;
    private FilterResult? filtered;
    private Account? account;
    private CancellationTokenSource? operation;
    private int detailRequest;

    public MainWindow()
    {
        InitializeComponent();
        if (Application.Current is App app)
            ThemeToggle.IsChecked = app.Appearance == AppAppearance.Dark;
    }

    private void ThemeToggleClick(object sender, RoutedEventArgs e)
    {
        if (Application.Current is App app)
        {
            var appearance = ThemeToggle.IsChecked == true ? AppAppearance.Dark : AppAppearance.Light;
            ThemeToggle.ToolTip = app.SetAppearance(appearance)
                ? "Zwischen Hell und Dunkel wechseln"
                : "Das Farbschema ist aktiv. Beim Speichern der Einstellung ist ein Fehler aufgetreten.";
        }
    }

    private async void BrowseClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Startordner für die NTFS-Analyse auswählen" };
        if (scan is not null)
            dialog.InitialDirectory = scan.Root.Path;
        if (dialog.ShowDialog(this) == true)
        {
            FolderPath.Text = dialog.FolderName;
            await ScanAsync();
        }
    }

    private async void ScanClick(object sender, RoutedEventArgs e) => await ScanAsync();

    private async void FolderPathKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            await ScanAsync();
        }
    }

    private async Task ScanAsync()
    {
        if (operation is not null)
            return;

        string path = FolderPath.Text.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(path))
        {
            StatusText.Text = "Bitte einen Startordner wählen oder eingeben.";
            FolderPath.Focus();
            return;
        }

        using var cancellation = BeginOperation("Ordner werden analysiert …");
        var progress = new Progress<int>(count => UpdateProgress(cancellation, $"{count:N0} Ordner erfasst …"));
        try
        {
            FolderScan result = await Task.Run(() => FolderScanner.Scan(path, progress, cancellation.Token), cancellation.Token);
            cancellation.Token.ThrowIfCancellationRequested();
            scan = result;
            account = null;
            filtered = null;
            FolderPath.Text = result.Root.Path;
            DisplayFolders();
        }
        catch (OperationCanceledException)
        {
            RestorePath();
            StatusText.Text = "Analyse abgebrochen.";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            RestorePath();
            ShowError("Der Startordner konnte nicht analysiert werden.", error);
        }
        finally
        {
            EndOperation();
        }
    }

    private async void PickClick(object sender, RoutedEventArgs e)
    {
        if (scan is null || operation is not null)
            return;

        Account? selected;
        try
        {
            selected = WindowsAccountPicker.Pick(new WindowInteropHelper(this).Handle, scan.Server);
        }
        catch (Exception error) when (error is COMException or Win32Exception or ArgumentException or FormatException)
        {
            ShowError("Die Windows-Kontoauswahl konnte nicht abgeschlossen werden.", error);
            return;
        }
        if (selected is null)
            return;

        FolderScan current = scan;
        using var cancellation = BeginOperation("NTFS-Prüfung wird vorbereitet …");
        int total = current.Folders.Count;
        var progress = new Progress<int>(position => UpdateFolderProgress(cancellation, position, total));
        try
        {
            FilterResult result = await Task.Run(() => PermissionFilter.Run(current, selected, progress, cancellation.Token), cancellation.Token);
            cancellation.Token.ThrowIfCancellationRequested();
            account = selected;
            filtered = result;
            DisplayFolders();
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "Auswertung abgebrochen.";
        }
        catch (Win32Exception error)
        {
            ShowError($"Windows konnte die NTFS-Prüfung für {selected.Name} nicht starten.", error);
        }
        finally
        {
            EndOperation();
        }
    }

    private void ResetClick(object sender, RoutedEventArgs e)
    {
        account = null;
        filtered = null;
        DisplayFolders();
        UpdateButtons();
    }

    private FolderEntry? SelectedFolder => filtered is null
        ? FolderTree.SelectedItem as FolderEntry
        : (MatchList.SelectedItem as FolderMatch)?.Folder;

    private void ExportMenuClick(object sender, RoutedEventArgs e)
    {
        var menu = ExportButton.ContextMenu;
        menu.PlacementTarget = ExportButton;
        menu.IsOpen = true;
    }

    private void ExportMenuOpened(object sender, RoutedEventArgs e) => ExportSelectionItem.IsEnabled = SelectedFolder is not null;

    private async void ExportSelectedClick(object sender, RoutedEventArgs e) => await ExportAsync(SelectedFolder);

    private async void ExportRootClick(object sender, RoutedEventArgs e) => await ExportAsync(scan?.Root);

    private async Task ExportAsync(FolderEntry? scope)
    {
        if (scan is not { } current || scope is null || operation is not null)
            return;

        var dialog = new SaveFileDialog
        {
            Title = "NTFS-Berechtigungen exportieren",
            FileName = "KubACL",
            Filter = "CSV-Datei (*.csv)|*.csv|HTML-Bericht (*.html)|*.html",
            DefaultExt = ".csv",
            AddExtension = true,
            OverwritePrompt = true,
        };
        if (dialog.ShowDialog(this) != true)
            return;

        string destination = dialog.FileName;
        Account? selected = account;
        FilterResult? filter = filtered;
        using var cancellation = BeginOperation("Export wird vorbereitet …");
        var progress = new Progress<(int Position, int Total)>(step =>
            UpdateFolderProgress(cancellation, step.Position, step.Total, prefix: "Export · "));
        try
        {
            int count = await Task.Run(() => PermissionExport.Write(destination, current, scope, selected, filter,
                progress, cancellation.Token), cancellation.Token);
            string countText = count == 1 ? "1 Ordner" : $"{count:N0} Ordner";
            StatusText.Text = $"{countText} exportiert · {Path.GetFileName(destination)}";
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "Export abgebrochen.";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ShowError("Die Exportdatei konnte nicht gespeichert werden.", error);
        }
        finally
        {
            EndOperation();
        }
    }

    private void DisplayFolders()
    {
        if (scan is null)
            return;

        FolderScan current = scan;
        if (filtered is not null && account is not null)
        {
            FolderTree.Visibility = Visibility.Collapsed;
            FolderTree.ItemsSource = null;
            FolderHeading.Text = "Ordner mit Zugriff";
            FolderCount.Text = $"{filtered.Matches.Count:N0} / {current.Folders.Count:N0}";
            FilterDescription.Text = account.IsGroup ? $"{account.Name} · Gruppen-SID" : $"{account.Name} · Benutzer inklusive Gruppen";
            FilterDescription.ToolTip = account.IsGroup
                ? $"{account.Sid}\nAusgewertet werden Einträge für diese Gruppen-SID, einschließlich geerbter Einträge."
                : $"{account.Sid}\nDie Prüfung verwendet die Gruppenmitgliedschaften, die Windows auf diesem Rechner für das gewählte Konto ermittelt.";
            MatchList.Visibility = Visibility.Visible;
            MatchList.ItemsSource = filtered.Matches;
            FolderPlaceholder.Text = "Für das ausgewählte Konto wurde kein Ordner mit NTFS-Zugriff gefunden.";
            FolderPlaceholder.Visibility = filtered.Matches.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (filtered.Matches.Count > 0)
                MatchList.SelectedIndex = 0;
            else
                QueueDetails(null, null);
            StatusText.Text = $"{filtered.Matches.Count:N0} von {current.Folders.Count:N0} Ordnern mit NTFS-Zugriff";
        }
        else
        {
            MatchList.Visibility = Visibility.Collapsed;
            MatchList.ItemsSource = null;
            FolderHeading.Text = "Ordner";
            FolderCount.Text = $"{current.Folders.Count:N0}";
            FilterDescription.Text = "Alle Benutzer und Gruppen";
            FilterDescription.ToolTip = null;
            FolderPlaceholder.Visibility = Visibility.Collapsed;
            FolderTree.Visibility = Visibility.Visible;
            FolderTree.ItemsSource = new[] { current.Root };
            QueueDetails(current.Root, null);
            Dispatcher.InvokeAsync(() =>
            {
                if (scan == current && filtered is null && FolderTree.SelectedItem is null &&
                    FolderTree.ItemContainerGenerator.ContainerFromItem(current.Root) is TreeViewItem root)
                {
                    root.IsExpanded = true;
                    root.IsSelected = true;
                }
            }, DispatcherPriority.Loaded);
            StatusText.Text = $"{current.Folders.Count:N0} Ordner erfasst";
        }

        int issueCount = IssueCount;
        if (issueCount > 0)
        {
            StatusText.Text += issueCount == 1 ? " · 1 Hinweis" : $" · {issueCount:N0} Hinweise";
            IssuesButton.Content = $"_Hinweise ({issueCount:N0})";
        }
    }

    private void TreeSelectionChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (FolderTree.Visibility == Visibility.Visible)
            QueueDetails(e.NewValue as FolderEntry, null);
    }

    private void MatchSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (MatchList.Visibility == Visibility.Visible)
        {
            var match = MatchList.SelectedItem as FolderMatch;
            QueueDetails(match?.Folder, match);
        }
    }

    private async void QueueDetails(FolderEntry? folder, FolderMatch? match)
    {
        int request = ++detailRequest;
        DetailPath.Text = folder?.Path ?? "";
        OwnerLabel.Visibility = Visibility.Collapsed;
        PermissionGrid.Visibility = Visibility.Collapsed;
        PermissionGrid.ItemsSource = null;
        EffectivePanel.Visibility = match is null ? Visibility.Collapsed : Visibility.Visible;
        EffectiveRights.Text = match is null ? "" : $"NTFS-Zugriff · {match.Rights}";
        EffectiveRights.ToolTip = match?.RightsDetails;
        DetailMessage.Visibility = Visibility.Visible;
        if (folder is null || scan is not { } current)
        {
            DetailMessage.Text = "Einen Ordner auswählen, um seine Rechte zu sehen.";
            return;
        }

        DetailMessage.Text = "Berechtigungen werden geladen …";
        Account? selected = account;
        try
        {
            PermissionDetails details = await Task.Run(() => PermissionDetails.Load(current, folder, selected));
            if (request != detailRequest)
                return;

            OwnerLabel.Text = $"Besitzer · {details.Owner}";
            OwnerLabel.Visibility = details.Owner.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
            DetailMessage.Text = details.Message;
            DetailMessage.Visibility = details.Message.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
            PermissionGrid.ItemsSource = details.Rows;
            PermissionGrid.Visibility = details.Rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        catch (Exception error) when (error is ArgumentException or Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
            if (request == detailRequest)
                DetailMessage.Text = $"Berechtigungen konnten nicht dargestellt werden. {error.Message}";
        }
    }

    private void CancelClick(object sender, RoutedEventArgs e) => operation?.Cancel();

    private CancellationTokenSource BeginOperation(string status)
    {
        operation = new CancellationTokenSource();
        ProgressIndicator.IsIndeterminate = true;
        ProgressIndicator.Value = 0;
        StatusText.Text = status;
        UpdateButtons();
        return operation;
    }

    private void EndOperation()
    {
        operation = null;
        UpdateButtons();
    }

    private void UpdateProgress(CancellationTokenSource source, string status)
    {
        if (operation == source && !source.IsCancellationRequested)
            StatusText.Text = status;
    }

    private void UpdateFolderProgress(CancellationTokenSource source, int position, int total, string prefix = "")
    {
        if (operation != source || source.IsCancellationRequested)
            return;

        ProgressIndicator.Maximum = total;
        ProgressIndicator.Value = position;
        ProgressIndicator.IsIndeterminate = false;
        StatusText.Text = $"{prefix}Ordner {position} von {total}";
    }

    private int IssueCount => (scan?.Issues.Count ?? 0) + (filtered?.Issues.Count ?? 0);

    private void UpdateButtons()
    {
        bool busy = operation is not null;
        BrowseButton.IsEnabled = ScanButton.IsEnabled = FolderPath.IsEnabled = !busy;
        PickerButton.IsEnabled = !busy && scan is not null;
        ExportButton.IsEnabled = !busy && scan is not null;
        ResetButton.IsEnabled = !busy && filtered is not null;
        ProgressIndicator.Visibility = CancelButton.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        IssuesButton.Visibility = !busy && IssueCount > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RestorePath()
    {
        if (scan is not null)
            FolderPath.Text = scan.Root.Path;
    }

    private void ShowError(string message, Exception error)
    {
        StatusText.Text = message;
        MessageBox.Show(this, $"{message}\n\n{error.Message}", "KubACL", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private void IssuesClick(object sender, RoutedEventArgs e)
    {
        if (scan is null)
            return;

        var notes = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            ItemsSource = scan.Issues.Concat(filtered?.Issues ?? []).ToArray(),
            HeadersVisibility = DataGridHeadersVisibility.Column,
            Margin = new Thickness(14),
        };
        notes.Columns.Add(new DataGridTextColumn { Header = "Ordner", Binding = new System.Windows.Data.Binding("Path"), Width = new(1, DataGridLengthUnitType.Star) });
        notes.Columns.Add(new DataGridTextColumn { Header = "Hinweis", Binding = new System.Windows.Data.Binding("Description"), Width = new(1.8, DataGridLengthUnitType.Star) });
        var dialog = new Window
        {
            Owner = this,
            Title = "KubACL · Hinweise zur Analyse",
            Content = notes,
            Width = 930,
            Height = 380,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
        };
        dialog.SetResourceReference(BackgroundProperty, "ApplicationBackgroundBrush");
        dialog.SetResourceReference(ForegroundProperty, "TextFillColorPrimaryBrush");
        dialog.ShowDialog();
    }

    protected override void OnClosed(EventArgs e)
    {
        operation?.Cancel();
        ++detailRequest;
        base.OnClosed(e);
    }
}
