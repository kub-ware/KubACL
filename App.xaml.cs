using System.IO;
using System.Windows;
using System.Windows.Media;

namespace KubACL;

internal enum AppAppearance
{
    Light,
    Dark,
}

public partial class App : Application
{
    private readonly string appearancePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KubACL", "theme.txt");

    internal AppAppearance Appearance { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        ApplyAppearance(LoadAppearance());
        base.OnStartup(e);
    }

    internal bool SetAppearance(AppAppearance appearance)
    {
        if (Appearance == appearance)
            return true;

        ApplyAppearance(appearance);
        string temporary = appearancePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(appearancePath)!);
            File.WriteAllText(temporary, appearance.ToString());
            File.Move(temporary, appearancePath, overwrite: true);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception cleanupError) when (cleanupError is IOException or UnauthorizedAccessException)
            {
                // Keep the active theme even if saving it failed.
            }
            return false;
        }
    }

    private AppAppearance LoadAppearance()
    {
        // Older settings can contain "System". Resolve that mode before showing the two-state switch.
        AppAppearance windowsAppearance =
            TryFindResource("ApplicationBackgroundBrush") is SolidColorBrush background &&
            (background.Color.R + background.Color.G + background.Color.B) < 384
                ? AppAppearance.Dark
                : AppAppearance.Light;

        try
        {
            return File.ReadAllText(appearancePath).Trim() switch
            {
                nameof(AppAppearance.Light) => AppAppearance.Light,
                nameof(AppAppearance.Dark) => AppAppearance.Dark,
                _ => windowsAppearance,
            };
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return windowsAppearance;
        }
    }

    private void ApplyAppearance(AppAppearance appearance)
    {
        Appearance = appearance;
#pragma warning disable WPF0001 // WPF marks the runtime Fluent theme API as experimental.
        ThemeMode = appearance == AppAppearance.Dark ? System.Windows.ThemeMode.Dark : System.Windows.ThemeMode.Light;
#pragma warning restore WPF0001
    }
}
