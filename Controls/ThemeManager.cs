using System.Windows;
using System.Windows.Media;

namespace Wlm.Controls;

/// <summary>
/// Manages hot-swapping between Dark Obsidian Glass and Frosted Crystal Light Glass palettes
/// across the entire WPF application with zero restart and instant ResourceDictionary updates.
/// </summary>
public static class ThemeManager
{
    public static bool IsLight { get; private set; }
    public static event Action<bool>? ThemeChanged;

    public static void Apply(bool isLight)
    {
        var app = Application.Current;
        if (app is null) return;

        var src = new Uri(isLight
            ? "pack://application:,,,/Themes/PaletteLight.xaml"
            : "pack://application:,,,/Themes/PaletteDark.xaml");

        var nextDict = new ResourceDictionary { Source = src };
        var merged = app.Resources.MergedDictionaries;
        if (merged.Count > 0)
            merged[0] = nextDict;
        else
            merged.Add(nextDict);

        IsLight = isLight;
        ThemeChanged?.Invoke(isLight);
    }

    public static Color TextColor(string key)
    {
        if (Application.Current?.TryFindResource(key) is SolidColorBrush scb) return scb.Color;
        return IsLight ? Color.FromRgb(15, 23, 42) : Color.FromRgb(238, 245, 255);
    }

    public static Brush Brush(string key)
        => Application.Current?.TryFindResource(key) as Brush ?? (IsLight ? Brushes.Black : Brushes.White);
}
