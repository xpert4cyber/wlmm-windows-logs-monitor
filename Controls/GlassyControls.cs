using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using Wlm.Backend;

namespace Wlm.Controls;

/// <summary>
/// Global DataGrid readability &amp; uniform-layout enhancer:
/// - Collapses embedded CR/LF/tabs into clean single-line enterprise-SOC summaries (NO giant 200px rows!)
/// - Keeps 100% original un-flattened multi-line text inside theme-aware wrapping hover ToolTips (25 s)
/// - Enforces crisp ellipsis + comfortable gutters + readable MinWidths on star-sized columns
/// - Always applies reliably via DependencyProperty.UnsetValue check (never skipped by theme styles!)
/// </summary>
/// <summary>
/// Converts UTC DateTimeOffset / DateTime values to Windows Local Time for live UI tables,
/// leaving underlying records &amp; forensic exports in exact UTC ISO-8601.
/// </summary>
public sealed class LocalDateTimeConverter : IValueConverter
{
    public static readonly LocalDateTimeConverter Full = new("yyyy-MM-dd HH:mm:ss");
    public static readonly LocalDateTimeConverter Short = new("yyyy-MM-dd HH:mm");
    public static readonly LocalDateTimeConverter TimeOnly = new("HH:mm:ss");

    private readonly string _format;
    public LocalDateTimeConverter(string format = "yyyy-MM-dd HH:mm:ss") => _format = format;

    public object Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
    {
        var fmt = parameter as string is { Length: > 0 } p ? p : _format;
        return value switch
        {
            DateTimeOffset dto => dto.ToLocalTime().ToString(fmt, System.Globalization.CultureInfo.InvariantCulture),
            DateTime dt => (dt.Kind == DateTimeKind.Utc ? dt.ToLocalTime() : dt).ToString(fmt, System.Globalization.CultureInfo.InvariantCulture),
            _ => value ?? ""
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>
/// Converts raw byte counts into human-readable sizes (e.g. 17.6 MB, 470.0 KB, 0 B).
/// </summary>
public sealed class HumanBytesConverter : IValueConverter
{
    public static readonly HumanBytesConverter Instance = new();

    public object Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
    {
        long bytes = value switch
        {
            long l => l,
            int i => i,
            double d => (long)d,
            _ => 0
        };
        if (bytes < 0) bytes = 0;
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double val = bytes;
        int idx = 0;
        while (val >= 1024 && idx < units.Length - 1) { val /= 1024; idx++; }
        return idx == 0 ? $"{bytes:N0} B" : $"{val:0.0} {units[idx]}";
    }

    public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>
/// Shared thread-safe HD country flag UI provider backed by WLMM's offline Tracking DB (32px -> 16px fallback).
/// Ensures every detected country across DataGrids, dropdowns, charts, alert cards, inspectors, and map tooltips
/// renders a crisp, bordered mini flag that stays visible in both Dark Glass and Light Glass themes.
/// </summary>
public static class CountryFlagUi
{
    private static TrackingDbService? _db;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, System.Windows.Media.Imaging.BitmapSource?> _cache =
        new(StringComparer.OrdinalIgnoreCase);

    public static void Bind(TrackingDbService db)
    {
        _db = db;
        _cache.Clear();
    }

    public static System.Windows.Media.Imaging.BitmapSource? GetFlag(string? iso2)
    {
        if (string.IsNullOrWhiteSpace(iso2)) return null;
        var clean = iso2.Trim().ToUpperInvariant();
        if (clean.Length != 2) return null;
        if (_cache.TryGetValue(clean, out var cached)) return cached;
        var db = _db;
        if (db is null || !db.IsLoaded) return null;
        var path = db.GetBestFlagPngPath(clean, 64);
        if (path is null) { _cache[clean] = null; return null; }
        try
        {
            var bi = new System.Windows.Media.Imaging.BitmapImage();
            bi.BeginInit();
            bi.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;
            bi.UriSource = new Uri(path);
            bi.EndInit();
            bi.Freeze();

            // Auto-crop IP2Location's square transparent padding so flags render edge-to-edge & razor-sharp!
            var cropped = CropTransparentPadding(bi);
            cropped.Freeze();
            _cache[clean] = cropped;
            return cropped;
        }
        catch { _cache[clean] = null; return null; }
    }

    private static System.Windows.Media.Imaging.BitmapSource CropTransparentPadding(System.Windows.Media.Imaging.BitmapSource src)
    {
        try
        {
            var fmt = src.Format == PixelFormats.Bgra32 || src.Format == PixelFormats.Pbgra32
                ? src
                : new System.Windows.Media.Imaging.FormatConvertedBitmap(src, PixelFormats.Bgra32, null, 0);
            int w = fmt.PixelWidth, h = fmt.PixelHeight;
            int stride = w * 4;
            var pixels = new byte[stride * h];
            fmt.CopyPixels(pixels, stride, 0);

            int minX = w, minY = h, maxX = -1, maxY = -1;
            for (int y = 0; y < h; y++)
            {
                int row = y * stride;
                for (int x = 0; x < w; x++)
                {
                    if (pixels[row + x * 4 + 3] > 24)
                    {
                        if (x < minX) minX = x;
                        if (x > maxX) maxX = x;
                        if (y < minY) minY = y;
                        if (y > maxY) maxY = y;
                    }
                }
            }
            if (maxX <= minX || maxY <= minY) return src;
            // Only crop when significant transparent margin exists
            if (minX == 0 && minY == 0 && maxX == w - 1 && maxY == h - 1) return src;
            var rect = new Int32Rect(minX, minY, maxX - minX + 1, maxY - minY + 1);
            return new System.Windows.Media.Imaging.CroppedBitmap(fmt, rect);
        }
        catch { return src; }
    }

    public static string FormatCountryLabel(string? iso2)
    {
        if (string.IsNullOrWhiteSpace(iso2)) return "";
        if (iso2.Equals("All Countries", StringComparison.OrdinalIgnoreCase)) return "All Countries";
        var code = iso2.Trim().ToUpperInvariant();
        var meta = _db?.LookupCountry(code);
        return meta is not null && !string.IsNullOrWhiteSpace(meta.Name) ? $"{code} — {meta.Name}" : code;
    }

    public sealed class FlagImageConverter : IValueConverter
    {
        public static readonly FlagImageConverter Instance = new();
        public object? Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => value is string iso ? GetFlag(iso) : null;
        public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => Binding.DoNothing;
    }

    public sealed class FlagVisibilityConverter : IValueConverter
    {
        public static readonly FlagVisibilityConverter Instance = new();
        public object Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => value is string iso && GetFlag(iso) is not null ? Visibility.Visible : Visibility.Collapsed;
        public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => Binding.DoNothing;
    }

    public sealed class CountryLabelConverter : IValueConverter
    {
        public static readonly CountryLabelConverter Instance = new();
        public object Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => value is string iso ? FormatCountryLabel(iso) : "";
        public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => Binding.DoNothing;
    }

    public static FrameworkElement? BuildFlagElement(string? iso2, double width = 18, double height = 12, Thickness? margin = null)
    {
        var bmp = GetFlag(iso2);
        if (bmp is null) return null;
        var img = new Image
        {
            Source = bmp,
            Width = width,
            Height = height,
            Stretch = Stretch.UniformToFill
        };
        RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.HighQuality);
        return new Border
        {
            Width = width + 1,
            Height = height + 1,
            CornerRadius = new CornerRadius(2),
            BorderThickness = new Thickness(0.6),
            BorderBrush = new SolidColorBrush(Color.FromArgb(110, 148, 163, 184)),
            ClipToBounds = true,
            Margin = margin ?? new Thickness(0, 0, 6, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Child = img,
            ToolTip = FormatCountryLabel(iso2)
        };
    }

    public static FrameworkElement BuildFlagBadge(string? iso2, string text, double flagW = 20, double flagH = 14)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        var flag = BuildFlagElement(iso2, flagW, flagH, new Thickness(0, 0, 7, 0));
        if (flag is not null) sp.Children.Add(flag);
        var tb = new TextBlock { Text = text, VerticalAlignment = VerticalAlignment.Center, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis };
        tb.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        sp.Children.Add(tb);
        return sp;
    }

    /// <summary>
    /// Creates a theme-aware rich ToolTip (explicitly clears the global string ContentTemplate so WPF
    /// never prints "System.Windows.Controls.StackPanel").
    /// </summary>
    public static ToolTip BuildRichToolTip(string? iso2, string title, string body)
    {
        var outer = new StackPanel { MaxWidth = 420 };
        var hdr = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, string.IsNullOrWhiteSpace(body) ? 0 : 4) };
        var flag = BuildFlagElement(iso2, 20, 14, new Thickness(0, 0, 7, 0));
        if (flag is not null) hdr.Children.Add(flag);
        var ttTitle = new TextBlock { Text = title, FontWeight = FontWeights.Bold, FontSize = 12.2, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
        ttTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        hdr.Children.Add(ttTitle);
        outer.Children.Add(hdr);

        if (!string.IsNullOrWhiteSpace(body))
        {
            var ttBody = new TextBlock { Text = body, FontSize = 11.4, TextWrapping = TextWrapping.Wrap, LineHeight = 16.5 };
            ttBody.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
            outer.Children.Add(ttBody);
        }

        return new ToolTip
        {
            ContentTemplate = null,
            Content = outer
        };
    }

    /// <summary>
    /// Reusable DataGridTemplateColumn rendering a crisp bordered mini country flag beside ISO or Geo text.
    /// </summary>
    public static DataGridTemplateColumn BuildFlagColumn(string header, string isoPath, string? labelPath, double width, string? tooltipPath = null)
    {
        var rowFactory = new FrameworkElementFactory(typeof(StackPanel));
        rowFactory.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
        rowFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        rowFactory.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 6, 0));

        if (!string.IsNullOrEmpty(tooltipPath))
            rowFactory.SetBinding(FrameworkElement.ToolTipProperty, new Binding(tooltipPath));

        var borderFactory = new FrameworkElementFactory(typeof(Border));
        borderFactory.SetValue(FrameworkElement.WidthProperty, 19.0);
        borderFactory.SetValue(FrameworkElement.HeightProperty, 13.0);
        borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(2));
        borderFactory.SetValue(Border.BorderThicknessProperty, new Thickness(0.6));
        borderFactory.SetValue(Border.BorderBrushProperty, new SolidColorBrush(Color.FromArgb(115, 148, 163, 184)));
        borderFactory.SetValue(UIElement.ClipToBoundsProperty, true);
        borderFactory.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 6, 0));
        borderFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        borderFactory.SetBinding(UIElement.VisibilityProperty, new Binding(isoPath) { Converter = FlagVisibilityConverter.Instance });
        if (string.IsNullOrEmpty(tooltipPath))
            borderFactory.SetBinding(FrameworkElement.ToolTipProperty, new Binding(isoPath) { Converter = CountryLabelConverter.Instance });

        var imgFactory = new FrameworkElementFactory(typeof(Image));
        imgFactory.SetValue(Image.StretchProperty, Stretch.UniformToFill);
        imgFactory.SetValue(RenderOptions.BitmapScalingModeProperty, BitmapScalingMode.HighQuality);
        imgFactory.SetBinding(Image.SourceProperty, new Binding(isoPath) { Converter = FlagImageConverter.Instance });
        borderFactory.AppendChild(imgFactory);
        rowFactory.AppendChild(borderFactory);

        if (!string.IsNullOrEmpty(labelPath))
        {
            var txtFactory = new FrameworkElementFactory(typeof(TextBlock));
            txtFactory.SetBinding(TextBlock.TextProperty, new Binding(labelPath));
            txtFactory.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            txtFactory.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            txtFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            if (string.IsNullOrEmpty(tooltipPath))
                txtFactory.SetBinding(FrameworkElement.ToolTipProperty, new Binding(labelPath));
            rowFactory.AppendChild(txtFactory);
        }

        return new DataGridTemplateColumn
        {
            Header = header,
            Width = width,
            IsReadOnly = true,
            SortMemberPath = labelPath ?? isoPath,
            CellTemplate = new DataTemplate { VisualTree = rowFactory }
        };
    }

    public static DataTemplate BuildCountryDropdownTemplate()
    {
        var rowFactory = new FrameworkElementFactory(typeof(StackPanel));
        rowFactory.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
        rowFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

        var borderFactory = new FrameworkElementFactory(typeof(Border));
        borderFactory.SetValue(FrameworkElement.WidthProperty, 18.0);
        borderFactory.SetValue(FrameworkElement.HeightProperty, 12.5);
        borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(2));
        borderFactory.SetValue(Border.BorderThicknessProperty, new Thickness(0.6));
        borderFactory.SetValue(Border.BorderBrushProperty, new SolidColorBrush(Color.FromArgb(115, 148, 163, 184)));
        borderFactory.SetValue(UIElement.ClipToBoundsProperty, true);
        borderFactory.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 7, 0));
        borderFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        borderFactory.SetBinding(UIElement.VisibilityProperty, new Binding(".") { Converter = FlagVisibilityConverter.Instance });

        var imgFactory = new FrameworkElementFactory(typeof(Image));
        imgFactory.SetValue(Image.StretchProperty, Stretch.UniformToFill);
        imgFactory.SetValue(RenderOptions.BitmapScalingModeProperty, BitmapScalingMode.HighQuality);
        imgFactory.SetBinding(Image.SourceProperty, new Binding(".") { Converter = FlagImageConverter.Instance });
        borderFactory.AppendChild(imgFactory);
        rowFactory.AppendChild(borderFactory);

        var txtFactory = new FrameworkElementFactory(typeof(TextBlock));
        txtFactory.SetBinding(TextBlock.TextProperty, new Binding(".") { Converter = CountryLabelConverter.Instance });
        txtFactory.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        txtFactory.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
        txtFactory.SetBinding(FrameworkElement.ToolTipProperty, new Binding(".") { Converter = CountryLabelConverter.Instance });
        txtFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        rowFactory.AppendChild(txtFactory);

        return new DataTemplate { VisualTree = rowFactory };
    }
}

public static class DataGridReadability
{
    private static bool _registered;

    private static readonly HashSet<string> CompactHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "SEL", "ON/OFF", "ARMED", "TIME", "DATE / TIME", "TIMESTAMP", "CREATED", "MODIFIED", "ID", "PID", "HITS", "THR", "BYTES", "SIZE", "CC", "GEO / CC", "GEO / IP",
        "SCORE %", "PASSED", "GAPS", "RISK", "PROTO", "MITRE", "ENTROPY", "#", "FORMAT", "SIZE / REC", "RAM (MB)", "PORT"
    };

    private sealed class SingleLineSummaryConverter : IValueConverter
    {
        public static readonly SingleLineSummaryConverter Instance = new();
        public object Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => value is string s ? ToSingleLine(s) : value;
        public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
            => value;
    }

    /// <summary>
    /// Collapses embedded newlines and tabs into a crisp, readable single-line summary for tables &amp; cards.
    /// </summary>
    public static string ToSingleLine(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        if (text.IndexOfAny(['\r', '\n', '\t']) < 0 && !text.Contains("  ", StringComparison.Ordinal))
            return text;

        var sb = new System.Text.StringBuilder(Math.Min(text.Length, 4096));
        bool pendingSep = false;
        bool pendingSpace = false;
        bool wroteAny = false;

        foreach (var ch in text)
        {
            if (ch is '\r' or '\n')
            {
                if (wroteAny) pendingSep = true;
                pendingSpace = false;
            }
            else if (ch is '\t' or ' ')
            {
                if (wroteAny && !pendingSep) pendingSpace = true;
            }
            else
            {
                if (pendingSep)
                {
                    sb.Append(" · ");
                    pendingSep = false;
                    pendingSpace = false;
                }
                else if (pendingSpace)
                {
                    sb.Append(' ');
                    pendingSpace = false;
                }
                sb.Append(ch);
                wroteAny = true;
            }
        }
        return sb.ToString();
    }

    public static void Register()
    {
        if (_registered) return;
        _registered = true;
        ToolTipService.ShowDurationProperty.OverrideMetadata(typeof(FrameworkElement), new FrameworkPropertyMetadata(25000));
        EventManager.RegisterClassHandler(typeof(DataGrid), FrameworkElement.LoadedEvent, new RoutedEventHandler(OnGridLoaded));
    }

    private static Style BuildCellTextStyle(string? rawTooltipPath)
    {
        var st = new Style(typeof(TextBlock));
        st.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.NoWrap));
        st.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
        st.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
        st.Setters.Add(new Setter(FrameworkElement.MarginProperty, new Thickness(0, 0, 10, 0)));

        // Bind hover ToolTip to the FULL original multi-line property value when available!
        BindingBase tipBind = !string.IsNullOrEmpty(rawTooltipPath)
            ? new Binding(rawTooltipPath)
            : new Binding("Text") { RelativeSource = new RelativeSource(RelativeSourceMode.Self) };
        st.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, tipBind));

        var emptyTrig = new Trigger { Property = TextBlock.TextProperty, Value = "" };
        emptyTrig.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, null));
        st.Triggers.Add(emptyTrig);
        var nullTrig = new Trigger { Property = TextBlock.TextProperty, Value = null };
        nullTrig.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, null));
        st.Triggers.Add(nullTrig);
        st.Seal();
        return st;
    }

    private static void OnGridLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is not DataGrid dg) return;
        dg.RowHeight = 38;
        dg.MinRowHeight = 38;

        foreach (var col in dg.Columns)
        {
            if (col is not DataGridTextColumn tc) continue;
            var hdr = tc.Header?.ToString()?.Trim() ?? "";
            var isCompact = CompactHeaders.Contains(hdr);
            string? rawPath = null;

            // Flatten embedded CR/LF/tabs on read-only string bindings while keeping raw text for ToolTip!
            if ((tc.IsReadOnly || dg.IsReadOnly) &&
                tc.Binding is Binding src &&
                src.Mode != BindingMode.TwoWay &&
                src.Converter is null &&
                string.IsNullOrEmpty(src.StringFormat) &&
                src.Path is not null &&
                !string.IsNullOrEmpty(src.Path.Path))
            {
                rawPath = src.Path.Path;
                tc.Binding = new Binding(rawPath)
                {
                    Mode = BindingMode.OneWay,
                    Converter = SingleLineSummaryConverter.Instance
                };
            }

            // ALWAYS apply cleanly when ElementStyle has not been explicitly customized by a caller
            if (tc.ReadLocalValue(DataGridBoundColumn.ElementStyleProperty) == DependencyProperty.UnsetValue)
            {
                tc.ElementStyle = BuildCellTextStyle(rawPath);
            }

            // Ensure star-sized text columns stay wide & scannable (with horizontal scrollbar when narrow)
            if (tc.Width.IsStar && tc.MinWidth < 260)
                tc.MinWidth = hdr.Contains("PATH", StringComparison.OrdinalIgnoreCase) ||
                              hdr.Contains("MESSAGE", StringComparison.OrdinalIgnoreCase) ||
                              hdr.Contains("EVIDENCE", StringComparison.OrdinalIgnoreCase) ||
                              hdr.Contains("DETAILS", StringComparison.OrdinalIgnoreCase) ||
                              hdr.Contains("COMMAND", StringComparison.OrdinalIgnoreCase) ||
                              hdr.Contains("TEMPLATE", StringComparison.OrdinalIgnoreCase) ||
                              hdr.Contains("SNIPPET", StringComparison.OrdinalIgnoreCase)
                    ? 340
                    : 260;

            if (!isCompact && tc.Width.IsAbsolute && tc.MinWidth < 100 && tc.Width.Value < 110)
                tc.MinWidth = Math.Max(tc.MinWidth, 100);
        }
    }
}

/// <summary>
/// Global smart mouse-wheel manager: eliminates ALL "stuck scroll" deadlocks in nested WPF
/// ScrollViewers, DataGrids, multi-line TextBoxes, and closed ComboBoxes.
/// Scrolls the innermost control only while it has room in the wheel direction; otherwise smoothly
/// forwards scrolling straight to the nearest scrollable ancestor ScrollViewer.
/// </summary>
public static class SmartScrollManager
{
    private static bool _registered;

    public static void Register()
    {
        if (_registered) return;
        _registered = true;

        EventManager.RegisterClassHandler(typeof(DataGrid), UIElement.PreviewMouseWheelEvent, new MouseWheelEventHandler(OnInnerWheel), handledEventsToo: false);
        EventManager.RegisterClassHandler(typeof(TextBox), UIElement.PreviewMouseWheelEvent, new MouseWheelEventHandler(OnInnerWheel), handledEventsToo: false);
        EventManager.RegisterClassHandler(typeof(ScrollViewer), UIElement.PreviewMouseWheelEvent, new MouseWheelEventHandler(OnInnerWheel), handledEventsToo: false);
        EventManager.RegisterClassHandler(typeof(ComboBox), UIElement.PreviewMouseWheelEvent, new MouseWheelEventHandler(OnComboBoxWheel), handledEventsToo: false);
    }

    private static void OnComboBoxWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || sender is not ComboBox cmb || cmb.IsDropDownOpen) return;
        if (ScrollNearestAncestor(cmb, e.Delta)) e.Handled = true;
    }

    private static void OnInnerWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || (Keyboard.Modifiers & ModifierKeys.Shift) != 0) return;
        if (sender is not DependencyObject source) return;

        // If hovering a ComboBox dropdown popup, let it scroll itself cleanly
        if (FindAncestor<ComboBoxItem>(e.OriginalSource as DependencyObject) is not null) return;

        var innerSv = source as ScrollViewer ?? FindDescendant<ScrollViewer>(source);
        if (innerSv is null)
        {
            if (ScrollNearestAncestor(source, e.Delta)) e.Handled = true;
            return;
        }

        // If the inner ScrollViewer is actually able to scroll in this wheel direction, let WPF handle it
        if (CanScrollInDirection(innerSv, e.Delta)) return;

        // Otherwise hand off smoothly to the nearest ancestor ScrollViewer that can scroll
        if (ScrollNearestAncestor(innerSv, e.Delta))
        {
            e.Handled = true;
        }
    }

    private static bool CanScrollInDirection(ScrollViewer sv, int delta)
    {
        if (sv.ScrollableHeight <= 0.5) return false;
        if (delta > 0) return sv.VerticalOffset > 0.5;
        return sv.VerticalOffset < sv.ScrollableHeight - 0.5;
    }

    private static bool ScrollNearestAncestor(DependencyObject start, int delta)
    {
        var cur = VisualTreeHelper.GetParent(start);
        while (cur is not null)
        {
            if (cur is ScrollViewer sv && CanScrollInDirection(sv, delta))
            {
                if (sv.CanContentScroll)
                {
                    if (delta > 0) sv.LineUp();
                    else sv.LineDown();
                }
                else
                {
                    var next = Math.Clamp(sv.VerticalOffset - delta * 0.65, 0, sv.ScrollableHeight);
                    sv.ScrollToVerticalOffset(next);
                }
                return true;
            }
            cur = VisualTreeHelper.GetParent(cur);
        }
        return false;
    }

    private static T? FindDescendant<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) return match;
            var sub = FindDescendant<T>(child);
            if (sub is not null) return sub;
        }
        return null;
    }

    private static T? FindAncestor<T>(DependencyObject? start) where T : DependencyObject
    {
        var cur = start;
        while (cur is not null)
        {
            if (cur is T match) return match;
            cur = VisualTreeHelper.GetParent(cur);
        }
        return null;
    }
}

/// <summary>
/// Big Circular Fancy Animated Glassy Start/Stop & Deep Scan Button (100% native WPF).
/// Features rotating specular arc ring, dual expanding sonar pulses, radial glass reflections, and state morphing.
/// </summary>
public sealed class GlassyOrbButton : UserControl
{
    public enum OrbMode { Idle, Scanning, Monitoring }

    private readonly Ellipse _outerGlow;
    private readonly Ellipse _ringTrack;
    private readonly System.Windows.Shapes.Path _ringArc;
    private readonly System.Windows.Shapes.Path _ringArcSub;
    private readonly RotateTransform _ringRotate = new(0);
    private readonly RotateTransform _ringSubRotate = new(180);
    private readonly Ellipse _pulse1;
    private readonly Ellipse _pulse2;
    private readonly ScaleTransform _p1Scale = new(0.88, 0.88);
    private readonly ScaleTransform _p2Scale = new(0.88, 0.88);
    private readonly Border _sphere;
    private readonly ScaleTransform _sphereScale = new(1, 1);
    private readonly TextBlock _iconText;
    private readonly TextBlock _titleText;
    private readonly TextBlock _subText;
    private readonly Storyboard _spinBoard = new();
    private readonly Storyboard _pulseBoard = new();
    private readonly double _ringRadius;
    private readonly double _ringCenter;
    private readonly bool _isDeepScanOnly;
    private OrbMode _mode = OrbMode.Idle;
    private bool _isHover;
    private bool _isProgressMode;
    private bool _spinRunning;
    private double _lastPct;

    public event Action? Clicked;

    public GlassyOrbButton(double diameter = 196, bool isDeepScanOnly = false)
    {
        _isDeepScanOnly = isDeepScanOnly;
        _ringRadius = (diameter - 3.2) / 2.0;
        _ringCenter = diameter / 2.0;
        Width = diameter + 36;
        Height = diameter + 36;
        Cursor = Cursors.Hand;

        var innerD = diameter - 26;
        var root = new Grid { Width = Width, Height = Height };

        // Ambient halo glow
        _outerGlow = new Ellipse
        {
            Width = diameter + 18,
            Height = diameter + 18,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Fill = new RadialGradientBrush(Color.FromArgb(80, 34, 211, 238), Color.FromArgb(0, 34, 211, 238))
        };
        root.Children.Add(_outerGlow);

        // Sonar pulse waves
        _pulse1 = MakePulseRing(diameter - 4, _p1Scale);
        _pulse2 = MakePulseRing(diameter - 4, _p2Scale);
        root.Children.Add(_pulse1);
        root.Children.Add(_pulse2);

        // Subtle continuous frosted glass outer rim (replaces dotted ring)
        _ringTrack = new Ellipse
        {
            Width = diameter,
            Height = diameter,
            StrokeThickness = 1.4,
            Stroke = new SolidColorBrush(Color.FromArgb(46, 224, 242, 254)),
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            IsHitTestVisible = false
        };
        root.Children.Add(_ringTrack);

        // Smooth continuous outer arc (rotates as comet when idle; displays live 0..100% progress when active)
        _ringArc = new System.Windows.Shapes.Path
        {
            Width = diameter,
            Height = diameter,
            Data = BuildSmoothArc(_ringCenter, _ringCenter, _ringRadius, -90, 130),
            StrokeThickness = 3.2,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            RenderTransformOrigin = new Point(0.5, 0.5),
            RenderTransform = _ringRotate,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            IsHitTestVisible = false
        };
        root.Children.Add(_ringArc);

        // Delicate secondary counter-rotating glass shimmer arc (hidden during active progress sweep)
        _ringArcSub = new System.Windows.Shapes.Path
        {
            Width = diameter,
            Height = diameter,
            Data = BuildSmoothArc(_ringCenter, _ringCenter, _ringRadius - 5.5, 90, 75),
            StrokeThickness = 1.3,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            RenderTransformOrigin = new Point(0.5, 0.5),
            RenderTransform = _ringSubRotate,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Opacity = 0.55,
            IsHitTestVisible = false
        };
        root.Children.Add(_ringArcSub);

        // Main glossy glass sphere
        _sphere = new Border
        {
            Width = innerD,
            Height = innerD,
            CornerRadius = new CornerRadius(innerD / 2),
            BorderThickness = new Thickness(1.4),
            BorderBrush = new SolidColorBrush(Color.FromArgb(95, 255, 255, 255)),
            RenderTransformOrigin = new Point(0.5, 0.5),
            RenderTransform = _sphereScale,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Effect = new DropShadowEffect { Color = Color.FromRgb(34, 211, 238), BlurRadius = 34, ShadowDepth = 0, Opacity = 0.45 }
        };

        var sphereGrid = new Grid();
        // Top specular glass crescent reflection
        sphereGrid.Children.Add(new Ellipse
        {
            Width = innerD * 0.72,
            Height = innerD * 0.34,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 10, 0, 0),
            Fill = new LinearGradientBrush(Color.FromArgb(88, 255, 255, 255), Color.FromArgb(0, 255, 255, 255), 90),
            IsHitTestVisible = false
        });

        var stack = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
        _iconText = new TextBlock
        {
            Text = isDeepScanOnly ? "" : "▶",
            Visibility = isDeepScanOnly ? Visibility.Collapsed : Visibility.Visible,
            FontSize = diameter >= 190 ? 32 : 28,
            Foreground = Brushes.White,
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(isDeepScanOnly ? 0 : 4, 0, 0, 2)
        };
        _titleText = new TextBlock
        {
            Text = isDeepScanOnly ? "DEEP SCAN" : "START",
            FontSize = diameter >= 190 ? 17 : 15,
            FontWeight = FontWeights.ExtraBold,
            Foreground = Brushes.White,
            HorizontalAlignment = HorizontalAlignment.Center
        };
        _subText = new TextBlock
        {
            Text = isDeepScanOnly ? "OS Drive · Files · Channels" : "Deep Scan OS Drive & Monitor",
            FontSize = 10.5,
            Foreground = new SolidColorBrush(Color.FromArgb(215, 238, 245, 255)),
            HorizontalAlignment = HorizontalAlignment.Center,
            TextAlignment = TextAlignment.Center,
            Margin = new Thickness(12, 3, 12, 0)
        };
        stack.Children.Add(_iconText);
        stack.Children.Add(_titleText);
        stack.Children.Add(_subText);
        sphereGrid.Children.Add(stack);

        _sphere.Child = sphereGrid;
        root.Children.Add(_sphere);
        Content = root;

        SetupAnimations();
        ApplyVisuals(isDeepScanOnly);
        ThemeManager.ThemeChanged += OnThemeChanged;
        LocalizationService.LanguageChanged += OnLanguageChanged;
        Unloaded += (_, _) =>
        {
            ThemeManager.ThemeChanged -= OnThemeChanged;
            LocalizationService.LanguageChanged -= OnLanguageChanged;
        };
        Loaded += (_, _) =>
        {
            ThemeManager.ThemeChanged -= OnThemeChanged; ThemeManager.ThemeChanged += OnThemeChanged;
            LocalizationService.LanguageChanged -= OnLanguageChanged; LocalizationService.LanguageChanged += OnLanguageChanged;
            ApplyVisuals(_isDeepScanOnly);
        };

        MouseEnter += (_, _) =>
        {
            _isHover = true;
            _sphereScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.06, TimeSpan.FromMilliseconds(220)) { EasingFunction = new BackEase { Amplitude = 0.4 } });
            _sphereScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.06, TimeSpan.FromMilliseconds(220)) { EasingFunction = new BackEase { Amplitude = 0.4 } });
            ApplyVisuals(isDeepScanOnly);
        };
        MouseLeave += (_, _) =>
        {
            _isHover = false;
            _sphereScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(220)));
            _sphereScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(220)));
            ApplyVisuals(isDeepScanOnly);
        };
        MouseLeftButtonDown += (_, _) =>
        {
            _sphereScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.95, TimeSpan.FromMilliseconds(90)));
            _sphereScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.95, TimeSpan.FromMilliseconds(90)));
        };
        MouseLeftButtonUp += (_, _) =>
        {
            _sphereScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.04, TimeSpan.FromMilliseconds(140)));
            _sphereScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.04, TimeSpan.FromMilliseconds(140)));
            Clicked?.Invoke();
        };
    }

    private static Ellipse MakePulseRing(double d, ScaleTransform st) => new()
    {
        Width = d,
        Height = d,
        StrokeThickness = 1.6,
        Stroke = new SolidColorBrush(Color.FromRgb(34, 211, 238)),
        Opacity = 0,
        RenderTransformOrigin = new Point(0.5, 0.5),
        RenderTransform = st,
        HorizontalAlignment = HorizontalAlignment.Center,
        VerticalAlignment = VerticalAlignment.Center,
        IsHitTestVisible = false
    };

    private static PathGeometry BuildSmoothArc(double cx, double cy, double r, double startDeg, double sweepDeg)
    {
        var rad1 = startDeg * Math.PI / 180.0;
        var rad2 = (startDeg + sweepDeg) * Math.PI / 180.0;
        var p1 = new Point(cx + r * Math.Cos(rad1), cy + r * Math.Sin(rad1));
        var p2 = new Point(cx + r * Math.Cos(rad2), cy + r * Math.Sin(rad2));
        var fig = new PathFigure { StartPoint = p1, IsClosed = false };
        fig.Segments.Add(new ArcSegment(p2, new Size(r, r), 0, sweepDeg > 180.0, SweepDirection.Clockwise, true));
        return new PathGeometry([fig]);
    }

    private void SetupAnimations()
    {
        var spin = new DoubleAnimation(0, 360, TimeSpan.FromSeconds(5.2)) { RepeatBehavior = RepeatBehavior.Forever };
        Storyboard.SetTarget(spin, _ringRotate);
        Storyboard.SetTargetProperty(spin, new PropertyPath(RotateTransform.AngleProperty));
        _spinBoard.Children.Add(spin);

        var spinSub = new DoubleAnimation(360, 0, TimeSpan.FromSeconds(8.4)) { RepeatBehavior = RepeatBehavior.Forever };
        Storyboard.SetTarget(spinSub, _ringSubRotate);
        Storyboard.SetTargetProperty(spinSub, new PropertyPath(RotateTransform.AngleProperty));
        _spinBoard.Children.Add(spinSub);

        _spinBoard.Begin();
        _spinRunning = true;

        void AddPulse(Ellipse ring, ScaleTransform st, double delaySec)
        {
            var sx = new DoubleAnimation(0.88, 1.28, TimeSpan.FromSeconds(2.2)) { RepeatBehavior = RepeatBehavior.Forever, BeginTime = TimeSpan.FromSeconds(delaySec), EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
            var sy = new DoubleAnimation(0.88, 1.28, TimeSpan.FromSeconds(2.2)) { RepeatBehavior = RepeatBehavior.Forever, BeginTime = TimeSpan.FromSeconds(delaySec), EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
            var op = new DoubleAnimation(0.75, 0.0, TimeSpan.FromSeconds(2.2)) { RepeatBehavior = RepeatBehavior.Forever, BeginTime = TimeSpan.FromSeconds(delaySec) };
            Storyboard.SetTarget(sx, st); Storyboard.SetTargetProperty(sx, new PropertyPath(ScaleTransform.ScaleXProperty));
            Storyboard.SetTarget(sy, st); Storyboard.SetTargetProperty(sy, new PropertyPath(ScaleTransform.ScaleYProperty));
            Storyboard.SetTarget(op, ring); Storyboard.SetTargetProperty(op, new PropertyPath(OpacityProperty));
            _pulseBoard.Children.Add(sx);
            _pulseBoard.Children.Add(sy);
            _pulseBoard.Children.Add(op);
        }
        AddPulse(_pulse1, _p1Scale, 0);
        AddPulse(_pulse2, _p2Scale, 1.1);
    }

    public void SetMode(OrbMode mode, bool isDeepScanOnly = false)
    {
        if (_mode == mode) return;
        _mode = mode;
        ApplyVisuals(isDeepScanOnly);
        if (mode is OrbMode.Scanning or OrbMode.Monitoring)
        {
            _pulseBoard.Begin();
            if (_spinRunning) _spinBoard.SetSpeedRatio(mode == OrbMode.Scanning ? 3.8 : 2.0);
        }
        else
        {
            _pulseBoard.Stop();
            _pulse1.Opacity = 0;
            _pulse2.Opacity = 0;
            if (_spinRunning) _spinBoard.SetSpeedRatio(1.0);
        }
    }

    /// <summary>
    /// Shows live progress directly on the existing outer circle line (_ringTrack / _ringArc)
    /// with zero extra rings, dots, or floating badges — keeping the exact attached-image look.
    /// </summary>
    public void SetProgress(double percent, bool isScanning, bool isMonitoring)
    {
        var pct = Math.Clamp(percent, 0, 100);
        _lastPct = pct;
        var showComplete = _isDeepScanOnly && pct >= 100;

        if (isScanning || isMonitoring || showComplete)
        {
            if (!_isProgressMode)
            {
                _isProgressMode = true;
                if (_spinRunning)
                {
                    _spinBoard.Stop();
                    _spinRunning = false;
                }
                _ringRotate.Angle = 0;
                _ringArcSub.Opacity = 0;
            }

            if (isScanning)
            {
                _ringTrack.StrokeThickness = 1.4;
                _ringTrack.Stroke = new SolidColorBrush(Color.FromArgb(62, 56, 189, 248));
                _ringArc.StrokeThickness = 3.2;
                _ringArc.Stroke = MakeCometProgressBrush(Color.FromRgb(56, 189, 248));
                if (_ringArc.Effect is DropShadowEffect dse) { dse.Color = Color.FromRgb(56, 189, 248); dse.Opacity = 0.78; }

                var sweep = Math.Max(6.0, (pct / 100.0) * 359.4);
                _ringArc.Data = BuildSmoothArc(_ringCenter, _ringCenter, _ringRadius, -90, sweep);
                _subText.Text = $"Scanning {Wlm.Backend.DriveDeepScanner.GetWindowsSystemDriveRoot()}… {Math.Round(pct)}%";
            }
            else if (isMonitoring)
            {
                var ringColor = _isHover ? Color.FromRgb(244, 63, 94) : Color.FromRgb(52, 211, 153);
                _ringTrack.StrokeThickness = 1.4;
                _ringTrack.Stroke = new SolidColorBrush(Color.FromArgb(62, ringColor.R, ringColor.G, ringColor.B));
                _ringArc.StrokeThickness = 3.2;
                _ringArc.Stroke = _isHover
                    ? new LinearGradientBrush(Color.FromRgb(244, 63, 94), Color.FromRgb(251, 113, 133), 45)
                    : new LinearGradientBrush(Color.FromRgb(16, 185, 129), Color.FromRgb(45, 212, 191), 45);
                if (_ringArc.Effect is DropShadowEffect dse) { dse.Color = ringColor; dse.Opacity = 0.78; }
                _ringArc.Data = BuildSmoothArc(_ringCenter, _ringCenter, _ringRadius, -90, 359.4);
            }
            else
            {
                _ringTrack.StrokeThickness = 1.4;
                _ringTrack.Stroke = new SolidColorBrush(Color.FromArgb(52, 52, 211, 153));
                _ringArc.StrokeThickness = 3.2;
                _ringArc.Stroke = new SolidColorBrush(Color.FromArgb(205, 52, 211, 153));
                if (_ringArc.Effect is DropShadowEffect dse) { dse.Color = Color.FromRgb(52, 211, 153); dse.Opacity = 0.72; }
                _ringArc.Data = BuildSmoothArc(_ringCenter, _ringCenter, _ringRadius, -90, 359.4);
            }
        }
        else if (_isProgressMode)
        {
            _isProgressMode = false;
            _ringTrack.StrokeThickness = 1.4;
            _ringArc.StrokeThickness = 3.2;
            _ringArc.Data = BuildSmoothArc(_ringCenter, _ringCenter, _ringRadius, -90, 130);
            _ringArcSub.Opacity = 0.55;
            ApplyVisuals(_isDeepScanOnly);
            if (!_spinRunning)
            {
                _spinBoard.Begin();
                _spinRunning = true;
                _spinBoard.SetSpeedRatio(_mode == OrbMode.Scanning ? 3.8 : _mode == OrbMode.Monitoring ? 2.0 : 1.0);
            }
        }
    }

    private static LinearGradientBrush MakeCometProgressBrush(Color glow) => new()
    {
        StartPoint = new Point(0, 0),
        EndPoint = new Point(1, 1),
        GradientStops =
        [
            new GradientStop(Color.FromArgb(140, glow.R, glow.G, glow.B), 0.0),
            new GradientStop(Color.FromArgb(220, glow.R, glow.G, glow.B), 0.65),
            new GradientStop(Color.FromArgb(250, 224, 247, 255), 1.0)
        ]
    };

    private void OnThemeChanged(bool _)
    {
        if (!_isProgressMode) ApplyVisuals(_isDeepScanOnly);
    }

    private void OnLanguageChanged(string _) => Dispatcher.BeginInvoke(() => ApplyVisuals(_isDeepScanOnly));

    private void ApplyVisuals(bool isDeepScanOnly)
    {
        Color c1, c2, glow;
        if (_mode == OrbMode.Monitoring && _isHover)
        {
            c1 = Color.FromArgb(200, 244, 63, 94); c2 = Color.FromArgb(215, 136, 19, 55); glow = Color.FromRgb(244, 63, 94);
            _iconText.Text = "■"; _iconText.Visibility = Visibility.Visible; _iconText.Margin = new Thickness(0, 0, 0, 2);
            _titleText.Text = LocalizationService.T("orb.stop"); _subText.Text = LocalizationService.T("orb.sub_stop");
        }
        else if (_mode == OrbMode.Monitoring)
        {
            c1 = Color.FromArgb(190, 16, 185, 129); c2 = Color.FromArgb(215, 6, 78, 59); glow = Color.FromRgb(52, 211, 153);
            _iconText.Text = "■"; _iconText.Visibility = Visibility.Visible; _iconText.Margin = new Thickness(0, 0, 0, 2);
            _titleText.Text = LocalizationService.T("orb.live"); _subText.Text = LocalizationService.T("orb.sub_live");
        }
        else if (_mode == OrbMode.Scanning)
        {
            c1 = Color.FromArgb(195, 14, 165, 233); c2 = Color.FromArgb(215, 49, 46, 129); glow = Color.FromRgb(56, 189, 248);
            _iconText.Text = ""; _iconText.Visibility = Visibility.Collapsed;
            _titleText.Text = isDeepScanOnly ? LocalizationService.T("orb.cancel") : LocalizationService.T("orb.scanning");
            _subText.Text = _isProgressMode ? $"{LocalizationService.T("orb.sub_scanning")} {Math.Round(_lastPct)}%" : LocalizationService.T("orb.sub_scanning");
        }
        else
        {
            c1 = Color.FromArgb(185, 34, 211, 238); c2 = Color.FromArgb(215, 23, 37, 84); glow = Color.FromRgb(34, 211, 238);
            _iconText.Text = isDeepScanOnly ? "" : "▶";
            _iconText.Visibility = isDeepScanOnly ? Visibility.Collapsed : Visibility.Visible;
            _iconText.Margin = new Thickness(isDeepScanOnly ? 0 : 4, 0, 0, 2);
            _titleText.Text = isDeepScanOnly ? LocalizationService.T("orb.deepscan") : LocalizationService.T("orb.start");
            _subText.Text = isDeepScanOnly ? LocalizationService.T("orb.sub_deepscan") : LocalizationService.T("orb.sub_start");
        }

        _sphere.Background = new RadialGradientBrush
        {
            GradientOrigin = new Point(0.32, 0.24),
            Center = new Point(0.5, 0.5),
            RadiusX = 0.72,
            RadiusY = 0.72,
            GradientStops =
            [
                new GradientStop(Color.FromArgb(145, 255, 255, 255), 0.0),
                new GradientStop(c1, 0.38),
                new GradientStop(c2, 1.0)
            ]
        };
        if (!_isProgressMode)
        {
            var trackAlpha = ThemeManager.IsLight ? (byte)115 : (byte)62;
            var arcGlow = ThemeManager.IsLight && _mode == OrbMode.Idle ? Color.FromRgb(2, 132, 199) : glow;
            _ringTrack.Stroke = new SolidColorBrush(Color.FromArgb(trackAlpha, arcGlow.R, arcGlow.G, arcGlow.B));
            _ringArc.Stroke = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(1, 1),
                GradientStops =
                [
                    new GradientStop(Color.FromArgb(ThemeManager.IsLight ? (byte)28 : (byte)0, arcGlow.R, arcGlow.G, arcGlow.B), 0.0),
                    new GradientStop(Color.FromArgb(ThemeManager.IsLight ? (byte)220 : (byte)185, arcGlow.R, arcGlow.G, arcGlow.B), 0.55),
                    new GradientStop(ThemeManager.IsLight ? Color.FromArgb(250, 14, 165, 233) : Color.FromArgb(245, 255, 255, 255), 1.0)
                ]
            };
            _ringArc.Effect = new DropShadowEffect { Color = arcGlow, BlurRadius = ThemeManager.IsLight ? 10 : 14, ShadowDepth = 0, Opacity = ThemeManager.IsLight ? 0.45 : 0.72 };
            _ringArcSub.Stroke = new LinearGradientBrush
            {
                StartPoint = new Point(0, 1),
                EndPoint = new Point(1, 0),
                GradientStops =
                [
                    new GradientStop(Color.FromArgb(0, arcGlow.R, arcGlow.G, arcGlow.B), 0.0),
                    new GradientStop(Color.FromArgb(165, arcGlow.R, arcGlow.G, arcGlow.B), 0.7),
                    new GradientStop(ThemeManager.IsLight ? Color.FromArgb(210, 56, 189, 248) : Color.FromArgb(200, 255, 255, 255), 1.0)
                ]
            };
        }
        else if (_mode == OrbMode.Monitoring)
        {
            _ringTrack.Stroke = new SolidColorBrush(Color.FromArgb(62, glow.R, glow.G, glow.B));
            _ringArc.Stroke = _isHover
                ? new LinearGradientBrush(Color.FromRgb(244, 63, 94), Color.FromRgb(251, 113, 133), 45)
                : new LinearGradientBrush(Color.FromRgb(16, 185, 129), Color.FromRgb(45, 212, 191), 45);
            if (_ringArc.Effect is DropShadowEffect re) { re.Color = glow; re.Opacity = 0.78; }
        }
        _pulse1.Stroke = new SolidColorBrush(glow);
        _pulse2.Stroke = new SolidColorBrush(glow);
        _outerGlow.Fill = new RadialGradientBrush(Color.FromArgb(85, glow.R, glow.G, glow.B), Color.FromArgb(0, glow.R, glow.G, glow.B));
        if (_sphere.Effect is DropShadowEffect dse) dse.Color = glow;
    }
}

/// <summary>
/// Animated Glassy Pill Toggle Switch (Enterprise Logging ON/OFF & row switches).
/// </summary>
public sealed class GlassyToggleSwitch : UserControl
{
    private readonly Border _track;
    private readonly Ellipse _thumb;
    private readonly TranslateTransform _thumbTx = new(0, 0);
    private readonly TextBlock _lblOn;
    private readonly TextBlock _lblOff;
    private readonly bool _large;
    private bool _isOn;

    public bool IsOn
    {
        get => _isOn;
        set { if (_isOn == value) return; _isOn = value; UpdateVisual(animate: true); }
    }

    public event Action<bool>? Toggled;

    public GlassyToggleSwitch(bool large = false, bool initial = false)
    {
        _large = large;
        _isOn = initial;
        double w = large ? 96 : 40;
        double h = large ? 44 : 22;
        double td = large ? 32 : 16;

        Width = w;
        Height = h;
        Cursor = Cursors.Hand;

        _track = new Border
        {
            Width = w,
            Height = h,
            CornerRadius = new CornerRadius(h / 2),
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Color.FromArgb(90, 255, 255, 255))
        };

        var g = new Grid();
        _lblOn = new TextBlock { Text = large ? "ON" : "", FontSize = 10, FontWeight = FontWeights.ExtraBold, Foreground = Brushes.White, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(14, 0, 0, 0) };
        _lblOff = new TextBlock { Text = large ? "OFF" : "", FontSize = 10, FontWeight = FontWeights.ExtraBold, Foreground = new SolidColorBrush(Color.FromRgb(180, 198, 224)), VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 0, 13, 0) };

        _thumb = new Ellipse
        {
            Width = td,
            Height = td,
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness((h - td) / 2, 0, 0, 0),
            Fill = new RadialGradientBrush(Colors.White, Color.FromRgb(203, 213, 225)),
            RenderTransform = _thumbTx,
            Effect = new DropShadowEffect { Color = Colors.Black, BlurRadius = 8, ShadowDepth = 2, Opacity = 0.5 }
        };

        g.Children.Add(_lblOn);
        g.Children.Add(_lblOff);
        g.Children.Add(_thumb);
        _track.Child = g;
        Content = _track;

        UpdateVisual(animate: false);
        ThemeManager.ThemeChanged += OnThemeChanged;
        Unloaded += (_, _) => ThemeManager.ThemeChanged -= OnThemeChanged;
        Loaded += (_, _) => { ThemeManager.ThemeChanged -= OnThemeChanged; ThemeManager.ThemeChanged += OnThemeChanged; UpdateVisual(animate: false); };
        MouseLeftButtonUp += (_, e) =>
        {
            e.Handled = true;
            Toggled?.Invoke(!_isOn);
        };
    }

    private void OnThemeChanged(bool _) => UpdateVisual(animate: false);

    private void UpdateVisual(bool animate)
    {
        double targetX = _isOn ? (Width - _thumb.Width - (Height - _thumb.Height)) : 0;
        if (animate)
        {
            _thumbTx.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(targetX, TimeSpan.FromMilliseconds(260)) { EasingFunction = new BackEase { Amplitude = 0.35 } });
        }
        else _thumbTx.X = targetX;

        var light = ThemeManager.IsLight;
        _track.Background = _isOn
            ? new LinearGradientBrush(Color.FromArgb(225, 16, 185, 129), Color.FromArgb(225, 6, 182, 212), 0)
            : new SolidColorBrush(light ? Color.FromArgb(215, 203, 213, 225) : Color.FromArgb(200, 15, 23, 42));
        _track.BorderBrush = new SolidColorBrush(light ? Color.FromArgb(95, 71, 85, 105) : Color.FromArgb(90, 255, 255, 255));
        _lblOff.Foreground = new SolidColorBrush(light ? Color.FromRgb(51, 65, 85) : Color.FromRgb(180, 198, 224));
        _track.Effect = _isOn ? new DropShadowEffect { Color = Color.FromRgb(52, 211, 153), BlurRadius = _large ? 22 : 10, ShadowDepth = 0, Opacity = light ? 0.38 : 0.55 } : null;
        _lblOn.Opacity = _isOn ? 1 : 0;
        _lblOff.Opacity = _isOn ? 0 : 1;
    }
}

/// <summary>
/// Compact animated frosted-glass capsule toggle for switching Dark Glass / Light Glass mode.
/// </summary>
public sealed class GlassyThemeToggle : UserControl
{
    private readonly Border _track;
    private readonly Border _thumb;
    private readonly TextBlock _thumbGlyph;
    private readonly TextBlock _bgHintDark;
    private readonly TextBlock _bgHintLight;
    private readonly TranslateTransform _thumbTx = new(0, 0);
    private bool _isLight;

    public bool IsLight
    {
        get => _isLight;
        set
        {
            if (_isLight == value) return;
            _isLight = value;
            UpdateVisual(animate: true);
        }
    }

    public event Action<bool>? Toggled;

    public GlassyThemeToggle()
    {
        const double w = 62;
        const double h = 30;
        const double td = 24;

        Width = w;
        Height = h;
        Cursor = Cursors.Hand;

        _track = new Border
        {
            Width = w,
            Height = h,
            CornerRadius = new CornerRadius(h / 2),
            BorderThickness = new Thickness(1)
        };

        var g = new Grid();
        _bgHintLight = new TextBlock { Text = "☀", FontSize = 11, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(8, 0, 0, 0), IsHitTestVisible = false };
        _bgHintDark = new TextBlock { Text = "☾", FontSize = 11, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 0, 9, 0), IsHitTestVisible = false };

        _thumbGlyph = new TextBlock
        {
            FontSize = 12,
            FontWeight = FontWeights.Bold,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, -0.5, 0, 0)
        };
        _thumb = new Border
        {
            Width = td,
            Height = td,
            CornerRadius = new CornerRadius(td / 2),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness((h - td) / 2, 0, 0, 0),
            BorderThickness = new Thickness(1),
            RenderTransform = _thumbTx,
            Child = _thumbGlyph
        };

        g.Children.Add(_bgHintLight);
        g.Children.Add(_bgHintDark);
        g.Children.Add(_thumb);
        _track.Child = g;
        Content = _track;

        _isLight = ThemeManager.IsLight;
        UpdateVisual(animate: false);

        MouseLeftButtonUp += (_, e) =>
        {
            e.Handled = true;
            _isLight = !_isLight;
            UpdateVisual(animate: true);
            Toggled?.Invoke(_isLight);
        };
    }

    public void SyncWithoutEvent(bool isLight)
    {
        if (_isLight == isLight) return;
        _isLight = isLight;
        UpdateVisual(animate: true);
    }

    private void UpdateVisual(bool animate)
    {
        double targetX = _isLight ? (Width - _thumb.Width - (Height - _thumb.Height)) : 0;
        if (animate)
            _thumbTx.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(targetX, TimeSpan.FromMilliseconds(260)) { EasingFunction = new BackEase { Amplitude = 0.32 } });
        else
            _thumbTx.X = targetX;

        if (_isLight)
        {
            // Frosted sky-gold light glass
            _track.Background = new LinearGradientBrush(Color.FromArgb(225, 224, 242, 254), Color.FromArgb(235, 254, 243, 199), 0);
            _track.BorderBrush = new SolidColorBrush(Color.FromArgb(145, 2, 132, 199));
            _track.Effect = new DropShadowEffect { Color = Color.FromRgb(245, 158, 11), BlurRadius = 12, ShadowDepth = 0, Opacity = 0.32 };
            _thumb.Background = new RadialGradientBrush(Color.FromRgb(255, 251, 235), Color.FromRgb(251, 191, 36));
            _thumb.BorderBrush = new SolidColorBrush(Color.FromArgb(200, 245, 158, 11));
            _thumb.Effect = new DropShadowEffect { Color = Color.FromRgb(217, 119, 6), BlurRadius = 8, ShadowDepth = 1, Opacity = 0.42 };
            _thumbGlyph.Text = "☀";
            _thumbGlyph.Foreground = new SolidColorBrush(Color.FromRgb(146, 64, 14));
            _bgHintLight.Opacity = 0.0;
            _bgHintDark.Foreground = new SolidColorBrush(Color.FromArgb(140, 51, 65, 85));
            _bgHintDark.Opacity = 0.75;
        }
        else
        {
            // Frosted obsidian cyan-indigo dark glass
            _track.Background = new LinearGradientBrush(Color.FromArgb(220, 15, 23, 42), Color.FromArgb(220, 23, 37, 84), 0);
            _track.BorderBrush = new SolidColorBrush(Color.FromArgb(120, 94, 234, 212));
            _track.Effect = new DropShadowEffect { Color = Color.FromRgb(34, 211, 238), BlurRadius = 12, ShadowDepth = 0, Opacity = 0.30 };
            _thumb.Background = new RadialGradientBrush(Color.FromRgb(224, 242, 254), Color.FromRgb(56, 189, 248));
            _thumb.BorderBrush = new SolidColorBrush(Color.FromArgb(180, 255, 255, 255));
            _thumb.Effect = new DropShadowEffect { Color = Color.FromRgb(34, 211, 238), BlurRadius = 8, ShadowDepth = 0, Opacity = 0.55 };
            _thumbGlyph.Text = "☾";
            _thumbGlyph.Foreground = new SolidColorBrush(Color.FromRgb(12, 74, 110));
            _bgHintLight.Foreground = new SolidColorBrush(Color.FromArgb(160, 253, 224, 71));
            _bgHintLight.Opacity = 0.75;
            _bgHintDark.Opacity = 0.0;
        }
    }
}

/// <summary>
/// High-DPI crisp vector miniature brass alert bell with damped physical pendulum swing,
/// phase-lagged swinging clapper, twin acoustic sound-wave ripple arcs, and mute indicator.
/// </summary>
public sealed class MiniAlertBell : UserControl
{
    private readonly Canvas _bellGroup;
    private readonly Canvas _clapperGroup;
    private readonly RotateTransform _bellRotate = new(0, 15, 3.6);
    private readonly RotateTransform _clapperRotate = new(0, 15, 4.6);
    private readonly ScaleTransform _rootScale = new(1, 1);
    private readonly System.Windows.Shapes.Path _dome;
    private readonly System.Windows.Shapes.Path _lip;
    private readonly Ellipse _crown;
    private readonly Ellipse _clapper;
    private readonly System.Windows.Shapes.Path _waveL;
    private readonly System.Windows.Shapes.Path _waveR;
    private readonly ScaleTransform _waveLScale = new(0.85, 0.85, 15, 12.5);
    private readonly ScaleTransform _waveRScale = new(0.85, 0.85, 15, 12.5);
    private readonly Line _muteSlash;
    private readonly DropShadowEffect _glowEffect;
    private bool _muted;
    private bool _hasOpenAlerts;
    private bool _urgentFlash;

    public MiniAlertBell()
    {
        Width = 23;
        Height = 18;
        SnapsToDevicePixels = false;
        UseLayoutRounding = false;
        Background = Brushes.Transparent;

        var scene = new Canvas
        {
            Width = 30,
            Height = 24,
            ClipToBounds = false,
            RenderTransformOrigin = new Point(0.5, 0.5),
            RenderTransform = _rootScale
        };

        _glowEffect = new DropShadowEffect
        {
            Color = Color.FromRgb(245, 158, 11),
            BlurRadius = 0,
            ShadowDepth = 0,
            Opacity = 0
        };

        // Acoustic sound-wave ripple arcs (appear cleanly during ring)
        _waveL = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse("M 5.4,8.0 A 7.6,7.6 0 0 0 5.4,16.8 M 3.0,6.2 A 10.2,10.2 0 0 0 3.0,18.6"),
            StrokeThickness = 1.45,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Opacity = 0,
            RenderTransform = _waveLScale,
            IsHitTestVisible = false
        };
        _waveR = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse("M 24.6,8.0 A 7.6,7.6 0 0 1 24.6,16.8 M 27.0,6.2 A 10.2,10.2 0 0 1 27.0,18.6"),
            StrokeThickness = 1.45,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Opacity = 0,
            RenderTransform = _waveRScale,
            IsHitTestVisible = false
        };
        scene.Children.Add(_waveL);
        scene.Children.Add(_waveR);

        // Separate clapper group with delayed opposing swing physics
        _clapperGroup = new Canvas { Width = 30, Height = 24, RenderTransform = _clapperRotate, IsHitTestVisible = false };
        _clapper = new Ellipse { Width = 4.6, Height = 4.0 };
        Canvas.SetLeft(_clapper, 12.7);
        Canvas.SetTop(_clapper, 18.2);
        _clapperGroup.Children.Add(_clapper);
        scene.Children.Add(_clapperGroup);

        // Bell body group pivoted at top finial
        _bellGroup = new Canvas { Width = 30, Height = 24, RenderTransform = _bellRotate, Effect = _glowEffect, IsHitTestVisible = false };

        _crown = new Ellipse { Width = 3.8, Height = 3.2, StrokeThickness = 1.35 };
        Canvas.SetLeft(_crown, 13.1);
        Canvas.SetTop(_crown, 1.4);
        _bellGroup.Children.Add(_crown);

        _dome = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse("M 15,4.1 C 11.1,4.1 8.8,7.0 8.5,11.6 L 8.0,15.5 C 7.8,16.9 7.0,17.8 6.2,18.2 C 5.8,18.4 5.9,19.1 6.5,19.1 L 23.5,19.1 C 24.1,19.1 24.2,18.4 23.8,18.2 C 23.0,17.8 22.2,16.9 22.0,15.5 L 21.5,11.6 C 21.2,7.0 18.9,4.1 15,4.1 Z"),
            StrokeThickness = 0.85,
            StrokeLineJoin = PenLineJoin.Round
        };
        _bellGroup.Children.Add(_dome);

        // Specular glass-brass dome reflection crescent
        var shine = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse("M 11.8,6.7 Q 10.6,10.2 10.2,14.8"),
            Stroke = new SolidColorBrush(Color.FromArgb(145, 255, 255, 255)),
            StrokeThickness = 1.35,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            IsHitTestVisible = false
        };
        _bellGroup.Children.Add(shine);

        // Polished rim lip sheen
        _lip = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse("M 7.1,18.0 L 22.9,18.0"),
            StrokeThickness = 1.0,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Opacity = 0.72,
            IsHitTestVisible = false
        };
        _bellGroup.Children.Add(_lip);
        scene.Children.Add(_bellGroup);

        // Clean diagonal mute slash (visible only when muted)
        _muteSlash = new Line
        {
            X1 = 7.0,
            Y1 = 20.6,
            X2 = 23.0,
            Y2 = 3.2,
            Stroke = new SolidColorBrush(Color.FromRgb(244, 63, 94)),
            StrokeThickness = 2.0,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Visibility = Visibility.Collapsed,
            IsHitTestVisible = false
        };
        scene.Children.Add(_muteSlash);

        Content = new Viewbox { Stretch = Stretch.Uniform, Child = scene };
        ApplyPalette();

        ThemeManager.ThemeChanged += OnThemeChanged;
        Unloaded += (_, _) => ThemeManager.ThemeChanged -= OnThemeChanged;
        Loaded += (_, _) => { ThemeManager.ThemeChanged -= OnThemeChanged; ThemeManager.ThemeChanged += OnThemeChanged; ApplyPalette(); };

        MouseEnter += (_, _) =>
        {
            _rootScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.10, TimeSpan.FromMilliseconds(150)));
            _rootScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.10, TimeSpan.FromMilliseconds(150)));
        };
        MouseLeave += (_, _) =>
        {
            _rootScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(150)));
            _rootScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(150)));
        };
    }

    private void OnThemeChanged(bool _) => ApplyPalette();

    public void SetMuted(bool muted)
    {
        if (_muted == muted) return;
        _muted = muted;
        _muteSlash.Visibility = muted ? Visibility.Visible : Visibility.Collapsed;
        ApplyPalette();
    }

    public void SetHasOpenAlerts(bool hasOpen)
    {
        if (_hasOpenAlerts == hasOpen) return;
        _hasOpenAlerts = hasOpen;
        ApplyPalette();
    }

    public void Ring(bool urgent = false)
    {
        _urgentFlash = urgent;
        ApplyPalette();

        double amp = urgent ? 24.0 : 20.0;
        var ease = new SineEase { EasingMode = EasingMode.EaseInOut };

        // 1. Damped physical pendulum swing on bell dome
        var bellAnim = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(0))));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(80)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.85, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(175)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp * 0.68, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(275)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.50, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(385)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp * 0.33, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(500)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.20, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(625)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp * 0.10, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(755)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.04, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(885)), ease));
        bellAnim.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(1010)), ease));
        _bellRotate.BeginAnimation(RotateTransform.AngleProperty, bellAnim);

        // 2. Inertial lag on inner brass clapper (clamped within ±12° of dome so it ALWAYS strikes inside the lip)
        var lag = urgent ? 12.0 : 10.5;
        var clapAnim = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(0))));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp - lag, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(80)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.85 + lag, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(175)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp * 0.68 - lag * 0.82, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(275)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.50 + lag * 0.65, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(385)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp * 0.33 - lag * 0.48, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(500)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.20 + lag * 0.32, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(625)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(amp * 0.10 - lag * 0.18, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(755)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(-amp * 0.04 + lag * 0.08, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(885)), ease));
        clapAnim.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(1010)), ease));
        _clapperRotate.BeginAnimation(RotateTransform.AngleProperty, clapAnim);

        // 3. Twin acoustic sound-wave ripple pulses synced to the double-tap ring (0 ms & 140 ms)
        var waveOp = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        waveOp.KeyFrames.Add(new DiscreteDoubleKeyFrame(0.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(0))));
        waveOp.KeyFrames.Add(new LinearDoubleKeyFrame(0.95, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(35))));
        waveOp.KeyFrames.Add(new LinearDoubleKeyFrame(0.18, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(140))));
        waveOp.KeyFrames.Add(new LinearDoubleKeyFrame(1.00, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(185))));
        waveOp.KeyFrames.Add(new LinearDoubleKeyFrame(0.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(840))));
        _waveL.BeginAnimation(OpacityProperty, waveOp);
        _waveR.BeginAnimation(OpacityProperty, waveOp);

        var waveSc = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        waveSc.KeyFrames.Add(new DiscreteDoubleKeyFrame(0.84, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(0))));
        waveSc.KeyFrames.Add(new LinearDoubleKeyFrame(1.10, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(140))));
        waveSc.KeyFrames.Add(new DiscreteDoubleKeyFrame(0.92, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(145))));
        waveSc.KeyFrames.Add(new LinearDoubleKeyFrame(1.24, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(840))));
        _waveLScale.BeginAnimation(ScaleTransform.ScaleXProperty, waveSc);
        _waveLScale.BeginAnimation(ScaleTransform.ScaleYProperty, waveSc);
        _waveRScale.BeginAnimation(ScaleTransform.ScaleXProperty, waveSc);
        _waveRScale.BeginAnimation(ScaleTransform.ScaleYProperty, waveSc);

        // 4. Warm metallic flash glow during ring, then decay cleanly
        var glowCol = urgent ? Color.FromRgb(244, 63, 94) : Color.FromRgb(251, 191, 36);
        _glowEffect.Color = glowCol;
        var glowOp = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        glowOp.KeyFrames.Add(new LinearDoubleKeyFrame(0.88, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(60))));
        glowOp.KeyFrames.Add(new LinearDoubleKeyFrame(0.92, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(180))));
        glowOp.KeyFrames.Add(new LinearDoubleKeyFrame(0.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(1080))));
        glowOp.Completed += (_, _) => { _urgentFlash = false; ApplyPalette(); };
        _glowEffect.BeginAnimation(DropShadowEffect.OpacityProperty, glowOp);
        var glowBlur = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        glowBlur.KeyFrames.Add(new LinearDoubleKeyFrame(11.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(80))));
        glowBlur.KeyFrames.Add(new LinearDoubleKeyFrame(0.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(1080))));
        _glowEffect.BeginAnimation(DropShadowEffect.BlurRadiusProperty, glowBlur);
    }

    private void ApplyPalette()
    {
        var light = ThemeManager.IsLight;
        Color cTop, cMid, cBot, stroke, wave;

        if (_muted)
        {
            cTop = light ? Color.FromRgb(148, 163, 184) : Color.FromRgb(100, 116, 139);
            cMid = light ? Color.FromRgb(100, 116, 139) : Color.FromRgb(71, 85, 105);
            cBot = light ? Color.FromRgb(71, 85, 105) : Color.FromRgb(51, 65, 85);
            stroke = light ? Color.FromRgb(71, 85, 105) : Color.FromRgb(148, 163, 184);
            wave = Color.FromRgb(148, 163, 184);
        }
        else if (_urgentFlash)
        {
            cTop = Color.FromRgb(254, 205, 211);
            cMid = Color.FromRgb(244, 63, 94);
            cBot = Color.FromRgb(159, 18, 57);
            stroke = Color.FromRgb(255, 228, 230);
            wave = Color.FromRgb(251, 113, 133);
        }
        else if (_hasOpenAlerts)
        {
            // Rich polished brass-gold when alerts are open
            cTop = Color.FromRgb(254, 240, 138);
            cMid = Color.FromRgb(245, 158, 11);
            cBot = light ? Color.FromRgb(180, 83, 9) : Color.FromRgb(161, 98, 7);
            stroke = light ? Color.FromRgb(146, 64, 14) : Color.FromRgb(253, 224, 71);
            wave = light ? Color.FromRgb(217, 119, 6) : Color.FromRgb(251, 191, 36);
        }
        else
        {
            // Calm satin warm brass-amber idle
            cTop = light ? Color.FromRgb(253, 230, 138) : Color.FromRgb(253, 230, 138);
            cMid = light ? Color.FromRgb(217, 119, 6) : Color.FromRgb(217, 145, 36);
            cBot = light ? Color.FromRgb(146, 64, 14) : Color.FromRgb(146, 86, 14);
            stroke = light ? Color.FromRgb(120, 53, 15) : Color.FromRgb(251, 191, 36);
            wave = light ? Color.FromRgb(217, 119, 6) : Color.FromRgb(251, 191, 36);
        }

        _dome.Fill = new LinearGradientBrush(
            [
                new GradientStop(cTop, 0.0),
                new GradientStop(cMid, 0.50),
                new GradientStop(cBot, 1.0)
            ],
            new Point(0.15, 0.0),
            new Point(0.85, 1.0));
        _dome.Stroke = new SolidColorBrush(stroke);
        _crown.Stroke = new SolidColorBrush(stroke);
        _clapper.Fill = new RadialGradientBrush(cTop, cBot);
        _lip.Stroke = new SolidColorBrush(Color.FromArgb(200, cTop.R, cTop.G, cTop.B));
        _waveL.Stroke = new SolidColorBrush(wave);
        _waveR.Stroke = new SolidColorBrush(wave);
    }
}

/// <summary>
/// Crisp native WPF vector charts (EPS Area Sparkline, Severity Donut, Horizontal Bars).
/// </summary>
public static class LiveCharts
{
    public static void DrawEpsChart(Canvas canvas, IReadOnlyList<EpsPoint> points)
    {
        canvas.Children.Clear();
        var w = canvas.ActualWidth > 40 ? canvas.ActualWidth : 520;
        var h = canvas.ActualHeight > 40 ? canvas.ActualHeight : 175;
        double padL = 36, padR = 12, padT = 12, padB = 22;
        double pw = Math.Max(40, w - padL - padR);
        double ph = Math.Max(40, h - padT - padB);

        var maxVal = Math.Max(10.0, points.Count > 0 ? points.Max(p => p.Eps) : 10.0);

        var light = ThemeManager.IsLight;
        var gridCol = light ? Color.FromArgb(38, 51, 65, 85) : Color.FromArgb(26, 148, 197, 255);
        var axisCol = light ? Color.FromRgb(71, 85, 105) : Color.FromRgb(100, 122, 153);
        var lineCol = light ? Color.FromRgb(2, 132, 199) : Color.FromRgb(34, 211, 238);

        for (int i = 0; i <= 3; i++)
        {
            double y = padT + ph * i / 3.0;
            canvas.Children.Add(new Line { X1 = padL, Y1 = y, X2 = w - padR, Y2 = y, Stroke = new SolidColorBrush(gridCol), StrokeThickness = 1 });
            var lbl = new TextBlock { Text = Math.Round(maxVal * (1 - i / 3.0)).ToString(), FontSize = 10, Foreground = new SolidColorBrush(axisCol), FontFamily = new FontFamily("Cascadia Mono, Consolas") };
            Canvas.SetLeft(lbl, 4); Canvas.SetTop(lbl, y - 7);
            canvas.Children.Add(lbl);
        }

        if (points.Count < 2)
        {
            var hint = new TextBlock { Text = "Waiting for live stream… Click the circular Start button to begin deep scan & monitoring.", Foreground = new SolidColorBrush(axisCol), FontSize = 12 };
            Canvas.SetLeft(hint, padL + 8); Canvas.SetTop(hint, padT + ph / 2 - 8);
            canvas.Children.Add(hint);
            return;
        }

        var linePts = new PointCollection();
        var areaPts = new PointCollection { new Point(padL, padT + ph) };
        double stepX = pw / Math.Max(1, points.Count - 1);

        for (int i = 0; i < points.Count; i++)
        {
            double x = padL + i * stepX;
            double y = padT + ph - (points[i].Eps / maxVal) * ph;
            linePts.Add(new Point(x, y));
            areaPts.Add(new Point(x, y));
        }
        areaPts.Add(new Point(padL + (points.Count - 1) * stepX, padT + ph));

        canvas.Children.Add(new Polygon
        {
            Points = areaPts,
            Fill = new LinearGradientBrush(Color.FromArgb(light ? (byte)68 : (byte)88, lineCol.R, lineCol.G, lineCol.B), Color.FromArgb(6, lineCol.R, lineCol.G, lineCol.B), 90)
        });
        canvas.Children.Add(new Polyline
        {
            Points = linePts,
            Stroke = new SolidColorBrush(lineCol),
            StrokeThickness = 2.2
        });

        for (int i = 0; i < points.Count; i++)
        {
            if (points[i].Alerts > 0)
            {
                var dot = new Ellipse { Width = 7, Height = 7, Fill = new SolidColorBrush(Color.FromRgb(244, 63, 94)) };
                Canvas.SetLeft(dot, linePts[i].X - 3.5);
                Canvas.SetTop(dot, linePts[i].Y - 3.5);
                canvas.Children.Add(dot);
            }
        }
    }

    public static void DrawDonutChart(Canvas canvas, IReadOnlyList<(string Label, int Value, Color Color)> entries)
    {
        canvas.Children.Clear();
        double w = canvas.ActualWidth > 20 ? canvas.ActualWidth : 170;
        double h = canvas.ActualHeight > 20 ? canvas.ActualHeight : 170;
        double cx = w / 2, cy = h / 2;
        double r = Math.Min(w, h) * 0.39;
        double stroke = 17;
        int total = entries.Sum(e => e.Value);

        var light = ThemeManager.IsLight;
        if (total == 0)
        {
            var empty = new Ellipse { Width = r * 2, Height = r * 2, Stroke = new SolidColorBrush(light ? Color.FromArgb(44, 51, 65, 85) : Color.FromArgb(30, 148, 197, 255)), StrokeThickness = stroke };
            Canvas.SetLeft(empty, cx - r); Canvas.SetTop(empty, cy - r);
            canvas.Children.Add(empty);
        }
        else
        {
            double angle = -Math.PI / 2;
            foreach (var e in entries.Where(x => x.Value > 0))
            {
                double sweep = (e.Value / (double)total) * Math.PI * 2;
                if (sweep >= Math.PI * 1.999)
                {
                    var full = new Ellipse { Width = r * 2, Height = r * 2, Stroke = new SolidColorBrush(e.Color), StrokeThickness = stroke };
                    Canvas.SetLeft(full, cx - r); Canvas.SetTop(full, cy - r);
                    canvas.Children.Add(full);
                }
                else
                {
                    var p1 = new Point(cx + r * Math.Cos(angle), cy + r * Math.Sin(angle));
                    var p2 = new Point(cx + r * Math.Cos(angle + sweep), cy + r * Math.Sin(angle + sweep));
                    var fig = new PathFigure { StartPoint = p1, IsClosed = false };
                    fig.Segments.Add(new ArcSegment(p2, new Size(r, r), 0, sweep > Math.PI, SweepDirection.Clockwise, true));
                    var path = new System.Windows.Shapes.Path { Data = new PathGeometry([fig]), Stroke = new SolidColorBrush(e.Color), StrokeThickness = stroke };
                    canvas.Children.Add(path);
                }
                angle += sweep;
            }
        }

        var num = new TextBlock { Text = total.ToString("N0"), FontSize = 18, FontWeight = FontWeights.ExtraBold, Foreground = ThemeManager.Brush("TextHeading"), FontFamily = new FontFamily("Cascadia Mono, Consolas"), Width = 100, TextAlignment = TextAlignment.Center };
        Canvas.SetLeft(num, cx - 50); Canvas.SetTop(num, cy - 15);
        var cap = new TextBlock { Text = "EVENTS", FontSize = 9.5, FontWeight = FontWeights.Bold, Foreground = ThemeManager.Brush("TextMuted"), Width = 100, TextAlignment = TextAlignment.Center };
        Canvas.SetLeft(cap, cx - 50); Canvas.SetTop(cap, cy + 7);
        canvas.Children.Add(num);
        canvas.Children.Add(cap);
    }

    public static UIElement BuildBars(IReadOnlyList<(string Label, double Value, string Display)> items, Color start, Color end)
    {
        var panel = new StackPanel();
        if (items.Count == 0)
        {
            panel.Children.Add(new TextBlock { Text = "No data collected yet. Run Deep Scan or Start monitoring.", Foreground = ThemeManager.Brush("TextMuted"), FontSize = 12 });
            return panel;
        }
        var light = ThemeManager.IsLight;
        double max = Math.Max(1.0, items.Max(i => i.Value));
        foreach (var item in items)
        {
            var row = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(195) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(90) });

            var lbl = new TextBlock { Text = item.Label, Foreground = ThemeManager.Brush("TextMain"), FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, ToolTip = item.Label };
            var track = new Border { Height = 9, CornerRadius = new CornerRadius(5), Background = new SolidColorBrush(light ? Color.FromArgb(26, 15, 23, 42) : Color.FromArgb(18, 255, 255, 255)), Margin = new Thickness(10, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
            var pct = Math.Clamp(item.Value / max, 0.02, 1.0);
            var fill = new Border
            {
                HorizontalAlignment = HorizontalAlignment.Left,
                CornerRadius = new CornerRadius(5),
                Background = new LinearGradientBrush(start, end, 0)
            };
            track.SizeChanged += (_, e) => fill.Width = Math.Max(4, e.NewSize.Width * pct);
            track.Child = fill;

            var val = new TextBlock { Text = item.Display, Foreground = ThemeManager.Brush("TextMuted"), FontSize = 11.5, FontFamily = new FontFamily("Cascadia Mono, Consolas"), HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };

            Grid.SetColumn(lbl, 0); Grid.SetColumn(track, 1); Grid.SetColumn(val, 2);
            row.Children.Add(lbl); row.Children.Add(track); row.Children.Add(val);
            panel.Children.Add(row);
        }
        return panel;
    }

    public static UIElement BuildCountryBars(IReadOnlyList<(string IsoCode, string Label, double Value, string Display)> items, Color start, Color end)
    {
        var panel = new StackPanel();
        if (items.Count == 0)
        {
            panel.Children.Add(new TextBlock { Text = "No geo-located countries yet. Start monitoring or scan active sockets.", Foreground = ThemeManager.Brush("TextMuted"), FontSize = 12 });
            return panel;
        }
        var light = ThemeManager.IsLight;
        double max = Math.Max(1.0, items.Max(i => i.Value));
        foreach (var item in items)
        {
            var row = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(205) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(60) });

            var lblWrap = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            var flag = CountryFlagUi.BuildFlagElement(item.IsoCode, 18, 12, new Thickness(0, 0, 7, 0));
            if (flag is not null) lblWrap.Children.Add(flag);
            var lbl = new TextBlock { Text = item.Label, Foreground = ThemeManager.Brush("TextMain"), FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, ToolTip = item.Label, MaxWidth = 175 };
            lblWrap.Children.Add(lbl);

            var track = new Border { Height = 9, CornerRadius = new CornerRadius(5), Background = new SolidColorBrush(light ? Color.FromArgb(26, 15, 23, 42) : Color.FromArgb(18, 255, 255, 255)), Margin = new Thickness(10, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
            var pct = Math.Clamp(item.Value / max, 0.02, 1.0);
            var fill = new Border
            {
                HorizontalAlignment = HorizontalAlignment.Left,
                CornerRadius = new CornerRadius(5),
                Background = new LinearGradientBrush(start, end, 0)
            };
            track.SizeChanged += (_, e) => fill.Width = Math.Max(4, e.NewSize.Width * pct);
            track.Child = fill;

            var val = new TextBlock { Text = item.Display, Foreground = ThemeManager.Brush("TextMuted"), FontSize = 11.5, FontFamily = new FontFamily("Cascadia Mono, Consolas"), HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };

            Grid.SetColumn(lblWrap, 0); Grid.SetColumn(track, 1); Grid.SetColumn(val, 2);
            row.Children.Add(lblWrap); row.Children.Add(track); row.Children.Add(val);
            panel.Children.Add(row);
        }
        return panel;
    }

    public static Border Badge(string text, string kind = "Info")
    {
        var light = ThemeManager.IsLight;
        var (bg, fg, brd) = kind switch
        {
            "Critical" or "Failed" or "FAILED" or "AccessDenied" or "Disabled" =>
                light ? (Color.FromArgb(30, 220, 38, 38), Color.FromRgb(153, 27, 27), Color.FromArgb(95, 220, 38, 38))
                      : (Color.FromArgb(55, 239, 68, 68), Color.FromRgb(252, 165, 165), Color.FromArgb(110, 239, 68, 68)),
            "High" or "Error" or "AuditFailure" =>
                light ? (Color.FromArgb(26, 225, 29, 72), Color.FromRgb(159, 18, 57), Color.FromArgb(85, 225, 29, 72))
                      : (Color.FromArgb(46, 244, 63, 94), Color.FromRgb(253, 164, 175), Color.FromArgb(95, 244, 63, 94)),
            "Medium" or "Warning" or "WARNING" =>
                light ? (Color.FromArgb(32, 217, 119, 6), Color.FromRgb(146, 64, 14), Color.FromArgb(95, 217, 119, 6))
                      : (Color.FromArgb(46, 245, 158, 11), Color.FromRgb(253, 230, 138), Color.FromArgb(95, 245, 158, 11)),
            "Enabled" or "OK" or "ALREADY_OK" or "Success" or "Cleaned" or "ArchivedAndCleaned" =>
                light ? (Color.FromArgb(28, 5, 150, 105), Color.FromRgb(6, 95, 70), Color.FromArgb(90, 5, 150, 105))
                      : (Color.FromArgb(44, 52, 211, 153), Color.FromRgb(110, 231, 183), Color.FromArgb(95, 52, 211, 153)),
            "Verbose" or "SKIPPED" or "NotAvailable" =>
                light ? (Color.FromArgb(28, 71, 85, 105), Color.FromRgb(51, 65, 85), Color.FromArgb(75, 100, 116, 139))
                      : (Color.FromArgb(32, 148, 163, 184), Color.FromRgb(203, 213, 225), Color.FromArgb(60, 148, 163, 184)),
            _ =>
                light ? (Color.FromArgb(26, 2, 132, 199), Color.FromRgb(7, 89, 133), Color.FromArgb(85, 2, 132, 199))
                      : (Color.FromArgb(36, 34, 211, 238), Color.FromRgb(165, 243, 252), Color.FromArgb(75, 34, 211, 238))
        };
        return new Border
        {
            Background = new SolidColorBrush(bg),
            BorderBrush = new SolidColorBrush(brd),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(999),
            Padding = new Thickness(8, 2, 8, 2),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock { Text = text, FontSize = 10.5, FontWeight = FontWeights.Bold, Foreground = new SolidColorBrush(fg) }
        };
    }
}
