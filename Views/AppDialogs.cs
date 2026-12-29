using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Wlm.Backend;
using Wlm.Controls;

namespace Wlm.Views;

public static class AppDialogs
{
    public static Window CreateGlassDialog(Window owner, string title, double width = 760, double height = 560)
    {
        var w = new Window
        {
            Owner = owner,
            Title = title,
            Width = width,
            Height = height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            WindowStyle = WindowStyle.ToolWindow,
            ResizeMode = ResizeMode.CanResize
        };
        w.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape && w.ResizeMode == ResizeMode.CanResize) w.Close(); };
        w.SetResourceReference(Control.BackgroundProperty, "BgDialog");
        w.SetResourceReference(Control.ForegroundProperty, "TextMain");
        return w;
    }

    private static FrameworkElement BuildSelectableSubtitleBar(string subtitle)
    {
        var wrap = new Border
        {
            CornerRadius = new CornerRadius(7),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(9, 5, 9, 5),
            Margin = new Thickness(0, 5, 0, 0)
        };
        wrap.SetResourceReference(Border.BackgroundProperty, "BgSubtle");
        wrap.SetResourceReference(Border.BorderBrushProperty, "BorderSubtle");
        var tb = new TextBox
        {
            Text = subtitle,
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            AcceptsReturn = false,
            BorderThickness = new Thickness(0),
            Background = Brushes.Transparent,
            Padding = new Thickness(0),
            MinHeight = 0,
            VerticalContentAlignment = VerticalAlignment.Top,
            FontSize = 11.5,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            Cursor = System.Windows.Input.Cursors.IBeam
        };
        tb.SetResourceReference(Control.ForegroundProperty, "TextMuted");
        wrap.Child = tb;
        return wrap;
    }

    private static void TryOpenInExplorer(Window owner, string? pathText)
    {
        if (string.IsNullOrWhiteSpace(pathText)) return;
        try
        {
            var trimmed = pathText.Trim();
            if (System.IO.File.Exists(trimmed))
            {
                var psi = new System.Diagnostics.ProcessStartInfo("explorer.exe") { UseShellExecute = false };
                psi.ArgumentList.Add("/select," + trimmed);
                System.Diagnostics.Process.Start(psi);
            }
            else if (System.IO.Directory.Exists(trimmed))
            {
                var psi = new System.Diagnostics.ProcessStartInfo("explorer.exe") { UseShellExecute = false };
                psi.ArgumentList.Add(trimmed);
                System.Diagnostics.Process.Start(psi);
            }
        }
        catch (Exception ex) { MessageBox.Show(owner, ex.Message, "Open Folder"); }
    }

    public static void ShowTextViewer(Window owner, string title, string subtitle, string text)
    {
        var dlg = CreateGlassDialog(owner, title, 900, 640);
        var root = new Grid { Margin = new Thickness(16) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var hdr = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        var tTb = new TextBlock { Text = title, FontSize = 16, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap };
        tTb.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        hdr.Children.Add(tTb);
        if (!string.IsNullOrWhiteSpace(subtitle))
            hdr.Children.Add(BuildSelectableSubtitleBar(subtitle));
        Grid.SetRow(hdr, 0);

        var tb = new TextBox
        {
            Text = text,
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalContentAlignment = VerticalAlignment.Top,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11.8,
            Padding = new Thickness(12)
        };
        tb.SetResourceReference(Control.BackgroundProperty, "BgDialogText");
        tb.SetResourceReference(Control.ForegroundProperty, "FgDialogText");
        Grid.SetRow(tb, 1);

        var bottomRow = new DockPanel { Margin = new Thickness(0, 12, 0, 0) };
        var chkWrap = new CheckBox { Content = "Wrap long lines", IsChecked = true, VerticalAlignment = VerticalAlignment.Center };
        chkWrap.Click += (_, _) => tb.TextWrapping = chkWrap.IsChecked == true ? TextWrapping.Wrap : TextWrapping.NoWrap;

        var rhs = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        if (!string.IsNullOrWhiteSpace(subtitle))
        {
            var copyPath = new Button { Content = "Copy Path / Info", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(11, 6, 11, 6) };
            copyPath.Click += (_, _) => { try { Clipboard.SetText(subtitle); copyPath.Content = "Copied!"; } catch { } };
            rhs.Children.Add(copyPath);

            var cleanPath = subtitle.Trim();
            if (System.IO.File.Exists(cleanPath) || System.IO.Directory.Exists(cleanPath))
            {
                var openDir = new Button { Content = "Show in Folder", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(11, 6, 11, 6) };
                openDir.Click += (_, _) => TryOpenInExplorer(dlg, cleanPath);
                rhs.Children.Add(openDir);
            }
        }
        var copyAll = new Button { Content = "Copy Text", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(11, 6, 11, 6) };
        copyAll.Click += (_, _) => { try { Clipboard.SetText(text); copyAll.Content = "Copied!"; } catch { } };
        var closeBtn = new Button { Content = "Close", Style = (Style)Application.Current.FindResource("PrimaryButton"), Width = 100 };
        closeBtn.Click += (_, _) => dlg.Close();
        rhs.Children.Add(copyAll);
        rhs.Children.Add(closeBtn);
        DockPanel.SetDock(rhs, Dock.Right);
        bottomRow.Children.Add(rhs);
        bottomRow.Children.Add(chkWrap);
        Grid.SetRow(bottomRow, 2);

        root.Children.Add(hdr);
        root.Children.Add(tb);
        root.Children.Add(bottomRow);
        dlg.Content = root;
        dlg.ShowDialog();
    }

    public static void ShowGeoDetailsDialog(Window owner, string title, string subtitle, string? iso2, string geoBadgeText, string text)
    {
        var dlg = CreateGlassDialog(owner, title, 900, 650);
        var root = new Grid { Margin = new Thickness(16) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var hdr = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        var tTb = new TextBlock { Text = title, FontSize = 16, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap };
        tTb.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        hdr.Children.Add(tTb);
        if (!string.IsNullOrWhiteSpace(subtitle))
            hdr.Children.Add(BuildSelectableSubtitleBar(subtitle));
        Grid.SetRow(hdr, 0);

        var geoBanner = new Border
        {
            CornerRadius = new CornerRadius(10),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(11, 7, 11, 7),
            Margin = new Thickness(0, 0, 0, 10),
            Child = CountryFlagUi.BuildFlagBadge(iso2, geoBadgeText, 24, 16)
        };
        geoBanner.SetResourceReference(Border.BackgroundProperty, "BgSubtle");
        geoBanner.SetResourceReference(Border.BorderBrushProperty, "BorderGlow");
        Grid.SetRow(geoBanner, 1);

        var tb = new TextBox
        {
            Text = text,
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalContentAlignment = VerticalAlignment.Top,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11.8,
            Padding = new Thickness(12)
        };
        tb.SetResourceReference(Control.BackgroundProperty, "BgDialogText");
        tb.SetResourceReference(Control.ForegroundProperty, "FgDialogText");
        Grid.SetRow(tb, 2);

        var bottomRow = new DockPanel { Margin = new Thickness(0, 12, 0, 0) };
        var chkWrap = new CheckBox { Content = "Wrap long lines", IsChecked = true, VerticalAlignment = VerticalAlignment.Center };
        chkWrap.Click += (_, _) => tb.TextWrapping = chkWrap.IsChecked == true ? TextWrapping.Wrap : TextWrapping.NoWrap;
        var rhs = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        var copyAll = new Button { Content = "Copy Details", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(11, 6, 11, 6) };
        copyAll.Click += (_, _) => { try { Clipboard.SetText(text); copyAll.Content = "Copied!"; } catch { } };
        var closeBtn = new Button { Content = "Close", Style = (Style)Application.Current.FindResource("PrimaryButton"), Width = 100 };
        closeBtn.Click += (_, _) => dlg.Close();
        rhs.Children.Add(copyAll);
        rhs.Children.Add(closeBtn);
        DockPanel.SetDock(rhs, Dock.Right);
        bottomRow.Children.Add(rhs);
        bottomRow.Children.Add(chkWrap);
        Grid.SetRow(bottomRow, 3);

        root.Children.Add(hdr);
        root.Children.Add(geoBanner);
        root.Children.Add(tb);
        root.Children.Add(bottomRow);
        dlg.Content = root;
        dlg.ShowDialog();
    }

    public static void ShowEventInspector(Window owner, WlmCore core, UnifiedLogEvent ev)
    {
        var dlg = CreateGlassDialog(owner, $"Event Inspector — #{ev.Seq}", 800, 620);
        var root = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(16), Background = Brushes.Transparent };
        var sp = new StackPanel();

        var top = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };
        var titleSt = new StackPanel();
        var evTitle = new TextBlock { Text = $"Event #{ev.Seq} — {ev.SourceName}", FontSize = 16, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap };
        evTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var evSub = new TextBlock { Text = $"{ev.SourceKind} · {ev.Category} · {ev.Format}", FontSize = 12, TextWrapping = TextWrapping.Wrap };
        evSub.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        titleSt.Children.Add(evTitle);
        titleSt.Children.Add(evSub);
        top.Children.Add(titleSt);
        var bmBtn = new Button { Content = ev.Bookmarked ? "★ Bookmarked" : "☆ Bookmark", Style = (Style)Application.Current.FindResource("GlassButton"), HorizontalAlignment = HorizontalAlignment.Right };
        bmBtn.Click += (_, _) =>
        {
            var bm = core.State.ToggleBookmark(ev.Seq);
            bmBtn.Content = bm ? "★ Bookmarked" : "☆ Bookmark";
        };
        DockPanel.SetDock(bmBtn, Dock.Right);
        top.Children.Insert(0, bmBtn);
        sp.Children.Add(top);

        void AddKV(string k, string v)
        {
            var p = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            var kt = new TextBlock { Text = k, FontSize = 10.2, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 3) };
            kt.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
            p.Children.Add(kt);
            var vt = new TextBox
            {
                Text = v,
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                AcceptsReturn = true,
                VerticalContentAlignment = VerticalAlignment.Top,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                MaxHeight = 220,
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = 11.8
            };
            p.Children.Add(vt);
            sp.Children.Add(p);
        }

        var badgeRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
        badgeRow.Children.Add(LiveCharts.Badge(ev.Severity, ev.Severity));
        if (ev.MitreId is not null)
        {
            var mb = LiveCharts.Badge($"MITRE {ev.MitreId}", "Critical");
            mb.Margin = new Thickness(8, 0, 0, 0);
            badgeRow.Children.Add(mb);
        }
        sp.Children.Add(badgeRow);

        AddKV("TIMESTAMP (UTC)", ev.TimestampUtc.ToString("o"));
        AddKV("EVENT ID / PROVIDER", $"{ev.EventId?.ToString() ?? "—"} · {ev.Provider}");
        AddKV("HOST / USER / IP", $"{ev.Computer} · {ev.User} · {ev.IpAddress}");
        if (ev.IsNetworkEvent || !string.IsNullOrWhiteSpace(ev.DestIp) || !string.IsNullOrWhiteSpace(ev.GeoSummary))
        {
            if (!string.IsNullOrWhiteSpace(ev.CountryCode))
            {
                var geoBanner = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(10, 6, 10, 6),
                    Margin = new Thickness(0, 0, 0, 6),
                    Child = CountryFlagUi.BuildFlagBadge(ev.CountryCode, $"{CountryFlagUi.FormatCountryLabel(ev.CountryCode)} · {(string.IsNullOrEmpty(ev.CityRegion) ? ev.GeoSummary : ev.CityRegion)} · Risk {ev.IpRiskScore}/100 ({ev.IpRiskLabel})", 22, 15)
                };
                geoBanner.SetResourceReference(Border.BackgroundProperty, "BgSubtle");
                geoBanner.SetResourceReference(Border.BorderBrushProperty, "BorderGlow");
                sp.Children.Add(geoBanner);
            }
            var geoTxt = $"IP: {ev.DestIp}   Port: {(ev.Port?.ToString() ?? "—")}   Proto: {(string.IsNullOrEmpty(ev.Protocol) ? "—" : ev.Protocol)}\nGeo: {(string.IsNullOrEmpty(ev.GeoSummary) ? "—" : ev.GeoSummary)}   City/Region: {(string.IsNullOrEmpty(ev.CityRegion) ? "—" : ev.CityRegion)}   Coords: {(ev.GeoLat.HasValue ? $"{ev.GeoLat:0.0000}, {ev.GeoLon:0.0000}" : "—")}\nASN/ISP: {(string.IsNullOrEmpty(ev.AsnInfo) ? "—" : ev.AsnInfo)}\nThreat/Proxy: {(string.IsNullOrEmpty(ev.ProxyThreat) ? "Clean" : ev.ProxyThreat)}   Risk: {ev.IpRiskScore}/100 ({ev.IpRiskLabel})";
            AddKV("TRACKING DB GEO / THREAT INTELLIGENCE", geoTxt);
        }
        AddKV("CHANNEL / FILE PATH", ev.ChannelOrPath);
        if (core.Corpus.LookupEventId(ev.EventId) is { } eidInfo)
            AddKV("OSSEM / EVTX EVENT-ID INTELLIGENCE", $"Event {eidInfo.EventId}: {eidInfo.Title} ({eidInfo.MitreHint})\n{eidInfo.Description}");
        if (core.Corpus.LookupLolbas(ev.ProcessName) is { } lol)
            AddKV("LOLBAS ABUSE INTELLIGENCE", $"{lol.Name} · {lol.Category} · {lol.MitreId}\n{lol.Description}{(string.IsNullOrEmpty(lol.SampleCommand) ? "" : $"\nSample Abuse: {lol.SampleCommand}")}");
        if (!string.IsNullOrWhiteSpace(ev.MitreId) && core.Corpus.LookupAtomic(ev.MitreId) is { } atom)
            AddKV("ATOMIC RED TEAM VALIDATION", $"{atom.TechniqueId}: {atom.TestCount} purple-team simulation test(s)\nExamples: {atom.SampleNames}");
        if (!string.IsNullOrWhiteSpace(ev.CommandLine)) AddKV("COMMAND LINE / SCRIPTBLOCK", ev.CommandLine);
        AddKV("MESSAGE", ev.Message);
        AddKV("RAW XML / PAYLOAD", string.IsNullOrWhiteSpace(ev.RawData) ? ev.Message : ev.RawData);

        root.Content = sp;
        dlg.Content = root;
        dlg.ShowDialog();
    }

    public static void ShowScriptAuditFindings(Window owner, List<ScriptAuditFinding> findings)
    {
        var dlg = CreateGlassDialog(owner, "Cybersecurity Audit: Original Script vs. WLMM Engine v2.0", 860, 640);
        var sv = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(16), Background = Brushes.Transparent };
        var sp = new StackPanel();
        var saHdr = new TextBlock { Text = "10 Critical & High Security/Accuracy Improvements Built Directly Into WLMM.exe", FontSize = 15, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 12) };
        saHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        sp.Children.Add(saHdr);

        foreach (var f in findings)
        {
            var card = new Border
            {
                Style = (Style)Application.Current.FindResource("KpiCard"),
                Margin = new Thickness(0, 0, 0, 10)
            };
            var cs = new StackPanel();
            var h = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 6) };
            h.Children.Add(LiveCharts.Badge(f.Severity, f.Severity));
            var area = new TextBlock { Text = f.Area, FontWeight = FontWeights.Bold, FontSize = 13, Margin = new Thickness(8, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            area.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
            h.Children.Add(area);
            cs.Children.Add(h);
            var orig = new TextBlock { Text = "Original Issue: " + f.OriginalIssue, TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(0, 0, 0, 4) };
            orig.SetResourceReference(TextBlock.ForegroundProperty, "TextDanger");
            var fix = new TextBlock { Text = "WLMM v2.0 Fix: " + f.FixedStrategy, TextWrapping = TextWrapping.Wrap, FontSize = 12 };
            fix.SetResourceReference(TextBlock.ForegroundProperty, "TextOk");
            cs.Children.Add(orig);
            cs.Children.Add(fix);
            card.Child = cs;
            sp.Children.Add(card);
        }

        sv.Content = sp;
        dlg.Content = sv;
        dlg.ShowDialog();
    }

    public static (bool Confirmed, bool ArchiveBeforeClean, string FileMode) ConfirmClean(Window owner, int count)
    {
        var dlg = CreateGlassDialog(owner, $"Confirm Clean ({count:N0} log source(s))", 600, 380);
        dlg.Height = double.NaN;
        dlg.SizeToContent = SizeToContent.Height;
        dlg.MinHeight = 320;
        dlg.MaxHeight = 600;
        dlg.ResizeMode = ResizeMode.NoResize;
        var sp = new StackPanel { Margin = new Thickness(22, 20, 22, 22) };
        var ct = new TextBlock { Text = $"Clean {count:N0} selected log source(s)?", FontSize = 16, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        ct.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        sp.Children.Add(ct);

        var warnText = new TextBlock
        {
            Text = count >= 50
                ? $"Forensic & Safety Notice: You selected {count:N0} log sources. Clearing Windows channels logs Event ID 1102/104. WLMM runs this asynchronously with Cancel support, skips active OS \\winevt\\Logs\\ & WLMM data files, and checks free disk space before archiving. Truncate is strongly recommended over Delete for OS/service logs."
                : "Forensic Notice: Clearing Windows Security or System event channels writes Event ID 1102 / 104. WLMM uses wevtutil cl for channels and never deletes active OS .evtx files or its own data folder.",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            LineHeight = 18
        };
        warnText.SetResourceReference(TextBlock.ForegroundProperty, "FgWarnBox");
        var warn = new Border
        {
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(12),
            Margin = new Thickness(0, 0, 0, 14),
            Child = warnText
        };
        warn.SetResourceReference(Border.BackgroundProperty, "BgWarnBox");
        warn.SetResourceReference(Border.BorderBrushProperty, "BorderWarnBox");
        sp.Children.Add(warn);

        var cbArchive = new CheckBox { Content = "Archive-before-clean backup (.evtx / .gz + SHA-256 chain-of-custody)", IsChecked = true, Margin = new Thickness(0, 0, 0, 14) };
        sp.Children.Add(cbArchive);

        var modeRow = new StackPanel { Margin = new Thickness(0, 0, 0, 20) };
        var ml = new TextBlock { Text = "FILE CLEAN STRATEGY", FontSize = 10, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) };
        ml.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
        modeRow.Children.Add(ml);
        var cmbMode = new ComboBox();
        cmbMode.Items.Add("Truncate");
        cmbMode.Items.Add("Delete");
        cmbMode.SelectedIndex = 0;
        modeRow.Children.Add(cmbMode);
        sp.Children.Add(modeRow);

        bool confirmed = false;
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 10, 0), MinWidth = 96, Padding = new Thickness(16, 7, 16, 7) };
        cancel.Click += (_, _) => dlg.Close();
        var go = new Button { Content = "Execute Clean", Style = (Style)Application.Current.FindResource("DangerButton"), MinWidth = 136, Padding = new Thickness(16, 7, 16, 7) };
        go.Click += (_, _) => { confirmed = true; dlg.Close(); };
        btns.Children.Add(cancel);
        btns.Children.Add(go);
        sp.Children.Add(btns);

        var sv = new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = Brushes.Transparent };
        dlg.Content = sv;
        dlg.ShowDialog();
        return (confirmed, cbArchive.IsChecked == true, cmbMode.SelectedItem?.ToString() ?? "Truncate");
    }

    public static (bool Confirmed, bool ArchiveBeforeDelete, bool ClearAttrs, bool TakeOwnership, string LockedPolicy) ConfirmPermanentDeleteFiles(
        Window owner,
        int fileCount,
        int skippedChannelsCount,
        bool isAdmin)
    {
        var dlg = CreateGlassDialog(owner, $"Delete Log Files Permanently ({fileCount:N0} file(s))", 640, 460);
        dlg.Height = double.NaN;
        dlg.SizeToContent = SizeToContent.Height;
        dlg.MinHeight = 360;
        dlg.MaxHeight = 640;
        dlg.ResizeMode = ResizeMode.NoResize;
        var sp = new StackPanel { Margin = new Thickness(22, 20, 22, 22) };
        var ct = new TextBlock { Text = $"Permanently delete {fileCount:N0} selected log file(s)?", FontSize = 16, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        ct.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        sp.Children.Add(ct);

        var chNote = skippedChannelsCount > 0
            ? $"\n• {skippedChannelsCount:N0} selected Windows Event Channel(s) will be skipped here (use 'Clean Selected' to clear channels via wevtutil cl)."
            : "";
        var adminNote = isAdmin
            ? "\n• Administrator privileges active: clears ReadOnly/Hidden/System attributes on non-OS-critical files & supports optional Take Ownership / Delete-on-Reboot."
            : "\n• Running as Standard User: some protected log files may report Access Denied (run as Administrator for full file deletion access).";

        var warnText = new TextBlock
        {
            Text = $"Permanent Deletion Notice: Files deleted here BYPASS the Recycle Bin and cannot be recovered unless you enable archive backup below.{chNote}{adminNote}\n• Safety Guard: Live OS \\winevt\\Logs\\ databases, WLMM's own DataRoot, Defender Tamper-Protected files & core Windows system folders remain protected for OS stability.",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            LineHeight = 18
        };
        warnText.SetResourceReference(TextBlock.ForegroundProperty, "FgWarnBox");
        var warn = new Border
        {
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(12),
            Margin = new Thickness(0, 0, 0, 14),
            Child = warnText
        };
        warn.SetResourceReference(Border.BackgroundProperty, "BgWarnBox");
        warn.SetResourceReference(Border.BorderBrushProperty, "BorderWarnBox");
        sp.Children.Add(warn);

        var cbArchive = new CheckBox { Content = "Create .gz archive backup before deleting (optional chain-of-custody)", IsChecked = false, Margin = new Thickness(0, 0, 0, 9) };
        var cbAttrs = new CheckBox { Content = "Clear ReadOnly / Hidden / System attributes before deleting (non-OS-critical files)", IsChecked = true, Margin = new Thickness(0, 0, 0, 9) };
        var cbTakeOwn = new CheckBox { Content = "Take Ownership & grant Admin Full Control on ACL-denied non-OS files", IsChecked = false, IsEnabled = isAdmin, Margin = new Thickness(0, 0, 0, 14) };
        sp.Children.Add(cbArchive);
        sp.Children.Add(cbAttrs);
        sp.Children.Add(cbTakeOwn);

        var lockRow = new StackPanel { Margin = new Thickness(0, 0, 0, 20) };
        var ll = new TextBlock { Text = "IF A LOG FILE IS LOCKED BY AN ACTIVE PROCESS", FontSize = 10, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) };
        ll.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
        lockRow.Children.Add(ll);
        var cmbLock = new ComboBox();
        cmbLock.Items.Add("Truncate to 0 bytes (reclaim space now)");
        cmbLock.Items.Add("Schedule deletion on next reboot (MoveFileEx)");
        cmbLock.Items.Add("Skip & report lock");
        cmbLock.SelectedIndex = 0;
        lockRow.Children.Add(cmbLock);
        sp.Children.Add(lockRow);

        bool confirmed = false;
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 10, 0), MinWidth = 96, Padding = new Thickness(16, 7, 16, 7) };
        cancel.Click += (_, _) => dlg.Close();
        var go = new Button { Content = "Delete Permanently", Style = (Style)Application.Current.FindResource("DangerButton"), MinWidth = 158, Padding = new Thickness(16, 7, 16, 7) };
        go.Click += (_, _) => { confirmed = true; dlg.Close(); };
        btns.Children.Add(cancel);
        btns.Children.Add(go);
        sp.Children.Add(btns);

        dlg.Content = new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = Brushes.Transparent };
        dlg.ShowDialog();

        var lockedPolicy = cmbLock.SelectedIndex switch
        {
            1 => "DeleteOnReboot",
            2 => "Skip",
            _ => "Truncate"
        };
        return (confirmed, cbArchive.IsChecked == true, cbAttrs.IsChecked == true, cbTakeOwn.IsChecked == true, lockedPolicy);
    }

    public static RetentionExportService.CleanBatchOutcome? RunCleanWithProgressDialog(
        Window owner,
        WlmCore core,
        List<string> sourceIds,
        bool archive,
        string mode,
        bool clearAttributes = false,
        bool takeOwnership = false,
        string lockedFilePolicy = "Truncate",
        bool removeDeleted = false,
        string? dialogTitleOverride = null)
    {
        var isPermDelete = removeDeleted && mode.Equals("Delete", StringComparison.OrdinalIgnoreCase);
        var dlg = CreateGlassDialog(owner, dialogTitleOverride ?? $"Cleaning {sourceIds.Count:N0} Log Source(s)…", 760, 520);
        var root = new Grid { Margin = new Thickness(18) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var hdr = new TextBlock
        {
            Text = isPermDelete
                ? $"Permanent Log File Deletion (Archive={(archive ? "ON" : "OFF")}, Locked={lockedFilePolicy})"
                : $"Safe Async Log Clean ({mode}, Archive={(archive ? "ON" : "OFF")})",
            FontSize = 16,
            FontWeight = FontWeights.Bold
        };
        hdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        Grid.SetRow(hdr, 0);

        var barWrap = new StackPanel { Margin = new Thickness(0, 12, 0, 8) };
        var topRow = new DockPanel();
        var lblCurrent = new TextBlock { Text = "Starting clean engine…", FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis };
        lblCurrent.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        var lblPct = new TextBlock { Text = "0%", FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontWeight = FontWeights.Bold, Margin = new Thickness(12, 0, 0, 0) };
        lblPct.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        DockPanel.SetDock(lblPct, Dock.Right);
        topRow.Children.Add(lblPct);
        topRow.Children.Add(lblCurrent);
        var pb = new ProgressBar { Minimum = 0, Maximum = Math.Max(1, sourceIds.Count), Value = 0, Height = 10, Margin = new Thickness(0, 6, 0, 6) };
        var lblStats = new TextBlock { Text = $"0 / {sourceIds.Count:N0} processed · 0 cleaned · 0 skipped · 0 failed · 0 B freed", FontSize = 11.5, FontFamily = new FontFamily("Cascadia Mono, Consolas") };
        lblStats.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        barWrap.Children.Add(topRow);
        barWrap.Children.Add(pb);
        barWrap.Children.Add(lblStats);
        Grid.SetRow(barWrap, 1);

        var hint = new TextBlock { Text = "Live feed shows the latest 200 entries to keep memory low. Running off the UI thread so WLMM stays responsive.", FontSize = 11, Margin = new Thickness(0, 0, 0, 8) };
        hint.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
        Grid.SetRow(hint, 2);

        var tbFeed = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            VerticalContentAlignment = VerticalAlignment.Top,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            Padding = new Thickness(8)
        };
        tbFeed.SetResourceReference(Control.BackgroundProperty, "BgDialogText");
        tbFeed.SetResourceReference(Control.ForegroundProperty, "FgDialogText");
        Grid.SetRow(tbFeed, 3);

        var btnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        var btnOpenReport = new Button { Content = "Open Full Report", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 0), Visibility = Visibility.Collapsed };
        var btnCancel = new Button { Content = "Cancel", Style = (Style)Application.Current.FindResource("DangerButton"), Width = 100, Margin = new Thickness(0, 0, 8, 0) };
        var btnClose = new Button { Content = "Close", Style = (Style)Application.Current.FindResource("PrimaryButton"), Width = 100, IsEnabled = false };
        btnRow.Children.Add(btnOpenReport);
        btnRow.Children.Add(btnCancel);
        btnRow.Children.Add(btnClose);
        Grid.SetRow(btnRow, 4);

        root.Children.Add(hdr);
        root.Children.Add(barWrap);
        root.Children.Add(hint);
        root.Children.Add(tbFeed);
        root.Children.Add(btnRow);
        dlg.Content = root;

        using var cts = new CancellationTokenSource();
        var running = true;
        RetentionExportService.CleanBatchOutcome? outcome = null;
        var recentLines = new Queue<string>(210);
        long lastUiTick = 0;

        btnCancel.Click += (_, _) =>
        {
            btnCancel.IsEnabled = false;
            btnCancel.Content = "Stopping…";
            lblCurrent.Text = "Cancelling after current operation completes…";
            try { cts.Cancel(); } catch { }
        };
        btnClose.Click += (_, _) => dlg.Close();
        dlg.Closing += (_, e) =>
        {
            if (running)
            {
                e.Cancel = true;
                btnCancel.IsEnabled = false;
                btnCancel.Content = "Stopping…";
                try { cts.Cancel(); } catch { }
            }
        };
        btnOpenReport.Click += (_, _) =>
        {
            if (outcome?.FullReportPath is { Length: > 0 } rp && System.IO.File.Exists(rp))
            {
                try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notepad.exe", $"\"{rp}\"") { UseShellExecute = true }); } catch { }
            }
        };

        void FlushFeed(RetentionExportService.CleanProgressUpdate u)
        {
            pb.Value = u.Done;
            var pct = u.Total > 0 ? (int)Math.Round(100.0 * u.Done / u.Total) : 100;
            lblPct.Text = $"{pct}%";
            lblCurrent.Text = u.CurrentName;
            lblStats.Text = $"{u.Done:N0} / {u.Total:N0} processed · {u.Cleaned:N0} cleaned · {u.Skipped:N0} skipped · {u.Failed:N0} failed · {FormatBytes(u.BytesFreed)} freed";
            tbFeed.Text = string.Join(Environment.NewLine, recentLines);
            tbFeed.ScrollToEnd();
        }

        var progress = new Progress<RetentionExportService.CleanProgressUpdate>(u =>
        {
            if (u.LastResult is { } r)
            {
                recentLines.Enqueue($"[{r.Status,-18}] {r.Name} — {r.Detail}");
                while (recentLines.Count > 200) recentLines.Dequeue();
            }
            var now = Environment.TickCount64;
            if (now - lastUiTick >= 100 || u.Done >= u.Total)
            {
                lastUiTick = now;
                FlushFeed(u);
            }
        });

        dlg.Loaded += async (_, _) =>
        {
            try
            {
                outcome = await core.Retention.CleanSourcesAsync(new CleanRequest
                {
                    SourceIds = sourceIds,
                    ArchiveBeforeClean = archive,
                    FileCleanMode = mode,
                    ConfirmDestructive = true,
                    ClearAttributesOnDelete = clearAttributes,
                    TakeOwnershipOnAccessDenied = takeOwnership,
                    LockedFilePolicy = lockedFilePolicy,
                    RemoveDeletedFromCatalog = removeDeleted
                }, progress, cts.Token);

                var pct = sourceIds.Count > 0 ? (int)Math.Round(100.0 * outcome.Results.Count / sourceIds.Count) : 100;
                pb.Value = outcome.Results.Count;
                lblPct.Text = $"{pct}%";
                lblCurrent.Text = outcome.WasCancelled
                    ? "Clean cancelled safely — remaining logs untouched."
                    : "Clean operation complete.";
                lblStats.Text = $"{outcome.Results.Count:N0} / {sourceIds.Count:N0} processed · {outcome.Cleaned:N0} cleaned · {outcome.Skipped:N0} skipped · {outcome.Failed:N0} failed · {FormatBytes(outcome.BytesFreed)} freed";
                if (outcome.FullReportPath is not null)
                {
                    hint.Text = $"Full report ({outcome.Results.Count:N0} lines) saved to: {outcome.FullReportPath}";
                    btnOpenReport.Visibility = Visibility.Visible;
                }
                if (outcome.Failed > 0 || outcome.Skipped > 0)
                {
                    var grouped = outcome.Results
                        .Where(r => r.Status is "Failed" or "Skipped")
                        .GroupBy(r => $"{r.Status}: {(r.Detail.Length > 72 ? r.Detail[..72] + "…" : r.Detail)}")
                        .OrderByDescending(g => g.Count())
                        .Take(6)
                        .Select(g => $"  ×{g.Count():N0}  {g.Key}");
                    recentLines.Enqueue("");
                    recentLines.Enqueue("─── Summary of Failed / Skipped Reasons ───");
                    foreach (var gl in grouped) recentLines.Enqueue(gl);
                }
                tbFeed.Text = string.Join(Environment.NewLine, recentLines);
                tbFeed.ScrollToEnd();
                dlg.Title = outcome.WasCancelled ? "Clean Cancelled" : "Clean Operation Complete";
            }
            catch (Exception ex)
            {
                lblCurrent.Text = $"Error: {ex.Message}";
                tbFeed.AppendText(Environment.NewLine + "[ERROR] " + ex.Message);
            }
            finally
            {
                running = false;
                btnCancel.IsEnabled = false;
                btnClose.IsEnabled = true;
            }
        };

        dlg.ShowDialog();
        return outcome;
    }

    public static (bool Confirmed, bool UninstallSysmon) ConfirmDisableEnterprise(
        Window owner,
        string title,
        string message,
        string? sysmonServiceName,
        bool defaultUninstallSysmon)
    {
        var dlg = CreateGlassDialog(owner, title, 620, 360);
        dlg.Height = double.NaN;
        dlg.SizeToContent = SizeToContent.Height;
        dlg.MaxHeight = 600;
        dlg.ResizeMode = ResizeMode.NoResize;
        var sp = new StackPanel { Margin = new Thickness(22, 20, 22, 22) };
        var tt = new TextBlock { Text = title, FontSize = 16, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        tt.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var tm = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, FontSize = 12.2, LineHeight = 18 };
        tm.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        var msgScroll = new ScrollViewer { Content = tm, MaxHeight = 340, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 0, 0, 14), Background = Brushes.Transparent };
        sp.Children.Add(tt);
        sp.Children.Add(msgScroll);

        CheckBox? cbSysmon = null;
        if (!string.IsNullOrEmpty(sysmonServiceName))
        {
            cbSysmon = new CheckBox
            {
                Content = $"Also uninstall {sysmonServiceName} & disable Microsoft-Windows-Sysmon/Operational",
                IsChecked = defaultUninstallSysmon,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 16)
            };
            cbSysmon.SetResourceReference(Control.ForegroundProperty, "TextWarn");
            sp.Children.Add(cbSysmon);
        }

        bool ok = false;
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 10, 0), MinWidth = 90, Padding = new Thickness(16, 7, 16, 7) };
        cancel.Click += (_, _) => dlg.Close();
        var yes = new Button { Content = "Verify & Turn Off", Style = (Style)Application.Current.FindResource("DangerButton"), MinWidth = 140, Padding = new Thickness(16, 7, 16, 7) };
        yes.Click += (_, _) => { ok = true; dlg.Close(); };
        btns.Children.Add(cancel); btns.Children.Add(yes);
        sp.Children.Add(btns);
        dlg.Content = new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = Brushes.Transparent };
        dlg.ShowDialog();
        return (ok, cbSysmon?.IsChecked == true);
    }

    public static bool ConfirmAction(Window owner, string title, string message, string confirmLabel = "Confirm")
    {
        var dlg = CreateGlassDialog(owner, title, 600, 320);
        dlg.Height = double.NaN;
        dlg.SizeToContent = SizeToContent.Height;
        dlg.MaxHeight = 580;
        dlg.ResizeMode = ResizeMode.NoResize;
        var sp = new StackPanel { Margin = new Thickness(22, 20, 22, 22) };
        var tt = new TextBlock { Text = title, FontSize = 16, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        tt.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var tm = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, FontSize = 12.2 };
        tm.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        var msgScroll = new ScrollViewer { Content = tm, MaxHeight = 360, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 0, 0, 18), Background = Brushes.Transparent };
        sp.Children.Add(tt);
        sp.Children.Add(msgScroll);
        bool ok = false;
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 10, 0), MinWidth = 90, Padding = new Thickness(16, 7, 16, 7) };
        cancel.Click += (_, _) => dlg.Close();
        var yes = new Button { Content = confirmLabel, Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(16, 7, 16, 7) };
        yes.Click += (_, _) => { ok = true; dlg.Close(); };
        btns.Children.Add(cancel); btns.Children.Add(yes);
        sp.Children.Add(btns);
        dlg.Content = sp;
        dlg.ShowDialog();
        return ok;
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        string[] u = ["KB", "MB", "GB", "TB"];
        double v = bytes / 1024.0;
        int i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return $"{v:0.0} {u[i]}";
    }
}
