using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Wlm.Backend;
using Wlm.Controls;

namespace Wlm.Views;

public sealed class DashboardView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly Action<string> _navigate;
    private readonly GlassyOrbButton _orb;
    private readonly TextBlock _orbCaption;
    private readonly TextBlock _kpiMainTitle, _kpiSubTitle;
    private readonly Button _btnCfg;
    private readonly TextBlock[] _kpiTitles = new TextBlock[6];
    private readonly TextBlock _kpiSources, _kpiSourcesSub, _kpiChannels, _kpiChannelsSub, _kpiFiles, _kpiFilesSub;
    private readonly TextBlock _kpiEps, _kpiEpsSub, _kpiAlerts, _kpiAlertsSub, _kpiEnt, _kpiEntSub;
    private readonly Border _scanBanner;
    private readonly TextBlock _scanTitle, _scanPct, _scanMeta, _scanPath;
    private readonly ProgressBar _scanBar;
    private readonly TextBlock _intelSummary;
    private readonly Canvas _epsCanvas;
    private readonly Canvas _donutCanvas;
    private readonly StackPanel _legendPanel;
    private readonly DataGrid _streamGrid;
    private readonly StackPanel _alertsPanel;
    private readonly WrapPanel _drivesPanel;
    private bool _paused;
    private long _lastTopEventSeq = -1;
    private int _lastEventCount = -1;
    private string _lastAlertFingerprint = "";
    private string _lastDriveFingerprint = "";
    private string _lastLegendFingerprint = "";
    private List<EpsPoint> _cachedEps = [];
    private List<(string Label, int Value, Color Color)> _cachedDonut = [];

    public DashboardView(WlmCore core, Window owner, Action<string> navigate)
    {
        _core = core;
        _owner = owner;
        _navigate = navigate;

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        // HERO ROW: Big Circular Glassy Orb + 6 KPIs
        var hero = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        hero.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(320) });
        hero.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        hero.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var orbCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var orbSp = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
        _orb = new GlassyOrbButton(196, isDeepScanOnly: false);
        _orb.Clicked += OnOrbClicked;
        _orbCaption = new TextBlock
        {
            Text = LocalizationService.T("dash.caption"),
            TextWrapping = TextWrapping.Wrap,
            TextAlignment = TextAlignment.Center,
            FontSize = 11.8,
            Margin = new Thickness(8, 8, 8, 0),
            MaxWidth = 260
        };
        _orbCaption.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        orbSp.Children.Add(_orb);
        orbSp.Children.Add(_orbCaption);
        orbCard.Child = orbSp;
        Grid.SetColumn(orbCard, 0);
        hero.Children.Add(orbCard);

        var kpiCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var kpiOuter = new StackPanel();
        var kpiHdr = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };
        var kpiTitle = new StackPanel();
        var kpiMainTitle = new TextBlock { Text = LocalizationService.T("dash.overview"), FontSize = 15, FontWeight = FontWeights.Bold };
        _kpiMainTitle = kpiMainTitle;
        kpiMainTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var kpiSubTitle = new TextBlock { Text = LocalizationService.T("dash.overview_sub"), FontSize = 11.5 };
        _kpiSubTitle = kpiSubTitle;
        kpiSubTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        kpiTitle.Children.Add(kpiMainTitle);
        kpiTitle.Children.Add(kpiSubTitle);
        kpiHdr.Children.Add(kpiTitle);
        var btnCfg = new Button { Content = LocalizationService.T("dash.open_cfg"), Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0) };
        _btnCfg = btnCfg;
        btnCfg.Click += (_, _) => _navigate("configure");
        DockPanel.SetDock(btnCfg, Dock.Right);
        kpiHdr.Children.Insert(0, btnCfg);
        kpiOuter.Children.Add(kpiHdr);

        var kpiGrid = new Grid();
        for (int c = 0; c < 3; c++) kpiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        kpiGrid.RowDefinitions.Add(new RowDefinition());
        kpiGrid.RowDefinitions.Add(new RowDefinition());

        Border MakeKpi(int r, int c, string top, string tag, string colorKey, out TextBlock valTb, out TextBlock subTb)
        {
            var b = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Margin = new Thickness(c == 0 ? 0 : 8, r == 0 ? 0 : 8, 0, 0) };
            var sp = new StackPanel();
            var tr = new DockPanel();
            var topTb = new TextBlock { Text = top, FontSize = 10.5, FontWeight = FontWeights.Bold };
            _kpiTitles[r * 3 + c] = topTb;
            topTb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            tr.Children.Add(topTb);
            var tg = new TextBlock { Text = tag, FontSize = 10, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Right };
            tg.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
            DockPanel.SetDock(tg, Dock.Right);
            tr.Children.Insert(0, tg);
            valTb = new TextBlock { Text = "0", FontSize = 26, FontWeight = FontWeights.ExtraBold, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 4, 0, 2) };
            valTb.SetResourceReference(TextBlock.ForegroundProperty, colorKey);
            subTb = new TextBlock { Text = "—", FontSize = 11 };
            subTb.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
            sp.Children.Add(tr); sp.Children.Add(valTb); sp.Children.Add(subTb);
            b.Child = sp;
            Grid.SetRow(b, r); Grid.SetColumn(b, c);
            return b;
        }

        kpiGrid.Children.Add(MakeKpi(0, 0, LocalizationService.T("kpi.sources"), "SOURCES", "TextCyanVal", out _kpiSources, out _kpiSourcesSub));
        kpiGrid.Children.Add(MakeKpi(0, 1, LocalizationService.T("kpi.channels"), "EVTX", "TextHeading", out _kpiChannels, out _kpiChannelsSub));
        kpiGrid.Children.Add(MakeKpi(0, 2, LocalizationService.T("kpi.files"), "DRIVES", "TextEmeraldVal", out _kpiFiles, out _kpiFilesSub));
        kpiGrid.Children.Add(MakeKpi(1, 0, LocalizationService.T("kpi.eps"), "EPS", "TextCyanVal", out _kpiEps, out _kpiEpsSub));
        kpiGrid.Children.Add(MakeKpi(1, 1, LocalizationService.T("kpi.alerts"), "SOC", "TextRoseVal", out _kpiAlerts, out _kpiAlertsSub));
        kpiGrid.Children.Add(MakeKpi(1, 2, LocalizationService.T("kpi.enterprise"), "DFIR", "TextAmberVal", out _kpiEnt, out _kpiEntSub));
        LocalizationService.LanguageChanged += _ => Dispatcher.BeginInvoke(() =>
        {
            _orbCaption.Text = LocalizationService.T("dash.caption");
            _kpiMainTitle.Text = LocalizationService.T("dash.overview");
            _kpiSubTitle.Text = LocalizationService.T("dash.overview_sub");
            _btnCfg.Content = LocalizationService.T("dash.open_cfg");
            _kpiTitles[0].Text = LocalizationService.T("kpi.sources");
            _kpiTitles[1].Text = LocalizationService.T("kpi.channels");
            _kpiTitles[2].Text = LocalizationService.T("kpi.files");
            _kpiTitles[3].Text = LocalizationService.T("kpi.eps");
            _kpiTitles[4].Text = LocalizationService.T("kpi.alerts");
            _kpiTitles[5].Text = LocalizationService.T("kpi.enterprise");
        });

        kpiOuter.Children.Add(kpiGrid);
        kpiCard.Child = kpiOuter;
        Grid.SetColumn(kpiCard, 2);
        hero.Children.Add(kpiCard);
        main.Children.Add(hero);

        // Compact Local Intelligence Status Strip
        var intelStrip = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14), Padding = new Thickness(16, 10, 16, 10) };
        var intelDp = new DockPanel();
        var intelBtn = new Button { Content = "Open Intelligence Hub", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5), FontSize = 11.5 };
        intelBtn.Click += (_, _) => _navigate("intelligence");
        DockPanel.SetDock(intelBtn, Dock.Right);
        intelDp.Children.Add(intelBtn);
        _intelSummary = new TextBlock { Text = "Risk 0/100 (LOW) · Baseline learning · Decoder, Entropy & MITRE Kill-Chain active", FontSize = 12, FontWeight = FontWeights.SemiBold, Margin = new Thickness(10, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
        _intelSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
        var intelLeftDock = new DockPanel { LastChildFill = true, VerticalAlignment = VerticalAlignment.Center };
        var intelBadge = LiveCharts.Badge("INTELLIGENCE ENGINE", "Info");
        DockPanel.SetDock(intelBadge, Dock.Left);
        intelLeftDock.Children.Add(intelBadge);
        intelLeftDock.Children.Add(_intelSummary);
        intelDp.Children.Add(intelLeftDock);
        intelStrip.Child = intelDp;
        main.Children.Add(intelStrip);

        // Live Deep Scan Progress Banner
        _scanBanner = new Border
        {
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(14, 12, 14, 12),
            Margin = new Thickness(0, 0, 0, 14),
            BorderThickness = new Thickness(1),
            Visibility = Visibility.Collapsed
        };
        _scanBanner.SetResourceReference(Border.BackgroundProperty, "BgBannerScan");
        _scanBanner.SetResourceReference(Border.BorderBrushProperty, "BorderBannerScan");
        var sSp = new StackPanel();
        var sTop = new DockPanel();
        _scanTitle = new TextBlock { FontWeight = FontWeights.Bold, FontSize = 13 };
        _scanTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _scanPct = new TextBlock { FontFamily = new FontFamily("Cascadia Mono, Consolas"), HorizontalAlignment = HorizontalAlignment.Right };
        _scanPct.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        DockPanel.SetDock(_scanPct, Dock.Right);
        sTop.Children.Add(_scanPct); sTop.Children.Add(_scanTitle);
        _scanBar = new ProgressBar { Minimum = 0, Maximum = 100, Margin = new Thickness(0, 8, 0, 6) };
        _scanMeta = new TextBlock { FontSize = 11.5, FontFamily = new FontFamily("Cascadia Mono, Consolas") };
        _scanMeta.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        _scanPath = new TextBlock { FontSize = 11, FontFamily = new FontFamily("Cascadia Mono, Consolas"), TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 4, 0, 0) };
        _scanPath.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        sSp.Children.Add(sTop); sSp.Children.Add(_scanBar); sSp.Children.Add(_scanMeta); sSp.Children.Add(_scanPath);
        _scanBanner.Child = sSp;
        main.Children.Add(_scanBanner);

        // Charts Row
        var chartsRow = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        chartsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.4, GridUnitType.Star) });
        chartsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        chartsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var epsCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var epsSp = new StackPanel();
        var epsH = new TextBlock { Text = "Live Event Rate (EPS)", FontSize = 14, FontWeight = FontWeights.Bold };
        epsH.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var epsS = new TextBlock { Text = "Red dots mark triggered SOC threat alerts", FontSize = 11.5, Margin = new Thickness(0, 0, 0, 8) };
        epsS.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        epsSp.Children.Add(epsH); epsSp.Children.Add(epsS);
        _epsCanvas = new Canvas { Height = 175, ClipToBounds = true };
        epsSp.Children.Add(_epsCanvas);
        epsCard.Child = epsSp;
        Grid.SetColumn(epsCard, 0);
        chartsRow.Children.Add(epsCard);

        var donCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var donOuter = new StackPanel();
        var donH = new TextBlock { Text = "Severity Breakdown", FontSize = 14, FontWeight = FontWeights.Bold };
        donH.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var donS = new TextBlock { Text = "Live distribution across Windows & third-party logs", FontSize = 11.5, Margin = new Thickness(0, 0, 0, 8) };
        donS.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        donOuter.Children.Add(donH); donOuter.Children.Add(donS);
        var donGrid = new Grid();
        donGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(175) });
        donGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        _donutCanvas = new Canvas { Width = 170, Height = 170 };
        _legendPanel = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
        Grid.SetColumn(_donutCanvas, 0); Grid.SetColumn(_legendPanel, 1);
        donGrid.Children.Add(_donutCanvas); donGrid.Children.Add(_legendPanel);
        donOuter.Children.Add(donGrid);
        donCard.Child = donOuter;
        Grid.SetColumn(donCard, 2);
        chartsRow.Children.Add(donCard);
        main.Children.Add(chartsRow);

        // Stream + Alerts Row
        var bottomRow = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.65, GridUnitType.Star) });
        bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var streamCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var stSp = new StackPanel();
        var stHdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var stTitle = new TextBlock { Text = "Live Unified Log Stream (double-click row to inspect)", FontSize = 14, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        stTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        stHdr.Children.Add(stTitle);
        var pauseBtn = new Button { Content = "Pause", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(10, 4, 10, 4) };
        pauseBtn.Click += (_, _) => { _paused = !_paused; pauseBtn.Content = _paused ? "Resume" : "Pause"; };
        var fullBtn = new Button { Content = "Full Explorer", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(10, 4, 10, 4) };
        fullBtn.Click += (_, _) => _navigate("events");
        DockPanel.SetDock(fullBtn, Dock.Right);
        DockPanel.SetDock(pauseBtn, Dock.Right);
        stHdr.Children.Insert(0, fullBtn);
        stHdr.Children.Insert(0, pauseBtn);
        stSp.Children.Add(stHdr);

        var grid = new DataGrid { Height = 320, IsReadOnly = true };
        _streamGrid = grid;
        grid.Columns.Add(new DataGridTextColumn { Header = "DATE / TIME", Binding = new Binding("TimestampUtc") { Converter = LocalDateTimeConverter.Full }, Width = 148 });
        grid.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 92 });
        grid.Columns.Add(new DataGridTextColumn { Header = "ID", Binding = new Binding("EventId"), Width = 60 });
        grid.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 155 });
        grid.Columns.Add(CountryFlagUi.BuildFlagColumn("GEO / IP", "CountryCode", "GeoSummary", 186));
        grid.Columns.Add(new DataGridTextColumn { Header = "MESSAGE", Binding = new Binding("Message"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.MouseDoubleClick += (_, _) =>
        {
            if (grid.SelectedItem is UnifiedLogEvent ev) AppDialogs.ShowEventInspector(_owner, _core, ev);
        };
        stSp.Children.Add(grid);
        streamCard.Child = stSp;
        Grid.SetColumn(streamCard, 0);
        bottomRow.Children.Add(streamCard);

        var alCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var alSp = new StackPanel();
        var alHdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var alTitle = new TextBlock { Text = "Recent Threat Alerts", FontSize = 14, FontWeight = FontWeights.Bold };
        alTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        alHdr.Children.Add(alTitle);
        var alBtn = new Button { Content = "View All", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(10, 4, 10, 4) };
        alBtn.Click += (_, _) => _navigate("threats");
        DockPanel.SetDock(alBtn, Dock.Right);
        alHdr.Children.Insert(0, alBtn);
        alSp.Children.Add(alHdr);
        var alScroll = new ScrollViewer { Height = 320, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        _alertsPanel = new StackPanel();
        alScroll.Content = _alertsPanel;
        alSp.Children.Add(alScroll);
        alCard.Child = alSp;
        Grid.SetColumn(alCard, 2);
        bottomRow.Children.Add(alCard);
        main.Children.Add(bottomRow);

        // Drives Card
        var drvCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var drvSp = new StackPanel();
        var drvTitle = new TextBlock { Text = "Scanned Drives Footprint", FontSize = 14, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        drvTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        drvSp.Children.Add(drvTitle);
        _drivesPanel = new WrapPanel();
        drvSp.Children.Add(_drivesPanel);
        drvCard.Child = drvSp;
        main.Children.Add(drvCard);

        scroll.Content = main;
        Content = scroll;

        Loaded += (_, _) => Refresh();
        SizeChanged += (_, _) => RedrawChartsOnly();
    }

    private void RedrawChartsOnly()
    {
        LiveCharts.DrawEpsChart(_epsCanvas, _cachedEps);
        LiveCharts.DrawDonutChart(_donutCanvas, _cachedDonut);
    }

    public void RedrawThemeElements()
    {
        _lastAlertFingerprint = "";
        _lastDriveFingerprint = "";
        _lastLegendFingerprint = "";
        Refresh();
    }

    public void OnEventsCleared()
    {
        _lastTopEventSeq = -1;
        _lastEventCount = -1;
        _lastLegendFingerprint = "";
        Refresh();
    }

    private void OnOrbClicked()
    {
        var p = _core.State.Phase;
        if (p is MonitoringPhase.Scanning or MonitoringPhase.Monitoring)
            _core.StopMonitoring();
        else
            _core.StartScanAndMonitor();
        Refresh();
    }

    public void Refresh(TelemetryStatusResponse? prebuiltStatus = null)
    {
        var st = prebuiltStatus ?? _core.State.BuildStatus();
        var orbMode = st.Phase switch
        {
            "Scanning" => GlassyOrbButton.OrbMode.Scanning,
            "Monitoring" => GlassyOrbButton.OrbMode.Monitoring,
            _ => GlassyOrbButton.OrbMode.Idle
        };
        _orb.SetMode(orbMode);
        var sysRoot = DriveDeepScanner.GetWindowsSystemDriveRoot();
        _orbCaption.Text = orbMode switch
        {
            GlassyOrbButton.OrbMode.Scanning => $"Deep scanning Windows OS drive ({sysRoot}), folders, files & Event Channels before launching live monitoring…",
            GlassyOrbButton.OrbMode.Monitoring when st.EnabledSources == 0 => "Monitoring active, but 0 sources are enabled — open Configure to enable logs or run Deep Scan.",
            GlassyOrbButton.OrbMode.Monitoring when st.ActiveEventWatchers == 0 && st.ActiveFileWatchers == 0 => "Monitoring active — arming live Event Channel & file watchers in background…",
            GlassyOrbButton.OrbMode.Monitoring => $"Monitoring LIVE ({st.ActiveEventWatchers} push channel(s), {st.ActiveFileWatchers} file dir watcher(s)). Click to stop gracefully.",
            _ => LocalizationService.T("dash.caption")
        };

        _kpiSources.Text = st.TotalSources.ToString("N0");
        _kpiSourcesSub.Text = $"{st.EnabledSources:N0} enabled for monitoring";
        _kpiChannels.Text = st.EventChannelsCount.ToString("N0");
        _kpiChannelsSub.Text = $"{st.ActiveEventWatchers} live push watcher(s)";
        _kpiFiles.Text = st.ThirdPartyArtifactsCount.ToString("N0");
        _kpiFilesSub.Text = $"{AppDialogs.FormatBytes(st.TotalArtifactBytes)} on Windows OS drive ({sysRoot})";
        _kpiEps.Text = st.EventsPerSecond.ToString("0.0");
        _kpiEpsSub.Text = $"{st.TotalEventsIngested:N0} total ingested";
        _kpiAlerts.Text = st.OpenAlertsCount.ToString("N0");
        _kpiAlertsSub.Text = $"{st.CriticalAlertsCount} critical/high priority";
        _kpiEnt.Text = _core.State.EnterpriseStatusLabel.StartsWith("PARTIAL") ? "PARTIAL" : (st.EnterpriseLoggingActive ? "ON" : "OFF");
        _kpiEnt.SetResourceReference(TextBlock.ForegroundProperty, _core.State.EnterpriseStatusLabel.StartsWith("PARTIAL") ? "TextWarn" : (st.EnterpriseLoggingActive ? "TextEmeraldVal" : "TextAmberVal"));
        _kpiEntSub.Text = st.IsAdmin ? "Elevated Admin Token" : "Standard Token (limited)";

        try
        {
            var intel = _core.Intelligence.BuildSnapshot(_core.State, null);
            var gov = _core.State.Governor;
            var dropNote = _core.State.DroppedUnderLoad > 0 ? $" · Storm-shed: {_core.State.DroppedUnderLoad:N0}" : "";
            _intelSummary.Text = $"Gear: {gov.StatusLabel} (CPU {st.CpuPercent:0.0}% · RAM {gov.LastSystemMemLoadPercent:0}%) · Risk {intel.RiskScore}/100 ({intel.RiskLevel}) · Chains: {intel.AttackChainsCount} · Anomalies: {intel.AnomaliesCount} · SNR: {intel.SignalToNoiseRatio:0.0}%{dropNote}";
        }
        catch { }

        // Scan banner & outer button working progress ring
        var sc = st.Scan;
        _orb.SetProgress(sc.PercentEstimate, sc.IsScanning, st.Phase == "Monitoring");
        if (sc.IsScanning || sc.Stage is "Complete" or "Error" or "Cancelled")
        {
            _scanBanner.Visibility = Visibility.Visible;
            _scanTitle.Text = sc.IsScanning
                ? $"Deep Scanning: {sc.Stage} — {sc.CurrentDrive}"
                : sc.Stage == "Error"
                    ? $"Deep Scan Failed: {sc.ErrorMessage ?? "Unknown error"}"
                    : sc.Stage == "Cancelled"
                        ? "Deep Scan Cancelled"
                        : $"Last Deep Scan Completed in {sc.ElapsedSeconds:0.0}s";
            _scanPct.Text = $"{Math.Round(sc.PercentEstimate)}%";
            _scanBar.Value = Math.Clamp(sc.PercentEstimate, 0, 100);
            var hdrNote = sc.HeadersTotal > 0 ? $"   Headers: {sc.HeadersInspected:N0}/{sc.HeadersTotal:N0}" : "";
            _scanMeta.Text = $"Folders: {sc.FoldersScanned:N0}   Files: {sc.FilesInspected:N0}   Channels: {sc.ChannelsFound:N0} ({sc.ChannelsAccessible:N0} accessible)   Artifacts: {sc.FileArtifactsFound:N0}{hdrNote}   Denied: {sc.AccessDeniedCount:N0}";
            _scanPath.Text = DataGridReadability.ToSingleLine(sc.IsScanning ? sc.CurrentPath : (sc.Stage == "Error" ? (sc.ErrorMessage ?? "") : ""));
            _scanPath.ToolTip = sc.IsScanning ? sc.CurrentPath : (sc.Stage == "Error" ? sc.ErrorMessage : null);
        }
        else _scanBanner.Visibility = Visibility.Collapsed;

        _cachedEps = st.EpsHistory;
        LiveCharts.DrawEpsChart(_epsCanvas, _cachedEps);

        var sev = st.SeverityCounts;
        var entries = new List<(string, int, Color)>
        {
            ("Critical", sev.GetValueOrDefault("Critical"), Color.FromRgb(239, 68, 68)),
            ("Error", sev.GetValueOrDefault("Error") + sev.GetValueOrDefault("AuditFailure"), Color.FromRgb(244, 63, 94)),
            ("Warning", sev.GetValueOrDefault("Warning"), Color.FromRgb(245, 158, 11)),
            ("Info", sev.GetValueOrDefault("Information") + sev.GetValueOrDefault("AuditSuccess"), Color.FromRgb(34, 211, 238)),
            ("Verbose", sev.GetValueOrDefault("Verbose"), Color.FromRgb(100, 116, 139))
        };
        _cachedDonut = entries;
        LiveCharts.DrawDonutChart(_donutCanvas, entries);

        var legendFp = string.Join("|", entries.Select(e => e.Item2));
        if (legendFp != _lastLegendFingerprint)
        {
            _lastLegendFingerprint = legendFp;
            _legendPanel.Children.Clear();
            foreach (var (lbl, val, col) in entries)
            {
                var r = new DockPanel { Margin = new Thickness(0, 3, 0, 3) };
                var left = new StackPanel { Orientation = Orientation.Horizontal };
                left.Children.Add(new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(3), Background = new SolidColorBrush(col), Margin = new Thickness(0, 0, 7, 0) });
                var lTb = new TextBlock { Text = lbl, FontSize = 12 };
                lTb.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
                left.Children.Add(lTb);
                var num = new TextBlock { Text = val.ToString("N0"), FontSize = 12, FontFamily = new FontFamily("Cascadia Mono, Consolas"), HorizontalAlignment = HorizontalAlignment.Right };
                num.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
                DockPanel.SetDock(num, Dock.Right);
                r.Children.Add(num); r.Children.Add(left);
                _legendPanel.Children.Add(r);
            }
        }

        if (!_paused)
        {
            // Fast O(80) read + single ItemsSource swap (eliminates 50,000-row copy & 81 CollectionChanged events!)
            var latest = _core.State.QueryLatestEvents(out var totalEvents, take: 80);
            var topSeq = latest.Count > 0 ? latest[0].Seq : -1;
            if (topSeq != _lastTopEventSeq || totalEvents != _lastEventCount)
            {
                _lastTopEventSeq = topSeq;
                _lastEventCount = totalEvents;
                _streamGrid.ItemsSource = latest;
            }
        }

        var alerts = _core.State.GetAlerts(take: 10);
        var alertFp = string.Join("|", alerts.Select(a => $"{a.Id}:{a.HitCount}:{a.TriageStatus}"));
        if (alertFp != _lastAlertFingerprint || _alertsPanel.Children.Count == 0)
        {
            _lastAlertFingerprint = alertFp;
            _alertsPanel.Children.Clear();
            if (alerts.Count == 0)
            {
                var emptyAl = new TextBlock { Text = $"No alerts triggered yet. {_core.Threats.Rules.Count(r => r.Enabled)} / {_core.Threats.Rules.Count} built-in MITRE ATT&CK detection rules are armed.", TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(4, 16, 4, 0) };
                emptyAl.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
                _alertsPanel.Children.Add(emptyAl);
            }
            else
            {
                foreach (var a in alerts)
                {
                    var card = new Border { BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(10), Margin = new Thickness(0, 0, 0, 8), Cursor = System.Windows.Input.Cursors.Hand };
                    card.SetResourceReference(Border.BackgroundProperty, "BgAlertCard");
                    card.SetResourceReference(Border.BorderBrushProperty, "BorderAlertCard");
                    var sp = new StackPanel();
                    var top = new DockPanel { Margin = new Thickness(0, 0, 0, 3) };
                    var rightTags = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                    var alertFlag = CountryFlagUi.BuildFlagElement(a.CountryCode, 16, 11, new Thickness(0, 0, 6, 0));
                    if (alertFlag is not null) rightTags.Children.Add(alertFlag);
                    var mt = new TextBlock { Text = $"{a.MitreTechnique} · ×{a.HitCount}", FontSize = 10.5, FontFamily = new FontFamily("Cascadia Mono, Consolas"), VerticalAlignment = VerticalAlignment.Center };
                    mt.SetResourceReference(TextBlock.ForegroundProperty, "TextDanger");
                    rightTags.Children.Add(mt);
                    DockPanel.SetDock(rightTags, Dock.Right);
                    top.Children.Add(rightTags);
                    top.Children.Add(LiveCharts.Badge(a.Severity, a.Severity));
                    sp.Children.Add(top);
                    var at = new TextBlock { Text = a.Title, FontWeight = FontWeights.Bold, FontSize = 12.2, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 2) };
                    at.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
                    var ae = new TextBlock { Text = $"{a.SourceName} — {DataGridReadability.ToSingleLine(a.Evidence)}", FontSize = 11.2, TextWrapping = TextWrapping.Wrap, MaxHeight = 36, TextTrimming = TextTrimming.CharacterEllipsis };
                    ae.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
                    sp.Children.Add(at);
                    sp.Children.Add(ae);
                    card.Child = sp;
                    card.ToolTip = $"{a.Title}\nSource: {a.SourceName}\nEvidence: {a.Evidence}\nClick to inspect full alert details";
                    var captured = a;
                    card.MouseLeftButtonUp += (_, _) =>
                    {
                        var geoLine = string.IsNullOrEmpty(captured.CountryCode) ? "" : $"\nGeo / Remote IP: {CountryFlagUi.FormatCountryLabel(captured.CountryCode)}{(string.IsNullOrEmpty(captured.DestIp) ? "" : " · " + captured.DestIp)}";
                        var body = $"Severity: {captured.Severity}\nMITRE: {captured.MitreTactic} · {captured.MitreTechnique}\nSource: {captured.SourceName}{geoLine}\nHits: {captured.HitCount} (Last seen: {captured.LastSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} Local / {captured.LastSeenUtc:u})\nStatus: {captured.TriageStatus}\n\nEvidence:\n{captured.Evidence}\n\nDescription:\n{captured.Description}\n\nRecommended Action:\n{captured.Recommendation}";
                        if (!string.IsNullOrEmpty(captured.CountryCode))
                            AppDialogs.ShowGeoDetailsDialog(_owner, $"{captured.RuleId} — {captured.Title}", $"{captured.Severity} · {captured.MitreTechnique}", captured.CountryCode, CountryFlagUi.FormatCountryLabel(captured.CountryCode) + (string.IsNullOrEmpty(captured.DestIp) ? "" : $" · {captured.DestIp}"), body);
                        else
                            AppDialogs.ShowTextViewer(_owner, $"{captured.RuleId} — {captured.Title}", $"{captured.Severity} · {captured.MitreTechnique}", body);
                    };
                    _alertsPanel.Children.Add(card);
                }
            }
        }

        var driveFp = string.Join("|", st.Drives.Select(d => $"{d.Name}:{d.ArtifactsFound}:{d.ArtifactBytes}"));
        if (driveFp != _lastDriveFingerprint || _drivesPanel.Children.Count == 0)
        {
            _lastDriveFingerprint = driveFp;
            _drivesPanel.Children.Clear();
            if (st.Drives.Count == 0)
            {
                var emptyDrv = new TextBlock { Text = $"Run Start or Configure → Deep Scan to index the Windows OS drive ({sysRoot}).", FontSize = 12 };
                emptyDrv.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
                _drivesPanel.Children.Add(emptyDrv);
            }
            else
            {
                foreach (var d in st.Drives)
                {
                    var usedPct = d.TotalBytes > 0 ? Math.Clamp(((d.TotalBytes - d.FreeBytes) / (double)d.TotalBytes) * 100.0, 0, 100) : 0;
                    var c = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Width = 280, Margin = new Thickness(0, 0, 12, 8) };
                    var sp = new StackPanel();
                    var dn = new TextBlock { Text = $"{d.Name} {d.Label} ({d.DriveType})", FontWeight = FontWeights.Bold, FontSize = 12, TextWrapping = TextWrapping.Wrap, ToolTip = $"{d.Name} {d.Label} ({d.DriveType})" };
                    dn.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
                    var da = new TextBlock { Text = $"{d.ArtifactsFound:N0} artifacts · {AppDialogs.FormatBytes(d.ArtifactBytes)}", FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 13, Margin = new Thickness(0, 4, 0, 4) };
                    da.SetResourceReference(TextBlock.ForegroundProperty, "TextEmeraldVal");
                    var df = new TextBlock { Text = $"{AppDialogs.FormatBytes(d.FreeBytes)} free / {AppDialogs.FormatBytes(d.TotalBytes)}", FontSize = 10.5, Margin = new Thickness(0, 4, 0, 0) };
                    df.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
                    sp.Children.Add(dn);
                    sp.Children.Add(da);
                    sp.Children.Add(new ProgressBar { Value = usedPct, Maximum = 100 });
                    sp.Children.Add(df);
                    c.Child = sp;
                    _drivesPanel.Children.Add(c);
                }
            }
        }
    }
}
