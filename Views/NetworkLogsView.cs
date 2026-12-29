using System.Collections.ObjectModel;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using Microsoft.Win32;
using Wlm.Backend;
using Wlm.Controls;

namespace Wlm.Views;

public sealed record GeoSocketRow(
    string RiskLabel,
    int RiskScore,
    string Protocol,
    string State,
    string LocalEndpoint,
    string RemoteIp,
    int? RemotePort,
    string CountryCode,
    string CityRegion,
    string AsnInfo,
    string ProxyThreat,
    int Pid,
    string ProcessName,
    double? Lat,
    double? Lon,
    string FullSummary);

/// <summary>
/// Dedicated Network Logs &amp; Live Geo-Location Tracker powered 100% offline by WLMM's "Tracking DB":
///   • Native WPF Vector World Geo Map rendered directly from Natural Earth ne_110m_admin_0_countries.shp
///   • Choropleth country heat-coloring, curved route arcs &amp; pulsing risk-colored pins
///   • Instant 9-MMDB + Spamhaus + IPsum + Tor Exit IP Lookup Dossier with country flag PNGs
///   • Live Geo-Tracked Network Logs, Geo-Enriched Active Sockets, Top Countries/ASNs &amp; DB Status
/// Zero external APIs, zero browser/WebView, zero network calls.
/// </summary>
public sealed class NetworkLogsView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly TextBlock _dbSummary, _liveSummary, _socketSummary;
    private readonly TextBlock _kTotal, _kIps, _kCountries, _kMal, _kProxy, _kIocs;
    private readonly Button _btnLive;
    private readonly CheckBox _chkFocusThreats, _chkShowLabels, _chkAnimate, _chkPublicOnly, _chkThreatsOnly;
    private readonly TextBox _txtLookupIp, _txtSearch;
    private readonly Border _lookupResultCard;
    private readonly Image _lookupFlag;
    private readonly TextBlock _lookupTitle, _lookupBody, _mapHudText;
    private readonly ComboBox _cmbRisk, _cmbCountry;
    private readonly Border _mapViewport;
    private readonly Border _mapHostSlot;
    private readonly Canvas _mapCanvas;
    private readonly Button _btnFullScreen;
    private Window? _fullScreenWin;
    private bool _isMapFullScreen;
    private readonly ScaleTransform _mapScale = new(1.0, 1.0);
    private readonly TranslateTransform _mapTranslate = new(0.0, 0.0);
    private bool _isPanning;
    private Point _panStart;
    private Vector _panOrigin;
    private string _latestLiveIp = "";
    private long _latestLivePulseTick;
    private readonly ContentControl _tabBody;
    private readonly DataGrid _dgLogs, _dgSockets, _dgDbs, _dgRepos;
    private readonly TextBlock _reposHeader;
    private readonly StackPanel _barsCountry, _barsAsn, _barsPort;
    private readonly Grid _panelLogs, _panelSockets, _panelAnalytics, _panelDbs;
    private readonly ObservableCollection<UnifiedLogEvent> _logRows = [];
    private readonly ObservableCollection<GeoSocketRow> _socketRows = [];

    private bool _liveEnabled = true;
    private string _activeTab = "logs";
    private long _lastTopSeq = -1;
    private int _lastNetTotal = -1;
    private int _lastSocketCount = -1;
    private long _lastSocketRefreshTick;
    private bool _socketsRefreshing;
    private List<GeoSocketRow> _cachedSockets = [];
    private (double W, double H, int Count) _cachedMapKey;
    private List<(string Name, string IsoA2, StreamGeometry Geo)> _cachedProjectedShapes = [];

    public NetworkLogsView(WlmCore core, Window owner)
    {
        _core = core;
        _owner = owner;

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 14), Background = Brushes.Transparent };
        var main = new StackPanel();

        // 1. Header Card
        var hdrCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 12), Padding = new Thickness(16, 12, 16, 12) };
        var hdrDp = new DockPanel();
        var hdrBtns = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        _btnLive = new Button { Content = "● LIVE", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(11, 5, 11, 5), Margin = new Thickness(0, 0, 6, 0), FontSize = 11.5 };
        _btnLive.Click += (_, _) => { _liveEnabled = !_liveEnabled; _btnLive.Content = _liveEnabled ? "● LIVE" : "❚❚ PAUSED"; if (_liveEnabled) RefreshLive(force: true); };
        var btnSock = new Button { Content = "Scan Active Sockets", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(11, 5, 11, 5), Margin = new Thickness(0, 0, 6, 0), FontSize = 11.5 };
        btnSock.Click += (_, _) => RefreshSocketsAsync();
        var btnExpCsv = new Button { Content = "Export Geo CSV…", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(11, 5, 11, 5), Margin = new Thickness(0, 0, 6, 0), FontSize = 11.5 };
        btnExpCsv.Click += (_, _) => ExportNetwork("csv");
        var btnExpJson = new Button { Content = "Export Geo JSON…", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(11, 5, 11, 5), FontSize = 11.5 };
        btnExpJson.Click += (_, _) => ExportNetwork("json");
        hdrBtns.Children.Add(_btnLive); hdrBtns.Children.Add(btnSock); hdrBtns.Children.Add(btnExpCsv); hdrBtns.Children.Add(btnExpJson);
        DockPanel.SetDock(hdrBtns, Dock.Right);
        hdrDp.Children.Add(hdrBtns);

        var hLeft = new StackPanel();
        var hTitle = new TextBlock { Text = "Network Logs & Global Geo-Location Map", FontSize = 15.5, FontWeight = FontWeights.Bold };
        hTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _dbSummary = new TextBlock { FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Text = "Loading Tracking DB (GeoLite2, DB-IP, IPinfo, IP2Location, IP2Proxy, Spamhaus, IPsum, Tor, World Map, MITRE)…" };
        _dbSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        hLeft.Children.Add(hTitle); hLeft.Children.Add(_dbSummary);
        hdrDp.Children.Add(hLeft);
        hdrCard.Child = hdrDp;
        main.Children.Add(hdrCard);

        // 2. KPI Row
        var kRow = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        for (int i = 0; i < 6; i++) kRow.ColumnDefinitions.Add(new ColumnDefinition());
        Border MakeKpi(int col, string lbl, string colorKey, out TextBlock val)
        {
            var b = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Margin = new Thickness(col == 0 ? 0 : 8, 0, 0, 0), Padding = new Thickness(12, 10, 12, 10) };
            var sp = new StackPanel();
            var lt = new TextBlock { Text = lbl, FontSize = 10.2, FontWeight = FontWeights.Bold };
            lt.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
            val = new TextBlock { Text = "0", FontSize = 21, FontWeight = FontWeights.ExtraBold, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 3, 0, 0) };
            val.SetResourceReference(TextBlock.ForegroundProperty, colorKey);
            sp.Children.Add(lt); sp.Children.Add(val);
            b.Child = sp; Grid.SetColumn(b, col); return b;
        }
        kRow.Children.Add(MakeKpi(0, "NETWORK LOGS", "TextCyanVal", out _kTotal));
        kRow.Children.Add(MakeKpi(1, "UNIQUE PUBLIC IPs", "TextHeading", out _kIps));
        kRow.Children.Add(MakeKpi(2, "COUNTRIES", "TextEmeraldVal", out _kCountries));
        kRow.Children.Add(MakeKpi(3, "MALICIOUS / DROP", "TextRoseVal", out _kMal));
        kRow.Children.Add(MakeKpi(4, "TOR / VPN / PROXY", "TextAmberVal", out _kProxy));
        kRow.Children.Add(MakeKpi(5, "LOADED THREAT IOCs", "TextInfo", out _kIocs));
        main.Children.Add(kRow);

        // 3. Offline Vector World Geo Map Card (Realistic Bathymetry, Animated Arcs, Radar Pulses, IPs & HD Flags, Zoom/Pan)
        var mapCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 12), Padding = new Thickness(14, 12, 14, 10) };
        var mapSp = new StackPanel();
        var mapHdr = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var mapControls = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        _chkShowLabels = new CheckBox { Content = "Show IPs & Flags", IsChecked = true, Margin = new Thickness(0, 0, 12, 0), FontSize = 11.8, VerticalAlignment = VerticalAlignment.Center };
        _chkShowLabels.Click += (_, _) => RedrawWorldMap();
        _chkAnimate = new CheckBox { Content = "Animate Flow", IsChecked = true, Margin = new Thickness(0, 0, 12, 0), FontSize = 11.8, VerticalAlignment = VerticalAlignment.Center };
        _chkAnimate.Click += (_, _) => RedrawWorldMap();
        _chkFocusThreats = new CheckBox { Content = "Threats Only", Margin = new Thickness(0, 0, 12, 0), FontSize = 11.8, VerticalAlignment = VerticalAlignment.Center };
        _chkFocusThreats.Click += (_, _) => RedrawWorldMap();

        Button MakeZoomBtn(string glyph, string tip, Action click)
        {
            var zb = new Button { Content = glyph, Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(8, 3, 8, 3), Margin = new Thickness(0, 0, 4, 0), FontSize = 11.5, MinWidth = 28, ToolTip = tip };
            zb.Click += (_, _) => click();
            return zb;
        }
        var btnZoomIn = MakeZoomBtn("+", "Zoom in (or Ctrl + Mouse Wheel)", () => SetMapZoom(_mapScale.ScaleX * 1.32));
        var btnZoomOut = MakeZoomBtn("−", "Zoom out (or Ctrl + Mouse Wheel)", () => SetMapZoom(_mapScale.ScaleX / 1.32));
        var btnZoomReset = MakeZoomBtn("Reset", "Reset map view (1.0×)", () => { SetMapZoom(1.0); });
        var btnRedraw = new Button { Content = "Refresh", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(10, 3, 10, 3), FontSize = 11.2, Margin = new Thickness(4, 0, 6, 0) };
        btnRedraw.Click += (_, _) => RedrawWorldMap();

        _btnFullScreen = new Button
        {
            Style = (Style)Application.Current.FindResource("PrimaryButton"),
            Padding = new Thickness(9, 3, 9, 3),
            Margin = new Thickness(0, 0, 0, 0),
            MinWidth = 34,
            ToolTip = "Open Live Geo-Location Map in Full Screen Mode (Esc to exit)",
            Content = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Children =
                {
                    new TextBlock { Text = "\uE740", FontFamily = new FontFamily("Segoe MDL2 Assets"), FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center },
                    new TextBlock { Text = " Full Screen", FontSize = 11.2, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center }
                }
            }
        };
        _btnFullScreen.Click += (_, _) => ToggleMapFullScreen();

        mapControls.Children.Add(_chkShowLabels);
        mapControls.Children.Add(_chkAnimate);
        mapControls.Children.Add(_chkFocusThreats);
        mapControls.Children.Add(btnZoomIn);
        mapControls.Children.Add(btnZoomOut);
        mapControls.Children.Add(btnZoomReset);
        mapControls.Children.Add(btnRedraw);
        mapControls.Children.Add(_btnFullScreen);
        DockPanel.SetDock(mapControls, Dock.Right);
        mapHdr.Children.Add(mapControls);

        var mt = new TextBlock { Text = "Live Global Geo-Location Map", FontSize = 14.2, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        mt.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        mapHdr.Children.Add(mt);
        mapSp.Children.Add(mapHdr);

        _mapViewport = new Border { CornerRadius = new CornerRadius(12), BorderThickness = new Thickness(1), ClipToBounds = true, Height = 390 };
        _mapViewport.SetResourceReference(Border.BorderBrushProperty, "BorderSubtle");
        var mapLayerHost = new Grid { ClipToBounds = true };
        _mapCanvas = new Canvas { ClipToBounds = false, Background = Brushes.Transparent, RenderTransformOrigin = new Point(0.5, 0.5) };
        var tg = new TransformGroup();
        tg.Children.Add(_mapScale);
        tg.Children.Add(_mapTranslate);
        _mapCanvas.RenderTransform = tg;
        _mapViewport.SizeChanged += (_, _) => RedrawWorldMap();

        // Ctrl+Wheel zoom (keeps normal wheel scrolling the page cleanly!) & drag-pan when zoomed in
        _mapViewport.PreviewMouseWheel += (_, e) =>
        {
            if ((Keyboard.Modifiers & ModifierKeys.Control) == 0) return;
            e.Handled = true;
            SetMapZoom(e.Delta > 0 ? _mapScale.ScaleX * 1.2 : _mapScale.ScaleX / 1.2);
        };
        _mapViewport.MouseLeftButtonDown += (_, e) =>
        {
            if (_mapScale.ScaleX <= 1.01) return;
            _isPanning = true;
            _panStart = e.GetPosition(_mapViewport);
            _panOrigin = new Vector(_mapTranslate.X, _mapTranslate.Y);
            _mapViewport.Cursor = Cursors.SizeAll;
            _mapViewport.CaptureMouse();
        };
        _mapViewport.MouseMove += (_, e) =>
        {
            if (!_isPanning) return;
            var cur = e.GetPosition(_mapViewport);
            ClampAndSetPan(_panOrigin.X + (cur.X - _panStart.X), _panOrigin.Y + (cur.Y - _panStart.Y));
        };
        _mapViewport.MouseLeftButtonUp += (_, _) =>
        {
            if (!_isPanning) return;
            _isPanning = false;
            _mapViewport.Cursor = Cursors.Arrow;
            _mapViewport.ReleaseMouseCapture();
        };

        // On-map Live Telemetry HUD overlay (bottom-left)
        var hudPill = new Border
        {
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Bottom,
            Margin = new Thickness(12, 0, 0, 10),
            CornerRadius = new CornerRadius(999),
            Padding = new Thickness(11, 4, 12, 4),
            BorderThickness = new Thickness(1),
            IsHitTestVisible = false
        };
        hudPill.SetResourceReference(Border.BackgroundProperty, "BgComboPopup");
        hudPill.SetResourceReference(Border.BorderBrushProperty, "BorderSubtle");
        var hudRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        var hudDot = new Ellipse { Width = 7, Height = 7, Fill = new SolidColorBrush(Color.FromRgb(52, 211, 153)), Margin = new Thickness(0, 0, 7, 0), VerticalAlignment = VerticalAlignment.Center };
        _mapHudText = new TextBlock { Text = "Waiting for live network telemetry…", FontSize = 10.8, FontFamily = new FontFamily("Cascadia Mono, Consolas"), VerticalAlignment = VerticalAlignment.Center };
        _mapHudText.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
        hudRow.Children.Add(hudDot); hudRow.Children.Add(_mapHudText);
        hudPill.Child = hudRow;

        mapLayerHost.Children.Add(_mapCanvas);
        mapLayerHost.Children.Add(hudPill);
        _mapViewport.Child = mapLayerHost;
        _mapHostSlot = new Border { Child = _mapViewport };
        mapSp.Children.Add(_mapHostSlot);

        var legend = new WrapPanel { Margin = new Thickness(2, 8, 2, 0) };
        void AddDot(string txt, Color c)
        {
            var r = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 16, 2) };
            r.Children.Add(new Ellipse { Width = 8.5, Height = 8.5, Fill = new SolidColorBrush(c), Margin = new Thickness(0, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center });
            var lb = new TextBlock { Text = txt, FontSize = 11 };
            lb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            r.Children.Add(lb);
            legend.Children.Add(r);
        }
        AddDot("Critical (Spamhaus / IPsum 4+)", Color.FromRgb(244, 63, 94));
        AddDot("High (Tor Exit / IPsum 2–3)", Color.FromRgb(251, 146, 60));
        AddDot("Elevated (VPN / Proxy / Hosting)", Color.FromRgb(245, 158, 11));
        AddDot("Normal Public Traffic", Color.FromRgb(34, 211, 238));
        AddDot("Local Host", Color.FromRgb(52, 211, 153));
        AddDot("Ctrl+Scroll to zoom · Drag when zoomed · Click pin or flag to inspect", Color.FromRgb(100, 116, 139));
        mapSp.Children.Add(legend);
        mapCard.Child = mapSp;
        main.Children.Add(mapCard);

        // 4. Instant Multi-DB IP Lookup Bar
        var lkCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 12), Padding = new Thickness(14, 10, 14, 10) };
        var lkSp = new StackPanel();
        var lkRow = new DockPanel();
        var btnLookup = new Button { Content = "Instant 9-DB IP Lookup", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(8, 0, 0, 0) };
        _txtLookupIp = new TextBox { FontFamily = new FontFamily("Cascadia Mono, Consolas"), ToolTip = "Enter any IPv4 or IPv6 (e.g. 8.8.8.8, 1.1.1.1, or suspicious alert IP)" };
        _txtLookupIp.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Enter) RunIpLookup(_txtLookupIp.Text); };
        btnLookup.Click += (_, _) => RunIpLookup(_txtLookupIp.Text);
        DockPanel.SetDock(btnLookup, Dock.Right);
        var lkLbl = new TextBlock { Text = "IP INTEL:", FontSize = 11, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
        lkLbl.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        DockPanel.SetDock(lkLbl, Dock.Left);
        lkRow.Children.Add(lkLbl); lkRow.Children.Add(btnLookup); lkRow.Children.Add(_txtLookupIp);
        lkSp.Children.Add(lkRow);

        _lookupResultCard = new Border { CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1), Padding = new Thickness(12, 8, 12, 8), Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed };
        _lookupResultCard.SetResourceReference(Border.BackgroundProperty, "BgSubtle");
        _lookupResultCard.SetResourceReference(Border.BorderBrushProperty, "BorderGlow");
        var lrDp = new DockPanel();
        _lookupFlag = new Image { Width = 24, Height = 16, Margin = new Thickness(0, 2, 10, 0), VerticalAlignment = VerticalAlignment.Top, Stretch = Stretch.UniformToFill };
        RenderOptions.SetBitmapScalingMode(_lookupFlag, BitmapScalingMode.HighQuality);
        var lookupFlagBorder = new Border
        {
            CornerRadius = new CornerRadius(2.5),
            BorderThickness = new Thickness(0.7),
            BorderBrush = new SolidColorBrush(Color.FromArgb(120, 148, 163, 184)),
            ClipToBounds = true,
            Margin = new Thickness(0, 2, 10, 0),
            VerticalAlignment = VerticalAlignment.Top,
            Child = _lookupFlag
        };
        _lookupFlag.Margin = new Thickness(0);
        DockPanel.SetDock(lookupFlagBorder, Dock.Left);
        var lrSp = new StackPanel();
        _lookupTitle = new TextBlock { FontSize = 12.8, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap };
        _lookupTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _lookupBody = new TextBlock { FontSize = 11.4, FontFamily = new FontFamily("Cascadia Mono, Consolas"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 0) };
        _lookupBody.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        lrSp.Children.Add(_lookupTitle); lrSp.Children.Add(_lookupBody);
        lrDp.Children.Add(lookupFlagBorder); lrDp.Children.Add(lrSp);
        _lookupResultCard.Child = lrDp;
        lkSp.Children.Add(_lookupResultCard);
        lkCard.Child = lkSp;
        main.Children.Add(lkCard);

        // 5. Sub-tabs
        var tabBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        void AddTab(string key, string label, bool isFirst = false)
        {
            var rb = new RadioButton
            {
                Content = label, GroupName = "NetLogsTabs",
                Style = (Style)Application.Current.FindResource("NavButton"),
                Margin = new Thickness(0, 0, 8, 4), Padding = new Thickness(12, 6, 12, 6), FontSize = 12, IsChecked = isFirst
            };
            rb.Checked += (_, _) => SwitchTab(key);
            tabBar.Children.Add(rb);
        }
        AddTab("logs", "Live Network Logs", isFirst: true);
        AddTab("sockets", "Active Sockets (Geo)");
        AddTab("analytics", "Top Countries & ASNs");
        AddTab("dbs", "Tracking DB Status");
        main.Children.Add(tabBar);

        _tabBody = new ContentControl();

        // Tab 1: Live Network Logs
        _panelLogs = new Grid();
        _panelLogs.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _panelLogs.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var filterCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 10), Padding = new Thickness(12, 10, 12, 10) };
        var fg = new Grid();
        fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
        fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(240) });
        fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        _txtSearch = new TextBox { Margin = new Thickness(0, 0, 8, 0), ToolTip = "Search IP, city, country, ASN, ISP, source, message" };
        _txtSearch.TextChanged += (_, _) => RefreshLive(force: true);
        _cmbRisk = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        foreach (var r in new[] { "All", "CRITICAL", "HIGH", "ELEVATED", "LOW", "PRIVATE" }) _cmbRisk.Items.Add(r);
        _cmbRisk.SelectedIndex = 0;
        _cmbRisk.SelectionChanged += (_, _) => RefreshLive(force: true);
        _cmbCountry = new ComboBox { Margin = new Thickness(0, 0, 8, 0), ItemTemplate = CountryFlagUi.BuildCountryDropdownTemplate() };
        _cmbCountry.Items.Add("All Countries"); _cmbCountry.SelectedIndex = 0;
        _cmbCountry.SelectionChanged += (_, _) => RefreshLive(force: true);
        var fcChecks = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _chkPublicOnly = new CheckBox { Content = "Public IPs", Margin = new Thickness(0, 0, 10, 0) };
        _chkPublicOnly.Click += (_, _) => RefreshLive(force: true);
        _chkThreatsOnly = new CheckBox { Content = "Threats Only" };
        _chkThreatsOnly.SetResourceReference(Control.ForegroundProperty, "TextDanger");
        _chkThreatsOnly.Click += (_, _) => RefreshLive(force: true);
        fcChecks.Children.Add(_chkPublicOnly); fcChecks.Children.Add(_chkThreatsOnly);
        Grid.SetColumn(_txtSearch, 0); Grid.SetColumn(_cmbRisk, 1); Grid.SetColumn(_cmbCountry, 2); Grid.SetColumn(fcChecks, 3);
        fg.Children.Add(_txtSearch); fg.Children.Add(_cmbRisk); fg.Children.Add(_cmbCountry); fg.Children.Add(fcChecks);
        filterCard.Child = fg;
        Grid.SetRow(filterCard, 0);

        var logsCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var ls = new StackPanel();
        _liveSummary = new TextBlock { FontSize = 11.5, Margin = new Thickness(0, 0, 0, 8), TextWrapping = TextWrapping.Wrap };
        _liveSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        _dgLogs = new DataGrid { ItemsSource = _logRows, Height = 360, IsReadOnly = true };
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "DATE / TIME", Binding = new Binding("TimestampUtc") { Converter = LocalDateTimeConverter.Full }, Width = 148 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "RISK", Binding = new Binding("IpRiskLabel"), Width = 86 });
        _dgLogs.Columns.Add(CountryFlagUi.BuildFlagColumn("CC", "CountryCode", "CountryCode", 68));
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "CITY / REGION", Binding = new Binding("CityRegion"), Width = 145 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "REMOTE IP", Binding = new Binding("DestIp"), Width = 128 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "PORT", Binding = new Binding("Port"), Width = 62 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "PROTO", Binding = new Binding("Protocol"), Width = 68 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "ASN / ISP", Binding = new Binding("AsnInfo"), Width = 180 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "THREAT / PROXY", Binding = new Binding("ProxyThreat"), Width = 145 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 145 });
        _dgLogs.Columns.Add(new DataGridTextColumn { Header = "MESSAGE", Binding = new Binding("Message"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgLogs.MouseDoubleClick += (_, _) =>
        {
            if (_dgLogs.SelectedItem is UnifiedLogEvent ev)
            {
                if (!string.IsNullOrEmpty(ev.DestIp)) RunIpLookup(ev.DestIp);
                AppDialogs.ShowEventInspector(_owner, _core, ev);
            }
        };
        ls.Children.Add(_liveSummary); ls.Children.Add(_dgLogs);
        logsCard.Child = ls;
        Grid.SetRow(logsCard, 1);
        _panelLogs.Children.Add(filterCard); _panelLogs.Children.Add(logsCard);

        // Tab 2: Active Sockets Geo-Enriched
        _panelSockets = new Grid();
        var scCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var scSp = new StackPanel();
        var scHdr = new TextBlock { Text = "Live Active TCP/UDP Endpoints Enriched With GeoIP, ASN, Proxy/VPN, Tor, IPsum & Spamhaus", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 3), TextWrapping = TextWrapping.Wrap };
        scHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _socketSummary = new TextBlock { Text = "Scanning active sockets…", FontSize = 11.2, Margin = new Thickness(0, 0, 0, 8) };
        _socketSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        _dgSockets = new DataGrid { ItemsSource = _socketRows, Height = 390, IsReadOnly = true };
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "RISK", Binding = new Binding("RiskLabel"), Width = 86 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "PROTO", Binding = new Binding("Protocol"), Width = 66 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "STATE", Binding = new Binding("State"), Width = 112 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "REMOTE IP", Binding = new Binding("RemoteIp"), Width = 128 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "PORT", Binding = new Binding("RemotePort"), Width = 62 });
        _dgSockets.Columns.Add(CountryFlagUi.BuildFlagColumn("CC", "CountryCode", "CountryCode", 68));
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "CITY / REGION", Binding = new Binding("CityRegion"), Width = 145 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "ASN / ISP", Binding = new Binding("AsnInfo"), Width = 185 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "THREAT / PROXY", Binding = new Binding("ProxyThreat"), Width = 140 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "PID", Binding = new Binding("Pid"), Width = 60 });
        _dgSockets.Columns.Add(new DataGridTextColumn { Header = "PROCESS", Binding = new Binding("ProcessName"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgSockets.MouseDoubleClick += (_, _) =>
        {
            if (_dgSockets.SelectedItem is GeoSocketRow r)
            {
                if (!string.IsNullOrEmpty(r.RemoteIp)) RunIpLookup(r.RemoteIp);
                if (!string.IsNullOrEmpty(r.CountryCode))
                    AppDialogs.ShowGeoDetailsDialog(_owner, $"Socket — {r.ProcessName} (PID {r.Pid})", r.RemoteIp, r.CountryCode, $"{CountryFlagUi.FormatCountryLabel(r.CountryCode)} · {r.RiskLabel}", r.FullSummary);
                else
                    AppDialogs.ShowTextViewer(_owner, $"Socket — {r.ProcessName} (PID {r.Pid})", r.RemoteIp, r.FullSummary);
            }
        };
        scSp.Children.Add(scHdr); scSp.Children.Add(_socketSummary); scSp.Children.Add(_dgSockets); scCard.Child = scSp;
        _panelSockets.Children.Add(scCard);

        // Tab 3: Top Countries & ASNs
        _panelAnalytics = new Grid();
        _panelAnalytics.ColumnDefinitions.Add(new ColumnDefinition());
        _panelAnalytics.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        _panelAnalytics.ColumnDefinitions.Add(new ColumnDefinition());
        _panelAnalytics.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        _panelAnalytics.ColumnDefinitions.Add(new ColumnDefinition());
        var cA = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; _barsCountry = new StackPanel(); cA.Child = _barsCountry; Grid.SetColumn(cA, 0);
        var cB = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; _barsAsn = new StackPanel(); cB.Child = _barsAsn; Grid.SetColumn(cB, 2);
        var cC = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; _barsPort = new StackPanel(); cC.Child = _barsPort; Grid.SetColumn(cC, 4);
        _panelAnalytics.Children.Add(cA); _panelAnalytics.Children.Add(cB); _panelAnalytics.Children.Add(cC);

        // Tab 4: Tracking DB Status & Installed Repositories
        _panelDbs = new Grid();
        var dbStack = new StackPanel();
        var dbCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 12) };
        var dbSp = new StackPanel();
        var dbTitle = new TextBlock { Text = "Active Runtime GeoIP, Threat Feeds & Knowledge Bases", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        dbTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _dgDbs = new DataGrid { Height = 290, IsReadOnly = true };
        _dgDbs.Columns.Add(new DataGridTextColumn { Header = "DATABASE", Binding = new Binding("Name"), Width = 205 });
        _dgDbs.Columns.Add(new DataGridTextColumn { Header = "CATEGORY", Binding = new Binding("Category"), Width = 115 });
        _dgDbs.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("Status"), Width = 115 });
        _dgDbs.Columns.Add(new DataGridTextColumn { Header = "RECORDS / SIZE", Binding = new Binding("RecordsOrSize"), Width = 185 });
        _dgDbs.Columns.Add(new DataGridTextColumn { Header = "UPDATED", Binding = new Binding("Updated"), Width = 125 });
        _dgDbs.Columns.Add(new DataGridTextColumn { Header = "PATH", Binding = new Binding("Path"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgDbs.MouseDoubleClick += (_, _) =>
        {
            if (_dgDbs.SelectedItem is TrackingDbStatusItem it)
                AppDialogs.ShowTextViewer(_owner, $"Tracking DB — {it.Name}", it.Path, $"Category: {it.Category}\nStatus: {it.Status}\nRecords / Size: {it.RecordsOrSize}\nUpdated: {it.Updated}\nPath: {it.Path}");
        };
        dbSp.Children.Add(dbTitle); dbSp.Children.Add(_dgDbs); dbCard.Child = dbSp;
        dbStack.Children.Add(dbCard);

        var repoCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var repoSp = new StackPanel();
        var repoHdr = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var btnRebuild = new Button { Content = "Rebuild Corpus Cache", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(11, 4, 11, 4), FontSize = 11.5 };
        btnRebuild.Click += (_, _) =>
        {
            btnRebuild.IsEnabled = false;
            btnRebuild.Content = "Rebuilding…";
            _ = Task.Run(() =>
            {
                _core.Corpus.LoadAll(forceRebuild: true);
                Dispatcher.BeginInvoke(() =>
                {
                    btnRebuild.IsEnabled = true;
                    btnRebuild.Content = "Rebuild Corpus Cache";
                    UpdateDbHeader();
                });
            });
        };
        DockPanel.SetDock(btnRebuild, Dock.Right);
        _reposHeader = new TextBlock { Text = "Installed Repositories & Rule Packs (Tracking DB)", FontSize = 13.5, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        _reposHeader.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        repoHdr.Children.Add(btnRebuild); repoHdr.Children.Add(_reposHeader);

        _dgRepos = new DataGrid { Height = 340, IsReadOnly = true };
        _dgRepos.Columns.Add(new DataGridTextColumn { Header = "REPOSITORY / FOLDER", Binding = new Binding("Name"), Width = 235 });
        _dgRepos.Columns.Add(new DataGridTextColumn { Header = "CATEGORY", Binding = new Binding("Category"), Width = 115 });
        _dgRepos.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("Status"), Width = 92 });
        _dgRepos.Columns.Add(new DataGridTextColumn { Header = "FILES / SIZE", Binding = new Binding("RecordsOrSize"), Width = 165 });
        _dgRepos.Columns.Add(new DataGridTextColumn { Header = "INTEGRATION ROLE", Binding = new Binding("Role"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgRepos.MouseDoubleClick += (_, _) =>
        {
            if (_dgRepos.SelectedItem is CorpusFolderStatus cf)
                AppDialogs.ShowTextViewer(_owner, $"Repository — {cf.Name}", cf.Path, $"Category: {cf.Category}\nStatus: {cf.Status}\nContents: {cf.RecordsOrSize}\nIntegration Role: {cf.Role}\n\nFolder Path:\n{cf.Path}");
        };
        repoSp.Children.Add(repoHdr); repoSp.Children.Add(_dgRepos); repoCard.Child = repoSp;
        dbStack.Children.Add(repoCard);
        _panelDbs.Children.Add(dbStack);

        _tabBody.Content = _panelLogs;
        main.Children.Add(_tabBody);
        scroll.Content = main;
        Content = scroll;

        _core.TrackingDb.Loaded += () => Dispatcher.BeginInvoke(() => { UpdateDbHeader(); RedrawWorldMap(); RefreshSocketsAsync(); RefreshLive(force: true); });
        _core.Corpus.Loaded += () => Dispatcher.BeginInvoke(UpdateDbHeader);
        Loaded += (_, _) => { UpdateDbHeader(); RefreshLive(force: true); if (_cachedSockets.Count == 0) RefreshSocketsAsync(); RedrawWorldMap(); };
    }

    private void SwitchTab(string key)
    {
        _activeTab = key;
        _tabBody.Content = key switch
        {
            "sockets" => _panelSockets,
            "analytics" => _panelAnalytics,
            "dbs" => _panelDbs,
            _ => _panelLogs
        };
        if (key == "dbs")
        {
            _dgDbs.ItemsSource = _core.TrackingDb.GetDatabaseStatuses();
            var repos = _core.Corpus.GetCorpusStatuses();
            _dgRepos.ItemsSource = repos;
            _reposHeader.Text = $"Installed Repositories & Rule Packs ({repos.Count} folder(s) · {_core.Corpus.ExternalRuleCount:N0} external rules · {_core.Corpus.LolDriversCount:N0} BYOVD hashes)";
        }
        else if (key == "analytics") RefreshAnalytics();
        else if (key == "sockets" && _cachedSockets.Count == 0) RefreshSocketsAsync();
    }

    public void RefreshThemeElements()
    {
        RedrawWorldMap();
        if (_activeTab == "analytics") RefreshAnalytics();
    }

    public void UpdateDbHeader()
    {
        var db = _core.TrackingDb;
        var corp = _core.Corpus;
        if (!db.IsLoaded)
        {
            _dbSummary.Text = "Loading offline Tracking DB (GeoLite2, DB-IP, IPinfo, IP2Location, IP2Proxy, Spamhaus, C2Intel, FireHOL, Hagezi, IPsum, Tor, World Map, MITRE)…";
            _kIocs.Text = "…";
            return;
        }
        if (string.IsNullOrWhiteSpace(db.TrackingDbRoot) || !Directory.Exists(db.TrackingDbRoot))
        {
            _dbSummary.Text = LocalizationService.T("net.missing_db");
            _kIocs.Text = "0";
            _dgDbs.ItemsSource = db.GetDatabaseStatuses();
            _dgRepos.ItemsSource = Array.Empty<CorpusFolderStatus>();
            _reposHeader.Text = "Installed Repositories & Rule Packs (optional offline Tracking DB not found)";
            return;
        }
        var corpTxt = corp.IsLoaded
            ? $" · {corp.ExternalRuleCount:N0} Ext Rules · {corp.LolbasCount} LOLBAS · {corp.LolDriversCount:N0} Driver Hashes · {corp.SigBaseHashCount + corp.MaltrailAndSigDomainCount:N0} Maltrail/SigBase IOCs"
            : " · Indexing rule corpus…";
        _dbSummary.Text = $"Loaded: {db.LoadedMmdbCount} MMDB DBs · {db.ThreatFeedCount:N0} Threat IOCs (IPsum + Spamhaus + C2 + FireHOL + Hagezi + Maltrail + Tor) · {db.MitreTechniqueCount:N0} MITRE{corpTxt} · {db.WorldShapes.Count} Vector Countries";
        _kIocs.Text = (db.ThreatFeedCount + corp.SigBaseHashCount + corp.MaltrailAndSigDomainCount).ToString("N0");
        _dgDbs.ItemsSource = db.GetDatabaseStatuses();
        var repos = corp.GetCorpusStatuses();
        _dgRepos.ItemsSource = repos;
        _reposHeader.Text = $"Installed Repositories & Rule Packs ({repos.Count} folder(s) · {corp.ExternalRuleCount:N0} external rules · {corp.LolDriversCount:N0} BYOVD hashes · {corp.EvtxSampleCount:N0} EVTX samples)";
    }

    public void RefreshLive(bool force = false)
    {
        if (!_liveEnabled && !force) return;
        if (_activeTab == "sockets" && _liveEnabled && (Environment.TickCount64 - _lastSocketRefreshTick) >= 10_000)
            RefreshSocketsAsync();

        var (tot, uniqIps, countries, mal, prox) = _core.State.GetNetworkSummary();
        _kTotal.Text = tot.ToString("N0");
        _kIps.Text = uniqIps.ToString("N0");
        _kCountries.Text = countries.ToString("N0");
        _kMal.Text = mal.ToString("N0");
        _kProxy.Text = prox.ToString("N0");

        var items = _core.State.QueryNetworkEvents(
            out var matched,
            search: _txtSearch.Text,
            riskFilter: _cmbRisk.SelectedItem?.ToString(),
            country: _cmbCountry.SelectedItem?.ToString(),
            threatsOnly: _chkThreatsOnly.IsChecked == true,
            publicOnly: _chkPublicOnly.IsChecked == true,
            take: 800);

        var topSeq = items.Count > 0 ? items[0].Seq : -1;
        if (!force && topSeq == _lastTopSeq && tot == _lastNetTotal) return;
        _lastTopSeq = topSeq;
        _lastNetTotal = tot;

        // Refresh country filter dropdown from ALL observed countries (never loses options while filtered!)
        var activeCountries = _core.State.GetObservedCountries().Concat(_cachedSockets.Select(s => s.CountryCode))
            .Where(c => !string.IsNullOrEmpty(c)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(c => c).ToList();
        var prevCountry = _cmbCountry.SelectedItem?.ToString() ?? "All Countries";
        if (_cmbCountry.Items.Count != activeCountries.Count + 1)
        {
            _cmbCountry.Items.Clear();
            _cmbCountry.Items.Add("All Countries");
            foreach (var c in activeCountries) _cmbCountry.Items.Add(c);
            _cmbCountry.SelectedItem = activeCountries.Contains(prevCountry) ? prevCountry : "All Countries";
        }

        _logRows.Clear();
        foreach (var e in items) _logRows.Add(e);
        _liveSummary.Text = $"{matched:N0} network event(s) matched (showing latest {items.Count:N0}) · LIVE Geo-tracking · Updated {DateTime.Now:HH:mm:ss} · Double-click row for 9-DB IP dossier & XML inspector";

        if (_activeTab == "analytics") RefreshAnalytics();
        RedrawWorldMap();
    }

    public void RefreshSocketsAsync()
    {
        if (_socketsRefreshing) return;
        _socketsRefreshing = true;
        _lastSocketRefreshTick = Environment.TickCount64;
        _ = Task.Run(() =>
        {
            try
            {
                var raw = DfirArtifactsCollector.CollectNetworkEndpoints();
                var rows = new List<GeoSocketRow>(raw.Count);
                foreach (var n in raw)
                {
                    var (rip, rport) = SplitHostPort(n.RemoteEndpoint);
                    var geo = !string.IsNullOrEmpty(rip) ? _core.TrackingDb.Lookup(rip) : null;
                    var tags = new List<string>(3);
                    if (geo is not null)
                    {
                        if (!string.IsNullOrEmpty(geo.C2FeedLabel)) tags.Add($"C2:{geo.C2FeedLabel}");
                        if (!string.IsNullOrEmpty(geo.SpamhausSblId)) tags.Add($"DROP:{geo.SpamhausSblId}");
                        if (geo.IsFireHol) tags.Add("FireHOL");
                        if (geo.IpsumScore > 0) tags.Add($"IPsum({geo.IpsumScore})");
                        if (geo.IsTor) tags.Add("TOR");
                        if (!string.IsNullOrEmpty(geo.MaltrailScannerLabel)) tags.Add($"Scanner:{geo.MaltrailScannerLabel}");
                        if (!string.IsNullOrEmpty(geo.MaltrailWorstAsn)) tags.Add($"WorstASN:{geo.MaltrailWorstAsn}");
                        if (!string.IsNullOrEmpty(geo.ProxyType) && !geo.IsTor) tags.Add(geo.ProxyType);
                    }
                    var cityReg = geo is null ? "" : string.Join(", ", new[] { geo.City, geo.Region }.Where(x => !string.IsNullOrEmpty(x)));
                    var asn = geo is null ? "" : string.Join(" ", new[] { geo.Asn, geo.AsnOrg }.Where(x => !string.IsNullOrEmpty(x)));
                    var summary = geo is null
                        ? $"{n.Protocol} {n.State}\nLocal: {n.LocalEndpoint}\nRemote: {n.RemoteEndpoint}\nProcess: {n.ProcessName} (PID {n.Pid})"
                        : $"{n.Protocol} {n.State}\nLocal: {n.LocalEndpoint}\nRemote: {n.RemoteEndpoint}\nProcess: {n.ProcessName} (PID {n.Pid})\n\nGeoIP: {geo.GeoSummary}\nCountry: {geo.CountryName} ({geo.CountryCode})\nRegion/City: {cityReg}\nCoords: {geo.Latitude:0.000}, {geo.Longitude:0.000} · TZ: {geo.TimeZone}\nASN: {asn}\nProxy/Threat: {string.Join(" · ", tags)}\nFraudScore: {geo.FraudScore}\nRisk: {geo.RiskScore}/100 ({geo.RiskLabel})\nDB Sources: {geo.SourcesHit}";
                    rows.Add(new GeoSocketRow(
                        geo?.RiskLabel ?? "PRIVATE", geo?.RiskScore ?? 0, n.Protocol, n.State, n.LocalEndpoint,
                        rip, rport, geo?.CountryCode ?? "", cityReg, asn, string.Join(" · ", tags),
                        n.Pid, n.ProcessName, geo?.Latitude, geo?.Longitude, summary));
                }
                var ordered = rows.OrderByDescending(r => r.RiskScore).ThenBy(r => r.State).ToList();
                Dispatcher.BeginInvoke(() =>
                {
                    _cachedSockets = ordered;
                    _lastSocketCount = ordered.Count;
                    _socketRows.Clear();
                    foreach (var r in ordered) _socketRows.Add(r);
                    _socketSummary.Text = $"{ordered.Count:N0} active TCP/UDP endpoint(s) · {ordered.Count(x => x.RiskLabel != "PRIVATE"):N0} public · {ordered.Count(x => x.RiskScore >= 45):N0} elevated/threat · Auto-refresh 10s · Updated {DateTime.Now:HH:mm:ss}";
                    if (_activeTab == "analytics") RefreshAnalytics();
                    RedrawWorldMap();
                });
            }
            finally
            {
                _socketsRefreshing = false;
            }
        });
    }

    private void RunIpLookup(string ipText)
    {
        var ip = ipText.Trim();
        if (string.IsNullOrWhiteSpace(ip)) return;
        _txtLookupIp.Text = ip;
        var g = _core.TrackingDb.Lookup(ip);
        _lookupResultCard.Visibility = Visibility.Visible;

        var flag = CountryFlagUi.GetFlag(g.CountryCode);
        _lookupFlag.Source = flag;
        if (_lookupFlag.Parent is FrameworkElement pFe)
            pFe.Visibility = flag is not null ? Visibility.Visible : Visibility.Collapsed;
        else
            _lookupFlag.Visibility = flag is not null ? Visibility.Visible : Visibility.Collapsed;

        _lookupTitle.Text = g.IsPublic
            ? $"{g.Ip}  ·  {g.City}{(string.IsNullOrEmpty(g.Region) ? "" : ", " + g.Region)}{(string.IsNullOrEmpty(g.CountryName) ? "" : ", " + g.CountryName)} ({g.CountryCode})  —  Risk {g.RiskScore}/100 [{g.RiskLabel}]"
            : $"{g.Ip}  ·  {g.GeoSummary}  —  [PRIVATE / NON-ROUTABLE]";
        _lookupTitle.SetResourceReference(TextBlock.ForegroundProperty,
            g.RiskLabel == "CRITICAL" ? "TextRoseVal"
            : g.RiskLabel == "HIGH" ? "TextAmberVal"
            : g.RiskLabel == "ELEVATED" ? "TextWarn"
            : "TextEmeraldVal");

        var sb = new StringBuilder();
        if (g.IsPublic)
        {
            sb.Append($"Coords: {(g.Latitude.HasValue ? $"{g.Latitude:0.0000}, {g.Longitude:0.0000}" : "—")}   TZ: {EmptyDash(g.TimeZone)}   Capital: {EmptyDash(g.Capital)}   Postal: {EmptyDash(g.PostalCode)}\n");
            sb.Append($"ASN: {EmptyDash(g.Asn)}   Org/ISP: {EmptyDash(g.AsnOrg)}   Domain: {EmptyDash(g.AsnDomain)}\n");
            sb.Append($"Proxy/VPN: {(string.IsNullOrEmpty(g.ProxyType) ? "None" : g.ProxyType)}   Usage: {EmptyDash(g.UsageType)}   Threat: {EmptyDash(g.ThreatType)}   TorExit: {(g.IsTor ? "YES" : "No")}   FraudScore: {g.FraudScore}\n");
            sb.Append($"C2IntelFeeds: {(string.IsNullOrEmpty(g.C2FeedLabel) ? "Clean" : g.C2FeedLabel)}   FireHOL-L1: {(g.IsFireHol ? "MATCH" : "Clean")}   Maltrail: {(string.IsNullOrEmpty(g.MaltrailScannerLabel) ? (string.IsNullOrEmpty(g.MaltrailWorstAsn) ? "Clean" : "WorstASN:" + g.MaltrailWorstAsn) : "Scanner:" + g.MaltrailScannerLabel)}\nSpamhaus DROP: {(string.IsNullOrEmpty(g.SpamhausSblId) ? "Clean" : g.SpamhausSblId)}   IPsum Score: {g.IpsumScore}   DB Sources: {EmptyDash(g.SourcesHit)}");
        }
        else
        {
            sb.Append("Internal / RFC1918 / Loopback / Reserved IP range — not queried against public GeoIP threat feeds.");
        }
        _lookupBody.Text = sb.ToString();
    }

    private void RefreshAnalytics()
    {
        var netEvs = _core.State.QueryNetworkEvents(out _, publicOnly: true, take: 2000);
        var byCountry = netEvs.Where(e => !string.IsNullOrEmpty(e.CountryCode)).Select(e => e.CountryCode)
            .Concat(_cachedSockets.Where(s => !string.IsNullOrEmpty(s.CountryCode)).Select(s => s.CountryCode))
            .GroupBy(c => c).OrderByDescending(g => g.Count()).Take(10)
            .Select(g => (g.Key, $"{g.Key} ({_core.TrackingDb.LookupCountry(g.Key)?.Name ?? g.Key})", (double)g.Count(), g.Count().ToString())).ToList();

        var byAsn = netEvs.Where(e => !string.IsNullOrEmpty(e.AsnInfo)).Select(e => e.AsnInfo)
            .Concat(_cachedSockets.Where(s => !string.IsNullOrEmpty(s.AsnInfo)).Select(s => s.AsnInfo))
            .GroupBy(a => a).OrderByDescending(g => g.Count()).Take(10)
            .Select(g => (g.Key, (double)g.Count(), g.Count().ToString())).ToList();

        var byPort = netEvs.Where(e => e.Port.HasValue).Select(e => e.Port!.Value)
            .Concat(_cachedSockets.Where(s => s.RemotePort.HasValue).Select(s => s.RemotePort!.Value))
            .GroupBy(p => p).OrderByDescending(g => g.Count()).Take(10)
            .Select(g => ($"Port {g.Key}", (double)g.Count(), g.Count().ToString())).ToList();

        void Fill(StackPanel panel, string title, List<(string, double, string)> items, Color c1, Color c2)
        {
            panel.Children.Clear();
            var t = new TextBlock { Text = title, FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
            panel.Children.Add(t);
            panel.Children.Add(LiveCharts.BuildBars(items, c1, c2));
        }

        _barsCountry.Children.Clear();
        var ct = new TextBlock { Text = "Top Remote Countries", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        ct.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _barsCountry.Children.Add(ct);
        _barsCountry.Children.Add(LiveCharts.BuildCountryBars(byCountry, Color.FromRgb(16, 185, 129), Color.FromRgb(34, 211, 238)));
        Fill(_barsAsn, "Top Remote ASNs / ISPs", byAsn, Color.FromRgb(59, 130, 246), Color.FromRgb(99, 102, 241));
        Fill(_barsPort, "Top Remote Ports", byPort, Color.FromRgb(245, 158, 11), Color.FromRgb(244, 63, 94));
    }

    public void OnInstantNetworkEvent(UnifiedLogEvent? latest)
    {
        if (!_liveEnabled) return;
        if (latest is not null && !string.IsNullOrEmpty(latest.DestIp))
        {
            _latestLiveIp = latest.DestIp;
            _latestLivePulseTick = Environment.TickCount64;
        }
        RefreshLive(force: true);
    }

    private void ToggleMapFullScreen()
    {
        if (_isMapFullScreen) ExitMapFullScreen();
        else EnterMapFullScreen();
    }

    private void EnterMapFullScreen()
    {
        if (_isMapFullScreen) return;
        _isMapFullScreen = true;

        // Disconnect live viewport cleanly from card slot so it streams seamlessly into full screen!
        _mapHostSlot.Child = null;
        _mapViewport.Height = double.NaN;
        _mapViewport.CornerRadius = new CornerRadius(0);
        _mapViewport.BorderThickness = new Thickness(0);

        var fsWin = new Window
        {
            Title = "WLMM — Live Global Geo-Location Map (Full Screen)",
            WindowStyle = WindowStyle.None,
            WindowState = WindowState.Maximized,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = true,
            Topmost = false,
            Background = ThemeManager.IsLight ? new SolidColorBrush(Color.FromRgb(220, 236, 248)) : new SolidColorBrush(Color.FromRgb(5, 11, 22))
        };
        _fullScreenWin = fsWin;

        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        // Sleek translucent top toolbar with Exit Full Screen mini icon button
        var topBar = new Border
        {
            Padding = new Thickness(16, 8, 14, 8),
            BorderThickness = new Thickness(0, 0, 0, 1)
        };
        topBar.SetResourceReference(Border.BackgroundProperty, "BgGlass");
        topBar.SetResourceReference(Border.BorderBrushProperty, "BorderGlass");
        var tbDock = new DockPanel();

        var fsRight = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        var fsLabels = new CheckBox { Content = "Show IPs & Flags", IsChecked = _chkShowLabels.IsChecked, Margin = new Thickness(0, 0, 14, 0), FontSize = 12 };
        fsLabels.Click += (_, _) => { _chkShowLabels.IsChecked = fsLabels.IsChecked; RedrawWorldMap(); };
        var fsAnim = new CheckBox { Content = "Animate Flow", IsChecked = _chkAnimate.IsChecked, Margin = new Thickness(0, 0, 14, 0), FontSize = 12 };
        fsAnim.Click += (_, _) => { _chkAnimate.IsChecked = fsAnim.IsChecked; RedrawWorldMap(); };
        var fsThreats = new CheckBox { Content = "Threats Only", IsChecked = _chkFocusThreats.IsChecked, Margin = new Thickness(0, 0, 14, 0), FontSize = 12 };
        fsThreats.Click += (_, _) => { _chkFocusThreats.IsChecked = fsThreats.IsChecked; RedrawWorldMap(); };

        Button MakeFsBtn(string text, string tip, Action click)
        {
            var b = new Button { Content = text, Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(9, 4, 9, 4), Margin = new Thickness(0, 0, 5, 0), FontSize = 11.5, MinWidth = 30, ToolTip = tip };
            b.Click += (_, _) => click();
            return b;
        }
        var btnExit = new Button
        {
            Style = (Style)Application.Current.FindResource("DangerButton"),
            Padding = new Thickness(10, 4, 11, 4),
            Margin = new Thickness(8, 0, 0, 0),
            ToolTip = "Exit Full Screen (Esc)",
            Content = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Children =
                {
                    new TextBlock { Text = "\uE73F", FontFamily = new FontFamily("Segoe MDL2 Assets"), FontSize = 12, VerticalAlignment = VerticalAlignment.Center },
                    new TextBlock { Text = " Exit Full Screen", FontSize = 11.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center }
                }
            }
        };
        btnExit.Click += (_, _) => ExitMapFullScreen();

        fsRight.Children.Add(fsLabels);
        fsRight.Children.Add(fsAnim);
        fsRight.Children.Add(fsThreats);
        fsRight.Children.Add(MakeFsBtn("+", "Zoom in (Ctrl + Wheel)", () => SetMapZoom(_mapScale.ScaleX * 1.32)));
        fsRight.Children.Add(MakeFsBtn("−", "Zoom out (Ctrl + Wheel)", () => SetMapZoom(_mapScale.ScaleX / 1.32)));
        fsRight.Children.Add(MakeFsBtn("Reset", "Reset zoom (1.0×)", () => SetMapZoom(1.0)));
        fsRight.Children.Add(MakeFsBtn("Refresh", "Refresh map now", RedrawWorldMap));
        fsRight.Children.Add(btnExit);
        DockPanel.SetDock(fsRight, Dock.Right);
        tbDock.Children.Add(fsRight);

        var fsTitle = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        fsTitle.Children.Add(new Ellipse { Width = 8, Height = 8, Fill = new SolidColorBrush(Color.FromRgb(52, 211, 153)), Margin = new Thickness(0, 0, 9, 0), VerticalAlignment = VerticalAlignment.Center });
        var titleTb = new TextBlock { Text = "Live Global Geo-Location Map — Full Screen  (Press Esc to exit · Click any IP/flag for 9-DB dossier)", FontSize = 13.8, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        titleTb.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        fsTitle.Children.Add(titleTb);
        tbDock.Children.Add(fsTitle);
        topBar.Child = tbDock;
        Grid.SetRow(topBar, 0);

        Grid.SetRow(_mapViewport, 1);
        root.Children.Add(topBar);
        root.Children.Add(_mapViewport);
        fsWin.Content = root;

        fsWin.KeyDown += (_, e) => { if (e.Key == Key.Escape) ExitMapFullScreen(); };
        fsWin.Closing += (_, _) =>
        {
            if (_isMapFullScreen) RestoreMapFromFullScreen(fsWin);
        };

        fsWin.Show();
        fsWin.UpdateLayout();
        SetMapZoom(1.0);
        RedrawWorldMap();
    }

    private void ExitMapFullScreen()
    {
        if (!_isMapFullScreen) return;
        var win = _fullScreenWin;
        if (win is not null)
        {
            RestoreMapFromFullScreen(win);
            win.Close();
        }
        else
        {
            _isMapFullScreen = false;
        }
    }

    private void RestoreMapFromFullScreen(Window fsWin)
    {
        if (!_isMapFullScreen) return;
        _isMapFullScreen = false;
        _fullScreenWin = null;
        if (fsWin.Content is Grid g) g.Children.Remove(_mapViewport);
        _mapViewport.Height = 390;
        _mapViewport.CornerRadius = new CornerRadius(12);
        _mapViewport.BorderThickness = new Thickness(1);
        _mapHostSlot.Child = _mapViewport;
        SetMapZoom(1.0);
        RedrawWorldMap();
    }

    private void ShowPinDossier(string ip)
    {
        RunIpLookup(ip);
        if (_isMapFullScreen && _fullScreenWin is not null)
        {
            var g = _core.TrackingDb.Lookup(ip);
            var body = $"IP Address: {g.Ip}\nCountry: {EmptyDash(g.CountryName)} ({EmptyDash(g.CountryCode)})\nRegion / City: {EmptyDash(g.Region)}, {EmptyDash(g.City)}\nCoordinates: {(g.Latitude.HasValue ? $"{g.Latitude:0.0000}, {g.Longitude:0.0000}" : "—")} · TZ: {EmptyDash(g.TimeZone)}\nCapital: {EmptyDash(g.Capital)} · Postal: {EmptyDash(g.PostalCode)}\nASN / ISP: {EmptyDash(g.Asn)} {EmptyDash(g.AsnOrg)}\nDomain: {EmptyDash(g.AsnDomain)}\nProxy / VPN / Tor: {(string.IsNullOrEmpty(g.ProxyType) ? "None" : g.ProxyType)} (Tor={g.IsTor}, FraudScore={g.FraudScore})\nUsage: {EmptyDash(g.UsageType)} · Threat: {EmptyDash(g.ThreatType)}\nC2IntelFeeds: {(string.IsNullOrEmpty(g.C2FeedLabel) ? "Clean" : g.C2FeedLabel)} · FireHOL-L1: {(g.IsFireHol ? "MATCH" : "Clean")}\nMaltrail Scanner: {(string.IsNullOrEmpty(g.MaltrailScannerLabel) ? "Clean" : g.MaltrailScannerLabel)} · Worst-ASN: {(string.IsNullOrEmpty(g.MaltrailWorstAsn) ? "Clean" : g.MaltrailWorstAsn)}\nSpamhaus DROP: {(string.IsNullOrEmpty(g.SpamhausSblId) ? "Clean" : g.SpamhausSblId)} · IPsum Score: {g.IpsumScore}\nRisk Score: {g.RiskScore}/100 ({g.RiskLabel})\nDB Sources Hit: {EmptyDash(g.SourcesHit)}";
            AppDialogs.ShowGeoDetailsDialog(_fullScreenWin, $"IP Threat Dossier — {g.Ip}", $"{g.GeoSummary} · Risk {g.RiskScore}/100 [{g.RiskLabel}]", g.CountryCode, $"{CountryFlagUi.FormatCountryLabel(g.CountryCode)} · {g.RiskLabel}", body);
        }
    }

    private void SetMapZoom(double targetZoom)
    {
        var z = Math.Clamp(targetZoom, 1.0, 3.6);
        _mapScale.ScaleX = z;
        _mapScale.ScaleY = z;
        if (z <= 1.01)
        {
            _mapTranslate.X = 0;
            _mapTranslate.Y = 0;
        }
        else
        {
            ClampAndSetPan(_mapTranslate.X, _mapTranslate.Y);
        }
    }

    private void ClampAndSetPan(double x, double y)
    {
        double w = _mapViewport.ActualWidth > 0 ? _mapViewport.ActualWidth : 980;
        double h = _mapViewport.ActualHeight > 0 ? _mapViewport.ActualHeight : 390;
        double maxX = (w * (_mapScale.ScaleX - 1.0)) / 2.0;
        double maxY = (h * (_mapScale.ScaleY - 1.0)) / 2.0;
        _mapTranslate.X = Math.Clamp(x, -maxX, maxX);
        _mapTranslate.Y = Math.Clamp(y, -maxY, maxY);
    }

    private void RedrawWorldMap()
    {
        _mapCanvas.Children.Clear();
        double w = _mapViewport.ActualWidth > 80 ? _mapViewport.ActualWidth : (_mapCanvas.ActualWidth > 80 ? _mapCanvas.ActualWidth : 1040);
        double h = _mapViewport.ActualHeight > 60 ? _mapViewport.ActualHeight : (_mapCanvas.ActualHeight > 60 ? _mapCanvas.ActualHeight : 390);
        _mapCanvas.Width = w;
        _mapCanvas.Height = h;

        bool light = ThemeManager.IsLight;
        bool threatsOnly = _chkFocusThreats.IsChecked == true;
        bool showLabels = _chkShowLabels.IsChecked == true;
        bool animate = _chkAnimate.IsChecked == true;

        // 1. Realistic ocean bathymetry radial gradient backdrop
        var oceanBrush = new RadialGradientBrush { Center = new Point(0.5, 0.44), GradientOrigin = new Point(0.5, 0.5), RadiusX = 0.72, RadiusY = 0.72 };
        if (light)
        {
            oceanBrush.GradientStops.Add(new GradientStop(Color.FromRgb(220, 236, 248), 0.0));
            oceanBrush.GradientStops.Add(new GradientStop(Color.FromRgb(193, 219, 238), 0.65));
            oceanBrush.GradientStops.Add(new GradientStop(Color.FromRgb(169, 202, 227), 1.0));
        }
        else
        {
            oceanBrush.GradientStops.Add(new GradientStop(Color.FromRgb(11, 39, 68), 0.0));
            oceanBrush.GradientStops.Add(new GradientStop(Color.FromRgb(6, 23, 44), 0.62));
            oceanBrush.GradientStops.Add(new GradientStop(Color.FromRgb(3, 12, 26), 1.0));
        }
        _mapViewport.Background = oceanBrush;

        Point Project(double lon, double lat)
        {
            double x = ((lon + 180.0) / 360.0) * w;
            double y = ((84.0 - Math.Clamp(lat, -58.0, 84.0)) / 142.0) * h; // Crop Antarctica cleanly
            return new Point(x, y);
        }

        // 2. Crisp graticule grid + degree coordinate labels
        var gridBrush = new SolidColorBrush(light ? Color.FromArgb(40, 51, 65, 85) : Color.FromArgb(26, 125, 195, 255));
        var eqBrush = new SolidColorBrush(light ? Color.FromArgb(65, 37, 99, 235) : Color.FromArgb(45, 56, 189, 248));
        var degFg = new SolidColorBrush(light ? Color.FromArgb(145, 51, 65, 85) : Color.FromArgb(125, 148, 179, 214));
        var mono = new FontFamily("Cascadia Mono, Consolas");

        foreach (var lon in new[] { -150, -120, -90, -60, -30, 0, 30, 60, 90, 120, 150 })
        {
            var p1 = Project(lon, 84); var p2 = Project(lon, -58);
            _mapCanvas.Children.Add(new Line { X1 = p1.X, Y1 = p1.Y, X2 = p2.X, Y2 = p2.Y, Stroke = lon == 0 ? eqBrush : gridBrush, StrokeThickness = lon == 0 ? 0.9 : 0.6, IsHitTestVisible = false });
            if (lon % 60 == 0)
            {
                var lbl = new TextBlock { Text = lon == 0 ? "0°" : $"{Math.Abs(lon)}°{(lon < 0 ? "W" : "E")}", FontSize = 9.2, FontFamily = mono, Foreground = degFg, IsHitTestVisible = false };
                Canvas.SetLeft(lbl, p1.X + 3); Canvas.SetTop(lbl, 4);
                _mapCanvas.Children.Add(lbl);
            }
        }
        foreach (var lat in new[] { -30, 0, 30, 60 })
        {
            var p1 = Project(-180, lat); var p2 = Project(180, lat);
            _mapCanvas.Children.Add(new Line { X1 = p1.X, Y1 = p1.Y, X2 = p2.X, Y2 = p2.Y, Stroke = lat == 0 ? eqBrush : gridBrush, StrokeThickness = lat == 0 ? 0.9 : 0.6, StrokeDashArray = lat == 0 ? new DoubleCollection([4, 4]) : null, IsHitTestVisible = false });
            var lbl = new TextBlock { Text = lat == 0 ? "EQ" : $"{Math.Abs(lat)}°{(lat < 0 ? "S" : "N")}", FontSize = 9.2, FontFamily = mono, Foreground = degFg, IsHitTestVisible = false };
            Canvas.SetLeft(lbl, 5); Canvas.SetTop(lbl, p1.Y - 12);
            _mapCanvas.Children.Add(lbl);
        }

        // 3. Aggregate live pins & country heat from network logs + active sockets
        var pins = new Dictionary<string, (double Lat, double Lon, int Hits, int MaxRisk, string RiskLabel, string Ip, string Cc, string City, string Tip)>(StringComparer.OrdinalIgnoreCase);
        var countryHeat = new Dictionary<string, (int Hits, int MaxRisk, HashSet<string> UniqueIps)>(StringComparer.OrdinalIgnoreCase);

        void Accumulate(string ip, double? lat, double? lon, string cc, string cityReg, string asn, string threat, int risk, string riskLabel)
        {
            if (string.IsNullOrEmpty(ip) || !lat.HasValue || !lon.HasValue) return;
            if (threatsOnly && risk < 20 && string.IsNullOrEmpty(threat)) return;

            if (!string.IsNullOrEmpty(cc))
            {
                if (!countryHeat.TryGetValue(cc, out var ch))
                    ch = (0, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                ch.UniqueIps.Add(ip);
                countryHeat[cc] = (ch.Hits + 1, Math.Max(ch.MaxRisk, risk), ch.UniqueIps);
            }
            var loc = string.IsNullOrEmpty(cityReg) ? cc : $"{cityReg}, {cc}";
            var tip = $"{loc}\nASN: {EmptyDash(asn)}\nThreat/Proxy: {(string.IsNullOrEmpty(threat) ? "Clean" : threat)}\nRisk: {risk}/100 ({riskLabel})";
            if (pins.TryGetValue(ip, out var ex))
                pins[ip] = (ex.Lat, ex.Lon, ex.Hits + 1, Math.Max(ex.MaxRisk, risk), risk > ex.MaxRisk ? riskLabel : ex.RiskLabel, ip, cc, cityReg, $"{tip}\nHits: {ex.Hits + 1}");
            else
                pins[ip] = (lat.Value, lon.Value, 1, risk, riskLabel, ip, cc, cityReg, tip);
        }

        foreach (var e in _core.State.QueryNetworkEvents(out _, publicOnly: true, take: 1500))
            Accumulate(e.DestIp, e.GeoLat, e.GeoLon, e.CountryCode, e.CityRegion, e.AsnInfo, e.ProxyThreat, e.IpRiskScore, e.IpRiskLabel);
        foreach (var s in _cachedSockets)
            if (s.RiskLabel != "PRIVATE")
                Accumulate(s.RemoteIp, s.Lat, s.Lon, s.CountryCode, s.CityRegion, s.AsnInfo, s.ProxyThreat, s.RiskScore, s.RiskLabel);

        // 4. Cached Natural Earth vector geometry + Two-layer cartographic shelf shadow & landmass
        var mapKey = (Math.Round(w), Math.Round(h), _core.TrackingDb.WorldShapes.Count);
        if (_cachedMapKey != mapKey || _cachedProjectedShapes.Count == 0)
        {
            _cachedMapKey = mapKey;
            var list = new List<(string Name, string IsoA2, StreamGeometry Geo)>(_core.TrackingDb.WorldShapes.Count);
            foreach (var shape in _core.TrackingDb.WorldShapes)
            {
                var geo = new StreamGeometry();
                using (var ctx = geo.Open())
                {
                    foreach (var ring in shape.Rings)
                    {
                        ctx.BeginFigure(Project(ring[0].Lon, ring[0].Lat), isFilled: true, isClosed: true);
                        for (int i = 1; i < ring.Length; i++)
                            ctx.LineTo(Project(ring[i].Lon, ring[i].Lat), isStroked: true, isSmoothJoin: false);
                    }
                }
                geo.Freeze();
                list.Add((shape.Name, shape.IsoA2, geo));
            }
            _cachedProjectedShapes = list;
        }

        // Layer 4a: Subtle coastal shelf / drop shadow for realistic continent relief
        var shelfFill = new SolidColorBrush(light ? Color.FromArgb(42, 30, 58, 95) : Color.FromArgb(110, 0, 4, 12));
        var shelfOffset = new TranslateTransform(1.2, 1.8);
        foreach (var shape in _cachedProjectedShapes)
        {
            _mapCanvas.Children.Add(new System.Windows.Shapes.Path
            {
                Data = shape.Geo, Fill = shelfFill, RenderTransform = shelfOffset, IsHitTestVisible = false
            });
        }

        // Layer 4b: Crisp landmass polygons with risk choropleth
        var baseFill = new SolidColorBrush(light ? Color.FromRgb(237, 243, 248) : Color.FromRgb(26, 47, 74));
        var baseStroke = new SolidColorBrush(light ? Color.FromArgb(170, 122, 148, 174) : Color.FromArgb(155, 65, 102, 148));
        foreach (var shape in _cachedProjectedShapes)
        {
            Brush fill = baseFill;
            Brush stroke = baseStroke;
            string tipBody = "";
            if (!string.IsNullOrEmpty(shape.IsoA2) && countryHeat.TryGetValue(shape.IsoA2, out var heat))
            {
                var alpha = (byte)Math.Clamp(120 + heat.Hits * 8, 125, 205);
                if (heat.MaxRisk >= 70)
                {
                    fill = new SolidColorBrush(Color.FromArgb(alpha, 225, 29, 72));
                    stroke = new SolidColorBrush(Color.FromArgb(220, 251, 113, 133));
                }
                else if (heat.MaxRisk >= 45)
                {
                    fill = new SolidColorBrush(Color.FromArgb(alpha, 234, 88, 12));
                    stroke = new SolidColorBrush(Color.FromArgb(215, 253, 186, 116));
                }
                else if (heat.MaxRisk >= 20)
                {
                    fill = new SolidColorBrush(Color.FromArgb(alpha, 217, 119, 6));
                    stroke = new SolidColorBrush(Color.FromArgb(210, 252, 211, 77));
                }
                else
                {
                    fill = new SolidColorBrush(light ? Color.FromArgb((byte)Math.Min(190, (int)alpha), 14, 165, 233) : Color.FromArgb((byte)Math.Min(180, (int)alpha), 14, 135, 198));
                    stroke = new SolidColorBrush(Color.FromArgb(210, 56, 189, 248));
                }
                tipBody = $"Active Hits: {heat.Hits:N0} · Unique IPs: {heat.UniqueIps.Count:N0} · Max Risk: {heat.MaxRisk}/100";
            }

            _mapCanvas.Children.Add(new System.Windows.Shapes.Path
            {
                Data = shape.Geo, Fill = fill, Stroke = stroke, StrokeThickness = 0.65,
                ToolTip = CountryFlagUi.BuildRichToolTip(shape.IsoA2, $"{shape.Name} ({shape.IsoA2})", tipBody)
            });
        }

        if (_core.TrackingDb.WorldShapes.Count == 0)
        {
            var msg = new TextBlock { Text = _core.TrackingDb.IsLoaded ? "Natural Earth shapefile missing under Tracking DB\\ne_110m_admin_0_countries\\" : "Loading offline vector world map…", Foreground = ThemeManager.Brush("TextMuted"), FontSize = 12 };
            Canvas.SetLeft(msg, 24); Canvas.SetTop(msg, h / 2 - 8);
            _mapCanvas.Children.Add(msg);
        }

        // Approximate local anchor derived strictly from OS timezone (zero external lookup)
        var tzHrs = TimeZoneInfo.Local.BaseUtcOffset.TotalHours;
        var homePt = Project(Math.Clamp(tzHrs * 15.0, -165, 165), tzHrs is >= 4.5 and <= 9.5 ? 23.0 : (tzHrs <= -4 ? 38.0 : 48.0));

        // Sort pins: newest live IP first (within last 6s), then highest risk, then highest hits
        bool freshLive = !string.IsNullOrEmpty(_latestLiveIp) && (Environment.TickCount64 - _latestLivePulseTick) < 6000;
        var orderedPins = pins.Values
            .OrderByDescending(p => freshLive && p.Ip.Equals(_latestLiveIp, StringComparison.OrdinalIgnoreCase) ? 1 : 0)
            .ThenByDescending(p => p.MaxRisk)
            .ThenByDescending(p => p.Hits)
            .Take(120)
            .ToList();

        // 5. Luminous curved arcs + continuous animated dash flow
        for (int i = 0; i < orderedPins.Count; i++)
        {
            var pin = orderedPins[i];
            var pt = Project(pin.Lon, pin.Lat);
            var col = pin.MaxRisk >= 70 ? Color.FromRgb(244, 63, 94)
                    : pin.MaxRisk >= 45 ? Color.FromRgb(251, 146, 60)
                    : pin.MaxRisk >= 20 ? Color.FromRgb(245, 158, 11)
                    : Color.FromRgb(34, 211, 238);

            var dx = Math.Abs(homePt.X - pt.X);
            var mid = new Point((homePt.X + pt.X) / 2.0, Math.Max(12, Math.Min(homePt.Y, pt.Y) - Math.Min(78, dx * 0.22 + 16)));
            var arcGeo = new PathGeometry([new PathFigure(pt, [new QuadraticBezierSegment(mid, homePt, true)], false)]);
            arcGeo.Freeze();

            // Soft under-glow rail
            _mapCanvas.Children.Add(new System.Windows.Shapes.Path
            {
                Data = arcGeo,
                Stroke = new SolidColorBrush(Color.FromArgb(pin.MaxRisk >= 45 ? (byte)64 : (byte)42, col.R, col.G, col.B)),
                StrokeThickness = pin.MaxRisk >= 45 ? 2.8 : 1.7,
                IsHitTestVisible = false
            });

            // Crisp animated flow line (capped at top 24 arcs for smooth 60fps CPU budget)
            var mainArc = new System.Windows.Shapes.Path
            {
                Data = arcGeo,
                Stroke = new SolidColorBrush(Color.FromArgb(pin.MaxRisk >= 45 ? (byte)225 : (byte)165, col.R, col.G, col.B)),
                StrokeThickness = pin.MaxRisk >= 45 ? 1.55 : 1.05,
                IsHitTestVisible = false
            };
            if (animate && i < 24)
            {
                mainArc.StrokeDashArray = new DoubleCollection([5, 5]);
                var durSec = pin.MaxRisk >= 70 ? 1.35 : pin.MaxRisk >= 45 ? 2.1 : 3.2;
                var flowAnim = new DoubleAnimation(0, -10, TimeSpan.FromSeconds(durSec)) { RepeatBehavior = RepeatBehavior.Forever };
                mainArc.BeginAnimation(Shape.StrokeDashOffsetProperty, flowAnim);
            }
            _mapCanvas.Children.Add(mainArc);
        }

        // 6. Pulsing radar rings + crisp pin dots
        var placedCallouts = new List<Rect>();
        void AddRadarWave(Point center, Color col, double baseR, double maxScale, double periodSec, bool repeat = true)
        {
            var ring = new Ellipse
            {
                Width = baseR * 2,
                Height = baseR * 2,
                Stroke = new SolidColorBrush(col),
                StrokeThickness = repeat ? 1.4 : 2.1,
                RenderTransformOrigin = new Point(0.5, 0.5),
                IsHitTestVisible = false
            };
            var sc = new ScaleTransform(1, 1);
            ring.RenderTransform = sc;
            Canvas.SetLeft(ring, center.X - baseR);
            Canvas.SetTop(ring, center.Y - baseR);
            _mapCanvas.Children.Add(ring);

            var sAnim = new DoubleAnimation(0.9, maxScale, TimeSpan.FromSeconds(periodSec))
            {
                RepeatBehavior = repeat ? RepeatBehavior.Forever : new RepeatBehavior(1),
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            var oAnim = new DoubleAnimation(repeat ? 0.80 : 0.95, 0.0, TimeSpan.FromSeconds(periodSec))
            {
                RepeatBehavior = repeat ? RepeatBehavior.Forever : new RepeatBehavior(1)
            };
            sc.BeginAnimation(ScaleTransform.ScaleXProperty, sAnim);
            sc.BeginAnimation(ScaleTransform.ScaleYProperty, sAnim);
            ring.BeginAnimation(OpacityProperty, oAnim);
        }

        for (int i = 0; i < orderedPins.Count; i++)
        {
            var pin = orderedPins[i];
            var pt = Project(pin.Lon, pin.Lat);
            var col = pin.MaxRisk >= 70 ? Color.FromRgb(244, 63, 94)
                    : pin.MaxRisk >= 45 ? Color.FromRgb(251, 146, 60)
                    : pin.MaxRisk >= 20 ? Color.FromRgb(245, 158, 11)
                    : Color.FromRgb(34, 211, 238);

            double r = Math.Clamp(4.0 + Math.Log2(pin.Hits + 1) * 1.15, 4.5, 9.0);
            if (animate && ((i < 6 && pin.MaxRisk >= 45) || (freshLive && pin.Ip.Equals(_latestLiveIp, StringComparison.OrdinalIgnoreCase))))
                AddRadarWave(pt, col, r, pin.MaxRisk >= 70 ? 4.2 : 3.2, pin.MaxRisk >= 70 ? 1.5 : 2.3, repeat: true);

            if (freshLive && pin.Ip.Equals(_latestLiveIp, StringComparison.OrdinalIgnoreCase))
                AddRadarWave(pt, Color.FromRgb(255, 255, 255), r + 1, 5.2, 0.9, repeat: false);

            var halo = new Ellipse { Width = r * 2.4, Height = r * 2.4, Fill = new SolidColorBrush(Color.FromArgb(65, col.R, col.G, col.B)), IsHitTestVisible = false };
            Canvas.SetLeft(halo, pt.X - r * 1.2); Canvas.SetTop(halo, pt.Y - r * 1.2);
            _mapCanvas.Children.Add(halo);

            var dot = new Ellipse
            {
                Width = r * 1.4, Height = r * 1.4, Fill = new SolidColorBrush(col), Stroke = Brushes.White, StrokeThickness = 1.0,
                Cursor = Cursors.Hand,
                ToolTip = CountryFlagUi.BuildRichToolTip(pin.Cc, $"{pin.Ip} · {pin.RiskLabel}", pin.Tip)
            };
            var ipCopy = pin.Ip;
            dot.MouseLeftButtonUp += (_, _) => ShowPinDossier(ipCopy);
            Canvas.SetLeft(dot, pt.X - r * 0.7); Canvas.SetTop(dot, pt.Y - r * 0.7);
            _mapCanvas.Children.Add(dot);
        }

        // 7. Local Host emerald beacon + radar wave
        if (animate)
            AddRadarWave(homePt, Color.FromRgb(52, 211, 153), 6, 3.8, 2.6, repeat: true);

        var homeDot = new Ellipse
        {
            Width = 11, Height = 11,
            Fill = new SolidColorBrush(Color.FromRgb(52, 211, 153)),
            Stroke = Brushes.White, StrokeThickness = 1.5,
            ToolTip = $"LOCAL HOST ({Environment.MachineName})\nTimezone: {TimeZoneInfo.Local.DisplayName}"
        };
        Canvas.SetLeft(homeDot, homePt.X - 5.5); Canvas.SetTop(homeDot, homePt.Y - 5.5);
        _mapCanvas.Children.Add(homeDot);

        // 8. Visible IPs & HD auto-cropped Country Flag callout pills right on the map (anti-overlap placement!)
        var pillBg = light ? Color.FromArgb(236, 255, 255, 255) : Color.FromArgb(228, 10, 20, 38);
        var pillFg = new SolidColorBrush(light ? Color.FromRgb(15, 23, 42) : Color.FromRgb(236, 244, 255));
        var pillSubFg = new SolidColorBrush(light ? Color.FromRgb(71, 85, 105) : Color.FromRgb(148, 179, 214));

        if (showLabels)
        {
            // Reserve local host pill first so remote IPs never cover it
            var hostText = Environment.MachineName.Length > 12 ? Environment.MachineName[..12] : Environment.MachineName;
            double hostW = Math.Max(82, hostText.Length * 6.5 + 34);
            var hostRect = new Rect(Math.Clamp(homePt.X + 10, 6, w - hostW - 6), Math.Clamp(homePt.Y - 11, 16, h - 42), hostW, 21);
            placedCallouts.Add(hostRect);
            var hostPill = new Border
            {
                Background = new SolidColorBrush(pillBg),
                BorderBrush = new SolidColorBrush(Color.FromRgb(52, 211, 153)),
                BorderThickness = new Thickness(1.0),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6, 2, 6, 2),
                IsHitTestVisible = false,
                Child = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Children =
                    {
                        new Ellipse { Width = 6, Height = 6, Fill = new SolidColorBrush(Color.FromRgb(52, 211, 153)), Margin = new Thickness(0, 0, 5, 0), VerticalAlignment = VerticalAlignment.Center },
                        new TextBlock { Text = hostText, FontSize = 9.5, FontWeight = FontWeights.Bold, FontFamily = mono, Foreground = pillFg, VerticalAlignment = VerticalAlignment.Center }
                    }
                }
            };
            Canvas.SetLeft(hostPill, hostRect.X); Canvas.SetTop(hostPill, hostRect.Y);
            _mapCanvas.Children.Add(hostPill);

            // Greedy 8-direction collision-avoiding placement for top IP + HD Flag callouts (more room in Full Screen!)
            int maxCallouts = _isMapFullScreen ? 26 : 14;
            foreach (var pin in orderedPins.Take(maxCallouts))
            {
                var pt = Project(pin.Lon, pin.Lat);
                var col = pin.MaxRisk >= 70 ? Color.FromRgb(244, 63, 94)
                        : pin.MaxRisk >= 45 ? Color.FromRgb(251, 146, 60)
                        : pin.MaxRisk >= 20 ? Color.FromRgb(245, 158, 11)
                        : Color.FromRgb(34, 211, 238);

                var hitSuffix = pin.Hits > 1 ? $" ×{pin.Hits}" : "";
                var shortIp = pin.Ip.Length > 18 ? pin.Ip[..16] + "…" : pin.Ip;
                double pw = (string.IsNullOrEmpty(pin.Cc) ? 16 : 36) + (shortIp.Length + hitSuffix.Length) * 5.9;
                double ph = 21;

                (double ox, double oy)[] candidates =
                [
                    (12, -ph / 2), (-pw - 12, -ph / 2),
                    (10, -ph - 10), (-pw - 10, -ph - 10),
                    (10, 10), (-pw - 10, 10),
                    (-pw / 2, -ph - 13), (-pw / 2, 13),
                    (24, -ph - 26), (-pw - 24, 22),
                    (16, 26), (-pw - 16, -ph - 26)
                ];

                Rect chosen = Rect.Empty;
                foreach (var (ox, oy) in candidates)
                {
                    var rx = Math.Clamp(pt.X + ox, 6, Math.Max(6, w - pw - 6));
                    var ry = Math.Clamp(pt.Y + oy, 18, Math.Max(18, h - ph - 38));
                    var cand = new Rect(rx, ry, pw, ph);
                    var inflated = new Rect(cand.X - 3, cand.Y - 3, cand.Width + 6, cand.Height + 6);
                    if (!placedCallouts.Any(r => r.IntersectsWith(inflated)))
                    {
                        chosen = cand;
                        break;
                    }
                }
                if (chosen.IsEmpty) continue;
                placedCallouts.Add(chosen);

                // Crisp thin leader line from dot to callout pill
                double lx = pt.X < chosen.X ? chosen.X : (pt.X > chosen.Right ? chosen.Right : chosen.X + chosen.Width / 2);
                double ly = chosen.Y + chosen.Height / 2;
                _mapCanvas.Children.Add(new Line
                {
                    X1 = pt.X, Y1 = pt.Y, X2 = lx, Y2 = ly,
                    Stroke = new SolidColorBrush(Color.FromArgb(165, col.R, col.G, col.B)),
                    StrokeThickness = 0.85,
                    IsHitTestVisible = false
                });

                var inner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                var flagEl = CountryFlagUi.BuildFlagElement(pin.Cc, 16, 10.5, new Thickness(0, 0, 5, 0));
                if (flagEl is not null) inner.Children.Add(flagEl);
                inner.Children.Add(new TextBlock { Text = shortIp, FontSize = 9.6, FontWeight = FontWeights.SemiBold, FontFamily = mono, Foreground = pillFg, VerticalAlignment = VerticalAlignment.Center });
                if (pin.Hits > 1)
                    inner.Children.Add(new TextBlock { Text = hitSuffix, FontSize = 9.0, FontFamily = mono, Foreground = pillSubFg, VerticalAlignment = VerticalAlignment.Center });

                var pill = new Border
                {
                    Background = new SolidColorBrush(pillBg),
                    BorderBrush = new SolidColorBrush(Color.FromArgb(200, col.R, col.G, col.B)),
                    BorderThickness = new Thickness(0.9),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(5, 2, 6, 2),
                    Cursor = Cursors.Hand,
                    ToolTip = CountryFlagUi.BuildRichToolTip(pin.Cc, $"{pin.Ip} · {pin.RiskLabel}", pin.Tip),
                    Effect = new DropShadowEffect { Color = Colors.Black, BlurRadius = 6, ShadowDepth = 1, Opacity = light ? 0.14 : 0.42 },
                    Child = inner
                };
                var ipCopy = pin.Ip;
                pill.MouseLeftButtonUp += (_, _) => ShowPinDossier(ipCopy);
                Canvas.SetLeft(pill, chosen.X); Canvas.SetTop(pill, chosen.Y);
                _mapCanvas.Children.Add(pill);
            }
        }

        // 9. Update bottom-left live telemetry HUD
        var modeTxt = _liveEnabled ? "LIVE" : "PAUSED";
        var riskTxt = orderedPins.Count(p => p.MaxRisk >= 45);
        _mapHudText.Text = $"{modeTxt} · {pins.Count:N0} active IP(s) · {countryHeat.Count:N0} country(ies) · {riskTxt} threat(s) · Updated {DateTime.Now:HH:mm:ss}";
    }

    private void ExportNetwork(string format)
    {
        var items = _core.State.QueryNetworkEvents(out _, take: 0);
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
        var sfd = new SaveFileDialog
        {
            FileName = $"wlmm-network-geo-{stamp}.{format}",
            Filter = $"{format.ToUpperInvariant()} (*.{format})|*.{format}"
        };
        if (sfd.ShowDialog() != true) return;
        if (format == "csv")
        {
            var sb = new StringBuilder();
            sb.AppendLine("TimestampUtc,RiskLabel,RiskScore,CountryCode,CityRegion,RemoteIp,Port,Protocol,AsnInfo,ProxyThreat,SourceName,Message");
            static string Esc(string s) => "\"" + (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' ? "'" + s : s).Replace("\"", "\"\"") + "\"";
            foreach (var e in items)
                sb.AppendLine(string.Join(",", Esc(e.TimestampUtc.ToString("o")), Esc(e.IpRiskLabel), e.IpRiskScore, Esc(e.CountryCode), Esc(e.CityRegion), Esc(e.DestIp), e.Port?.ToString() ?? "", Esc(e.Protocol), Esc(e.AsnInfo), Esc(e.ProxyThreat), Esc(e.SourceName), Esc(e.Message)));
            File.WriteAllText(sfd.FileName, sb.ToString(), Encoding.UTF8);
        }
        else
        {
            File.WriteAllText(sfd.FileName, JsonSerializer.Serialize(items, new JsonSerializerOptions(WlmState.JsonOptions) { WriteIndented = true }), Encoding.UTF8);
        }
        _core.Audit.Record("EXPORT_NETWORK_GEO", sfd.FileName, "Success", $"Format={format}, Count={items.Count}");
        MessageBox.Show(_owner, $"Saved {items.Count:N0} geo-tracked network record(s) to:\n{sfd.FileName}", "Geo Export Complete");
    }

    private static (string Ip, int? Port) SplitHostPort(string ep)
    {
        if (string.IsNullOrWhiteSpace(ep) || ep is "*:*" or "-" or "0.0.0.0:0" or "[::]:0") return ("", null);
        if (ep.StartsWith('['))
        {
            var rb = ep.IndexOf(']');
            if (rb > 1)
            {
                var ip = ep[1..rb];
                int? p = rb + 2 < ep.Length && int.TryParse(ep[(rb + 2)..], out var pv) ? pv : null;
                return (ip, p);
            }
        }
        var colon = ep.LastIndexOf(':');
        if (colon > 0)
        {
            var ip = ep[..colon];
            int? p = int.TryParse(ep[(colon + 1)..], out var pv) ? pv : null;
            return (ip, p);
        }
        return (ep, null);
    }

    private static string EmptyDash(string s) => string.IsNullOrWhiteSpace(s) ? "—" : s;
}
