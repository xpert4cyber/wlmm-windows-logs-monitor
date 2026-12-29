using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Win32;
using Wlm.Backend;
using Wlm.Controls;

namespace Wlm.Views;

// ─── 2. LIVE EVENTS EXPLORER ─────────────────────────────────────────────────────────────────
public sealed class LiveEventsView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly TextBox _txtSearch, _txtEvId;
    private readonly ComboBox _cmbSev, _cmbKind;
    private readonly CheckBox _chkBm, _chkThreats;
    private readonly TextBlock _summary;
    private readonly DataGrid _dg;
    private readonly Button _btnLive;
    private bool _liveEnabled = true;
    private long _lastTopSeq = -1;
    private int _lastTotal = -1;
    private bool _loadAll;

    public LiveEventsView(WlmCore core, Window owner)
    {
        _core = core; _owner = owner;
        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var cardTop = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 12) };
        var sp = new StackPanel();
        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var titleSp = new StackPanel();
        var leHdr = new TextBlock { Text = "Live Unified Events Explorer", FontSize = 15, FontWeight = FontWeights.Bold };
        leHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _summary = new TextBlock { FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
        _summary.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        titleSp.Children.Add(leHdr);
        titleSp.Children.Add(_summary);
        hdr.Children.Add(titleSp);

        var expBar = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        _btnLive = new Button { Content = "● LIVE", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(10, 5, 10, 5), FontSize = 12, ToolTip = "Toggle continuous live stream updates" };
        _btnLive.Click += (_, _) =>
        {
            _liveEnabled = !_liveEnabled;
            _btnLive.Content = _liveEnabled ? "● LIVE" : "❚❚ PAUSED";
            if (_liveEnabled) RefreshLive(force: true);
        };
        expBar.Children.Add(_btnLive);
        var btnAll = new Button { Content = "Load All", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(10, 5, 10, 5), FontSize = 12, ToolTip = "Display all matched events instead of latest 2,000" };
        btnAll.Click += (_, _) => { _loadAll = true; RefreshLive(force: true); };
        expBar.Children.Add(btnAll);
        void AddExp(string lbl, string fmt)
        {
            var b = new Button { Content = lbl, Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(10, 5, 10, 5), FontSize = 12 };
            b.Click += (_, _) => ExportWithDialog(_owner, _core, fmt);
            expBar.Children.Add(b);
        }
        AddExp("Save CSV…", "csv");
        AddExp("Save JSON…", "json");
        AddExp("Save JSONL…", "jsonl");
        AddExp("View HTML Report", "html_view");
        var clr = new Button { Content = "Clear Buffer", Style = (Style)Application.Current.FindResource("DangerButton"), Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(10, 5, 10, 5), FontSize = 12 };
        clr.Click += (_, _) => { _core.State.ClearBufferedEvents(); _loadAll = false; RefreshLive(force: true); };
        expBar.Children.Add(clr);
        DockPanel.SetDock(expBar, Dock.Right);
        hdr.Children.Insert(0, expBar);
        sp.Children.Add(hdr);

        var bar = new Grid();
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(95) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(135) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _txtSearch = new TextBox { Margin = new Thickness(0, 0, 8, 0), ToolTip = "Search message, command line, user, IP, path" };
        _txtSearch.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Enter) Refresh(); };
        _txtEvId = new TextBox { Margin = new Thickness(0, 0, 8, 0), ToolTip = "Event ID" };
        _txtEvId.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Enter) Refresh(); };
        _cmbSev = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        foreach (var s in new[] { "All", "Critical", "Error", "Warning", "Information", "Verbose", "AuditFailure", "AuditSuccess" }) _cmbSev.Items.Add(s);
        _cmbSev.SelectedIndex = 0;
        _cmbKind = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        foreach (var k in new[] { "All", "EventChannel", "FileArtifact", "SystemFile", "Transcript" }) _cmbKind.Items.Add(k);
        _cmbKind.SelectedIndex = 0;
        var rhs = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _chkBm = new CheckBox { Content = "Bookmarked", Margin = new Thickness(0, 0, 8, 0) };
        _chkThreats = new CheckBox { Content = "Threats Only", Margin = new Thickness(0, 0, 8, 0) };
        _chkThreats.SetResourceReference(Control.ForegroundProperty, "TextDanger");
        var go = new Button { Content = "Filter", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5) };
        go.Click += (_, _) => Refresh();
        rhs.Children.Add(_chkBm); rhs.Children.Add(_chkThreats); rhs.Children.Add(go);

        Grid.SetColumn(_txtSearch, 0); Grid.SetColumn(_txtEvId, 1); Grid.SetColumn(_cmbSev, 2); Grid.SetColumn(_cmbKind, 3); Grid.SetColumn(rhs, 4);
        bar.Children.Add(_txtSearch); bar.Children.Add(_txtEvId); bar.Children.Add(_cmbSev); bar.Children.Add(_cmbKind); bar.Children.Add(rhs);
        sp.Children.Add(bar);
        cardTop.Child = sp;
        Grid.SetRow(cardTop, 0);

        var gridCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var dg = new DataGrid { IsReadOnly = true };
        _dg = dg;
        dg.Columns.Add(new DataGridTextColumn { Header = "DATE / TIME", Binding = new Binding("TimestampUtc") { Converter = LocalDateTimeConverter.Full }, Width = 148 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 92 });
        dg.Columns.Add(new DataGridTextColumn { Header = "ID", Binding = new Binding("EventId"), Width = 62 });
        dg.Columns.Add(new DataGridTextColumn { Header = "KIND", Binding = new Binding("SourceKind"), Width = 106 });
        dg.Columns.Add(new DataGridTextColumn { Header = "CATEGORY", Binding = new Binding("Category"), Width = 122 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 155 });
        dg.Columns.Add(CountryFlagUi.BuildFlagColumn("GEO / IP", "CountryCode", "GeoSummary", 195));
        dg.Columns.Add(new DataGridTextColumn { Header = "MITRE", Binding = new Binding("MitreId"), Width = 92 });
        dg.Columns.Add(new DataGridTextColumn { Header = "MESSAGE", Binding = new Binding("Message"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) => { if (dg.SelectedItem is UnifiedLogEvent ev) AppDialogs.ShowEventInspector(_owner, _core, ev); };
        gridCard.Child = dg;
        Grid.SetRow(gridCard, 1);

        root.Children.Add(cardTop);
        root.Children.Add(gridCard);
        Content = root;
        Loaded += (_, _) => RefreshLive(force: true);
    }

    public void Refresh() => RefreshLive(force: true);

    public void RefreshLive(bool force = false)
    {
        if (!_liveEnabled && !force) return;
        int? eid = int.TryParse(_txtEvId.Text.Trim(), out var v) ? v : null;
        int cap = _loadAll ? 0 : 2000;
        var items = _core.State.QueryEvents(out var total,
            search: _txtSearch.Text,
            severity: _cmbSev.SelectedItem?.ToString(),
            sourceKind: _cmbKind.SelectedItem?.ToString(),
            eventId: eid,
            bookmarkedOnly: _chkBm.IsChecked == true,
            threatsOnly: _chkThreats.IsChecked == true,
            take: cap);

        var topSeq = items.Count > 0 ? items[0].Seq : -1;
        if (!force && topSeq == _lastTopSeq && total == _lastTotal) return;
        _lastTopSeq = topSeq;
        _lastTotal = total;

        _dg.ItemsSource = items;
        var modeLabel = _liveEnabled ? "LIVE AUTO-UPDATE" : "PAUSED";
        _summary.Text = $"{modeLabel} · {total:N0} event(s) matched (showing {items.Count:N0}{(cap > 0 && total > cap ? " newest — click Load All for full buffer" : "")}) · Updated {DateTime.Now:HH:mm:ss} · Double-click row for XML/GeoIP inspector";
    }

    public static void ExportWithDialog(Window owner, WlmCore core, string format)
    {
        if (format == "html_view")
        {
            var (fp, fn, _, sha) = core.Retention.ExportEvents("html");
            AppDialogs.ShowTextViewer(owner, $"SOC Report Saved — {fn}", $"SHA-256: {sha} | Path: {fp}", File.ReadAllText(fp));
            return;
        }
        var (fullPath, fileName, _, hash) = core.Retention.ExportEvents(format);
        var sfd = new SaveFileDialog
        {
            FileName = fileName,
            Filter = $"{format.ToUpperInvariant()} (*.{format})|*.{format}|All Files (*.*)|*.*"
        };
        if (sfd.ShowDialog() == true)
        {
            File.Copy(fullPath, sfd.FileName, overwrite: true);
            MessageBox.Show(owner, $"Saved directly to:\n{sfd.FileName}\n\nSHA-256: {hash}", "WLMM Export Complete");
        }
    }
}

// ─── 3. THIRD-PARTY ARTIFACTS ────────────────────────────────────────────────────────────────
public sealed class ArtifactsView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly TextBox _txtPath;
    private readonly DataGrid _dg;
    private readonly StackPanel _barsCat, _barsFmt;
    private List<DiscoveredLogSource> _rows = [];
    private string _lastCatalogFp = "";

    public ArtifactsView(WlmCore core, Window owner)
    {
        _core = core; _owner = owner;
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var addCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var addSp = new StackPanel();
        var addHdr = new TextBlock { Text = "Add Custom Third-Party Log File to Monitor", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        addHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        addSp.Children.Add(addHdr);
        var row = new DockPanel();
        var addBtn = new Button { Content = "Add Watch Path", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(8, 0, 0, 0) };
        var brBtn = new Button { Content = "Browse…", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0) };
        _txtPath = new TextBox { FontFamily = new FontFamily("Cascadia Mono, Consolas") };
        brBtn.Click += (_, _) =>
        {
            var ofd = new OpenFileDialog { Filter = "Log Files (*.log;*.txt;*.jsonl;*.ndjson;*.csv;*.evtx)|*.log;*.txt;*.jsonl;*.ndjson;*.csv;*.evtx|All Files (*.*)|*.*" };
            if (ofd.ShowDialog() == true) _txtPath.Text = ofd.FileName;
        };
        addBtn.Click += (_, _) =>
        {
            var p = _txtPath.Text.Trim();
            if (!File.Exists(p)) { MessageBox.Show(_owner, "Select an existing log file.", "Watch Path"); return; }
            var fi = new FileInfo(p);
            var sysRoot = DriveDeepScanner.GetWindowsSystemDriveRoot();
            if (!DriveDeepScanner.IsPathOnDrive(fi.FullName, sysRoot))
            {
                MessageBox.Show(_owner, $"WLMM scans and monitors only the Windows OS drive ({sysRoot}). Select a log file on {sysRoot}.", "Watch Path");
                return;
            }
            if (!_core.State.Settings.CustomWatchPaths.Contains(fi.FullName, StringComparer.OrdinalIgnoreCase))
            {
                _core.State.Settings.CustomWatchPaths.Add(fi.FullName);
                _core.State.SaveSettings(_core.State.Settings);
            }
            _core.State.UpsertSource(new DiscoveredLogSource
            {
                Id = DriveDeepScanner.MakeId("file", fi.FullName), Name = fi.Name, PathOrChannel = fi.FullName,
                Kind = LogSourceKind.ThirdPartyFileLog, Category = "Custom Watch", Vendor = "User Watch",
                Format = LogParsers.DetectFormat(fi.FullName, null), Drive = Path.GetPathRoot(fi.FullName) ?? "",
                SizeBytes = fi.Length, OsEnabled = true, MonitorEnabled = true, Accessible = true,
                StatusNote = "Custom Watch", LastModifiedUtc = new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero)
            });
            _core.ReloadLiveWatchersIfMonitoring();
            _core.Audit.Record("ADD_WATCH_PATH", fi.FullName, "Success");
            _txtPath.Clear();
            Refresh();
        };
        DockPanel.SetDock(addBtn, Dock.Right); DockPanel.SetDock(brBtn, Dock.Right);
        row.Children.Add(addBtn); row.Children.Add(brBtn); row.Children.Add(_txtPath);
        addSp.Children.Add(row); addCard.Child = addSp;
        main.Children.Add(addCard);

        var charts = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        charts.ColumnDefinitions.Add(new ColumnDefinition()); charts.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) }); charts.ColumnDefinitions.Add(new ColumnDefinition());
        var c1 = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; _barsCat = new StackPanel(); c1.Child = _barsCat; Grid.SetColumn(c1, 0);
        var c2 = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; _barsFmt = new StackPanel(); c2.Child = _barsFmt; Grid.SetColumn(c2, 2);
        charts.Children.Add(c1); charts.Children.Add(c2);
        main.Children.Add(charts);

        var tblCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var dg = new DataGrid { ItemsSource = _rows, Height = 400, IsReadOnly = true };
        _dg = dg;
        dg.Columns.Add(new DataGridTextColumn { Header = "NAME", Binding = new Binding("Name"), Width = 190 });
        dg.Columns.Add(new DataGridTextColumn { Header = "VENDOR", Binding = new Binding("Vendor"), Width = 130 });
        dg.Columns.Add(new DataGridTextColumn { Header = "CATEGORY", Binding = new Binding("Category"), Width = 140 });
        dg.Columns.Add(new DataGridTextColumn { Header = "FORMAT", Binding = new Binding("Format"), Width = 100 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SIZE", Binding = new Binding("SizeBytes") { Converter = HumanBytesConverter.Instance }, Width = 96 });
        dg.Columns.Add(new DataGridTextColumn { Header = "PATH (double-click to tail)", Binding = new Binding("PathOrChannel"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is DiscoveredLogSource f)
                AppDialogs.ShowTextViewer(_owner, $"Live Tail — {f.Name}", f.PathOrChannel, string.Join(Environment.NewLine, FileLogMonitor.ReadPreviewLines(f.PathOrChannel, 200)));
        };
        tblCard.Child = dg;
        main.Children.Add(tblCard);
        scroll.Content = main;
        Content = scroll;
        Loaded += (_, _) => Refresh();
    }

    public void Refresh()
    {
        var files = _core.State.GetSources().Where(s => s.Kind != LogSourceKind.WindowsEventChannel).ToList();
        _lastCatalogFp = $"{files.Count}|{files.Sum(f => f.SizeBytes)}|{ThemeManager.IsLight}";
        _rows = files;
        _dg.ItemsSource = _rows;
        _barsCat.Children.Clear();
        var catHdr = new TextBlock { Text = "Artifacts by Category", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        catHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _barsCat.Children.Add(catHdr);
        _barsCat.Children.Add(LiveCharts.BuildBars(files.GroupBy(f => f.Category).OrderByDescending(g => g.Count()).Take(8).Select(g => (g.Key, (double)g.Count(), g.Count().ToString())).ToList(), Color.FromRgb(16, 185, 129), Color.FromRgb(45, 212, 191)));

        _barsFmt.Children.Clear();
        var fmtHdr = new TextBlock { Text = "Detected Log Formats", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        fmtHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _barsFmt.Children.Add(fmtHdr);
        _barsFmt.Children.Add(LiveCharts.BuildBars(files.GroupBy(f => f.Format).OrderByDescending(g => g.Count()).Take(8).Select(g => (g.Key, (double)g.Count(), g.Count().ToString())).ToList(), Color.FromRgb(34, 211, 238), Color.FromRgb(59, 130, 246)));
    }

    public void RefreshIfChanged()
    {
        var files = _core.State.GetSources().Where(s => s.Kind != LogSourceKind.WindowsEventChannel).ToList();
        var fp = $"{files.Count}|{files.Sum(f => f.SizeBytes)}|{ThemeManager.IsLight}";
        if (fp == _lastCatalogFp) return;
        Refresh();
    }
}

// ─── 4. THREAT DETECTION ─────────────────────────────────────────────────────────────────────
public sealed class ThreatsView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window? _owner;
    private readonly ObservableCollection<ThreatAlert> _alerts = [];
    private readonly ObservableCollection<ThreatRuleDefinition> _rules = [];
    private readonly TextBlock _rHdr;
    private readonly TextBox _txtRuleSearch;
    private readonly ComboBox _cmbTactic, _cmbSev;
    private string _lastAlertFp = "";
    private readonly HashSet<ComboBox> _openDropdowns = [];
    private bool _pendingAlertRefresh;

    public ThreatsView(WlmCore core, Window? owner = null)
    {
        _core = core;
        _owner = owner;
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var alCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var alSp = new StackPanel();
        var alHdr = new TextBlock { Text = "Triggered SOC / DFIR Threat Alerts", FontSize = 15, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        alHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        alSp.Children.Add(alHdr);
        var dgAl = new DataGrid { ItemsSource = _alerts, Height = 260, IsReadOnly = false };
        dgAl.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 88, IsReadOnly = true });
        dgAl.Columns.Add(new DataGridTextColumn { Header = "MITRE", Binding = new Binding("MitreTechnique"), Width = 96, IsReadOnly = true });
        dgAl.Columns.Add(CountryFlagUi.BuildFlagColumn("CC", "CountryCode", "CountryCode", 64));
        dgAl.Columns.Add(new DataGridTextColumn { Header = "TITLE", Binding = new Binding("Title"), Width = 240, IsReadOnly = true });
        dgAl.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 155, IsReadOnly = true });
        dgAl.Columns.Add(new DataGridTextColumn { Header = "HITS", Binding = new Binding("HitCount"), Width = 58, IsReadOnly = true });
        var triCol = new DataGridTemplateColumn { Header = "TRIAGE", Width = 132 };
        var triFactory = new FrameworkElementFactory(typeof(ComboBox));
        triFactory.SetValue(FrameworkElement.HeightProperty, 28.0);
        triFactory.SetValue(FrameworkElement.MinHeightProperty, 26.0);
        triFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        triFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Stretch);
        triFactory.SetValue(Control.FontSizeProperty, 11.8);
        triFactory.SetValue(ComboBox.ItemsSourceProperty, new[] { "Open", "Investigating", "Resolved", "FalsePositive" });
        triFactory.SetBinding(ComboBox.SelectedItemProperty, new Binding("TriageStatus") { Mode = BindingMode.TwoWay, UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged });
        EventHandler onOpen = (s, _) => { if (s is ComboBox cb) _openDropdowns.Add(cb); };
        EventHandler onClose = (s, _) =>
        {
            if (s is ComboBox cb) _openDropdowns.Remove(cb);
            if (_openDropdowns.Count == 0 && _pendingAlertRefresh)
            {
                _pendingAlertRefresh = false;
                Dispatcher.BeginInvoke(() => RefreshAlertsIfChanged(force: true));
            }
        };
        triFactory.AddHandler(FrameworkElement.LoadedEvent, new RoutedEventHandler((s, _) =>
        {
            if (s is ComboBox cb) { cb.DropDownOpened -= onOpen; cb.DropDownOpened += onOpen; cb.DropDownClosed -= onClose; cb.DropDownClosed += onClose; }
        }));
        triFactory.AddHandler(FrameworkElement.UnloadedEvent, new RoutedEventHandler((s, _) =>
        {
            if (s is ComboBox cb)
            {
                cb.DropDownOpened -= onOpen;
                cb.DropDownClosed -= onClose;
                _openDropdowns.Remove(cb);
            }
        }));
        triFactory.AddHandler(ComboBox.SelectionChangedEvent, new SelectionChangedEventHandler((s, _) =>
        {
            if (s is ComboBox cb && cb.IsLoaded && (cb.IsDropDownOpen || cb.IsKeyboardFocusWithin) && cb.DataContext is ThreatAlert al && cb.SelectedItem is string newSt)
            {
                _core.State.UpdateAlertStatus(al.Id, newSt);
                _core.Audit.Record("ALERT_TRIAGE", al.Id, "Success", $"Status -> {newSt}");
            }
        }));
        triCol.CellTemplate = new DataTemplate { VisualTree = triFactory };
        dgAl.Columns.Add(triCol);
        dgAl.Columns.Add(new DataGridTextColumn { Header = "EVIDENCE", Binding = new Binding("Evidence"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), IsReadOnly = true });
        dgAl.MouseDoubleClick += (_, _) =>
        {
            if (dgAl.SelectedItem is ThreatAlert al && _owner is not null)
            {
                var mitre = _core.TrackingDb.LookupMitre(al.MitreTechnique);
                var atomic = _core.Corpus.LookupAtomic(al.MitreTechnique);
                var atomicBlock = atomic is null ? "" : $"\n\n=== ATOMIC RED TEAM VALIDATION ({atomic.TechniqueId}) ===\nTests Available: {atomic.TestCount}\nExamples: {atomic.SampleNames}\nSource: {atomic.RelativePath}";
                var mitreBlock = mitre is null ? "" : $"\n\n=== OFFICIAL MITRE ATT&CK ENTERPRISE ({mitre.TechniqueId}: {mitre.Name}) ===\nTactics: {mitre.Tactics}\nPlatforms: {mitre.Platforms}\nDescription:\n{mitre.Description}\n\nOfficial Detection Guidance:\n{mitre.Detection}\n\nOfficial Mitigations:\n{mitre.Mitigations}";
                var geoLine = string.IsNullOrEmpty(al.CountryCode) ? "" : $"\nGeo / Remote IP: {CountryFlagUi.FormatCountryLabel(al.CountryCode)}{(string.IsNullOrEmpty(al.DestIp) ? "" : " · " + al.DestIp)}";
                var body = $"Rule: {al.RuleId}\nSeverity: {al.Severity}\nMITRE: {al.MitreTactic} · {al.MitreTechnique}\nSource: {al.SourceName}{geoLine}\nHits: {al.HitCount} (First: {al.DetectedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} Local / {al.DetectedUtc:u}, Last: {al.LastSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} Local / {al.LastSeenUtc:u})\nStatus: {al.TriageStatus}\n\nEvidence:\n{al.Evidence}\n\nDescription:\n{al.Description}\n\nRecommended Action:\n{al.Recommendation}{mitreBlock}{atomicBlock}";
                if (!string.IsNullOrEmpty(al.CountryCode))
                    AppDialogs.ShowGeoDetailsDialog(_owner, $"{al.RuleId} — {al.Title}", $"{al.Severity} · {al.MitreTechnique}", al.CountryCode, CountryFlagUi.FormatCountryLabel(al.CountryCode) + (string.IsNullOrEmpty(al.DestIp) ? "" : $" · {al.DestIp}"), body);
                else
                    AppDialogs.ShowTextViewer(_owner, $"{al.RuleId} — {al.Title}", $"{al.Severity} · {al.MitreTechnique}", body);
            }
        };
        alSp.Children.Add(dgAl);
        alCard.Child = alSp;
        main.Children.Add(alCard);

        var rCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var rSp = new StackPanel();
        var rTop = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var rBtns = new StackPanel { Orientation = Orientation.Horizontal };
        var btnEnableAll = new Button { Content = "Arm All", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(0, 0, 6, 0), FontSize = 11.5 };
        btnEnableAll.Click += (_, _) => { _core.Threats.SetAllRules(true); _core.Audit.Record("RULES_BULK", "All Rules", "Success", "Enabled=True"); Refresh(); };
        var btnDisableAll = new Button { Content = "Disarm All", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5 };
        btnDisableAll.Click += (_, _) => { _core.Threats.SetAllRules(false); _core.Audit.Record("RULES_BULK", "All Rules", "Success", "Enabled=False"); Refresh(); };
        rBtns.Children.Add(btnEnableAll); rBtns.Children.Add(btnDisableAll);
        DockPanel.SetDock(rBtns, Dock.Right);
        rTop.Children.Add(rBtns);
        _rHdr = new TextBlock { Text = $"Built-In Detection Rule Catalog ({_core.Threats.Rules.Count} MITRE ATT&CK Rules)", FontSize = 15, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
        _rHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        rTop.Children.Add(_rHdr);
        rSp.Children.Add(rTop);

        var filterGrid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        filterGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        filterGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(185) });
        filterGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(125) });
        _txtRuleSearch = new TextBox { Margin = new Thickness(0, 0, 8, 0), ToolTip = "Search rule ID, title, MITRE ID, Event ID, or regex logic" };
        _txtRuleSearch.TextChanged += (_, _) => RefreshRulesOnly();
        _cmbTactic = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        _cmbTactic.Items.Add("All Tactics");
        foreach (var tac in _core.Threats.Rules.Select(x => x.MitreTactic).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x))
            _cmbTactic.Items.Add(tac);
        _cmbTactic.SelectedIndex = 0;
        _cmbTactic.SelectionChanged += (_, _) => RefreshRulesOnly();
        _cmbSev = new ComboBox();
        foreach (var sv in new[] { "All Severities", "Critical", "High", "Medium" }) _cmbSev.Items.Add(sv);
        _cmbSev.SelectedIndex = 0;
        _cmbSev.SelectionChanged += (_, _) => RefreshRulesOnly();
        Grid.SetColumn(_txtRuleSearch, 0); Grid.SetColumn(_cmbTactic, 1); Grid.SetColumn(_cmbSev, 2);
        filterGrid.Children.Add(_txtRuleSearch); filterGrid.Children.Add(_cmbTactic); filterGrid.Children.Add(_cmbSev);
        rSp.Children.Add(filterGrid);

        var dgR = new DataGrid { ItemsSource = _rules, Height = 420 };
        var enCol = new DataGridTemplateColumn { Header = "ARMED", Width = 62 };
        var f = new FrameworkElementFactory(typeof(CheckBox));
        f.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        f.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        f.SetBinding(CheckBox.IsCheckedProperty, new Binding("Enabled") { Mode = BindingMode.OneWay });
        f.AddHandler(CheckBox.ClickEvent, new RoutedEventHandler((s, _) =>
        {
            if (s is CheckBox cb && cb.DataContext is ThreatRuleDefinition rd)
            {
                _core.Threats.ToggleRule(rd.RuleId, !rd.Enabled);
                _core.Audit.Record("RULE_TOGGLE", rd.RuleId, "Success", $"Enabled={rd.Enabled}");
                RefreshRulesOnly();
            }
        }));
        enCol.CellTemplate = new DataTemplate { VisualTree = f };
        dgR.Columns.Add(enCol);
        dgR.Columns.Add(new DataGridTextColumn { Header = "RULE", Binding = new Binding("RuleId"), Width = 84, IsReadOnly = true });
        dgR.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 82, IsReadOnly = true });
        dgR.Columns.Add(new DataGridTextColumn { Header = "MITRE", Binding = new Binding("MitreTechnique"), Width = 96, IsReadOnly = true });
        dgR.Columns.Add(new DataGridTextColumn { Header = "TACTIC", Binding = new Binding("MitreTactic"), Width = 136, IsReadOnly = true });
        dgR.Columns.Add(new DataGridTextColumn { Header = "TITLE", Binding = new Binding("Title"), Width = 250, IsReadOnly = true });
        dgR.Columns.Add(new DataGridTextColumn { Header = "LOGIC", Binding = new Binding("MatchSummary"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), IsReadOnly = true });
        dgR.MouseDoubleClick += (_, _) =>
        {
            if (dgR.SelectedItem is ThreatRuleDefinition rd && _owner is not null)
            {
                var mitre = _core.TrackingDb.LookupMitre(rd.MitreTechnique);
                var atomic = _core.Corpus.LookupAtomic(rd.MitreTechnique);
                var atomicBlock = atomic is null ? "" : $"\n\n=== ATOMIC RED TEAM VALIDATION ({atomic.TechniqueId}) ===\nTests Available: {atomic.TestCount}\nExamples: {atomic.SampleNames}\nSource: {atomic.RelativePath}";
                var mitreBlock = mitre is null ? "" : $"\n\n=== OFFICIAL MITRE ATT&CK ENTERPRISE ({mitre.TechniqueId}: {mitre.Name}) ===\nTactics: {mitre.Tactics}\nPlatforms: {mitre.Platforms}\nDescription:\n{mitre.Description}\n\nDetection:\n{mitre.Detection}\n\nMitigations:\n{mitre.Mitigations}";
                var body = $"Severity: {rd.Severity}\nMITRE Tactic: {rd.MitreTactic}\nMITRE Technique: {rd.MitreTechnique}\nStatus: {(rd.Enabled ? "ARMED" : "DISABLED")}\n\nMatch Logic:\n{rd.MatchSummary}\n\nDescription:\n{rd.Description}\n\nRecommended Response:\n{rd.Recommendation}{mitreBlock}{atomicBlock}";
                AppDialogs.ShowTextViewer(_owner, $"{rd.RuleId} — {rd.Title}", $"{rd.MitreTactic} · {rd.MitreTechnique}", body);
            }
        };
        rSp.Children.Add(dgR);
        rCard.Child = rSp;
        main.Children.Add(rCard);

        scroll.Content = main;
        Content = scroll;
        Loaded += (_, _) => Refresh();
    }

    public void Refresh()
    {
        RefreshAlertsIfChanged(force: true);
        RefreshRulesOnly();
    }

    public void RefreshAlertsIfChanged(bool force = false)
    {
        if (!force && _openDropdowns.Count > 0)
        {
            _pendingAlertRefresh = true;
            return;
        }
        var list = _core.State.GetAlerts(take: 300);
        var fp = string.Join("|", list.Select(a => $"{a.Id}:{a.HitCount}:{a.TriageStatus}"));
        if (!force && fp == _lastAlertFp) return;
        _lastAlertFp = fp;
        _alerts.Clear();
        foreach (var a in list) _alerts.Add(a);
    }

    private void RefreshRulesOnly()
    {
        var q = _core.Threats.Rules.AsEnumerable();
        var tac = _cmbTactic.SelectedItem?.ToString() ?? "All Tactics";
        if (tac != "All Tactics") q = q.Where(r => r.MitreTactic.Equals(tac, StringComparison.OrdinalIgnoreCase));
        var sev = _cmbSev.SelectedItem?.ToString() ?? "All Severities";
        if (sev != "All Severities") q = q.Where(r => r.Severity.Equals(sev, StringComparison.OrdinalIgnoreCase));
        var term = _txtRuleSearch.Text.Trim();
        if (!string.IsNullOrEmpty(term))
        {
            q = q.Where(r =>
                r.RuleId.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                r.Title.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                r.MitreTechnique.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                r.MitreTactic.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                r.MatchSummary.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                r.Description.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        var filtered = q.ToList();
        _rules.Clear(); foreach (var r in filtered) _rules.Add(r);
        var armed = _core.Threats.Rules.Count(r => r.Enabled);
        _rHdr.Text = $"Built-In Detection Rule Catalog ({_core.Threats.Rules.Count} MITRE ATT&CK Rules · {armed} armed · {filtered.Count} shown)";
    }
}

// ─── 5. AUDIT & POSTURE ──────────────────────────────────────────────────────────────────────
public sealed class PostureView : UserControl
{
    private readonly WlmCore _core;
    private readonly TextBlock _score, _pass, _warn, _fail, _snaps;
    private readonly ProgressBar _bar;
    private readonly ObservableCollection<PostureCheck> _rows = [];

    public PostureView(WlmCore core, Action<string> navigate)
    {
        _core = core;
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var kRow = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        for (int i = 0; i < 4; i++) kRow.ColumnDefinitions.Add(new ColumnDefinition());
        Border Make(int col, string lbl, string colorKey, out TextBlock tb)
        {
            var b = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(col == 0 ? 0 : 10, 0, 0, 0) };
            var sp = new StackPanel();
            var lTb = new TextBlock { Text = lbl, FontSize = 10.5, FontWeight = FontWeights.Bold };
            lTb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            sp.Children.Add(lTb);
            tb = new TextBlock { Text = "—", FontSize = 28, FontWeight = FontWeights.ExtraBold, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 4, 0, 0) };
            tb.SetResourceReference(TextBlock.ForegroundProperty, colorKey);
            sp.Children.Add(tb); b.Child = sp; Grid.SetColumn(b, col); return b;
        }
        kRow.Children.Add(Make(0, "COMPLIANCE SCORE", "TextEmeraldVal", out _score));
        kRow.Children.Add(Make(1, "COMPLIANT", "TextEmeraldVal", out _pass));
        kRow.Children.Add(Make(2, "WARNINGS", "TextAmberVal", out _warn));
        kRow.Children.Add(Make(3, "DISABLED GAPS", "TextRoseVal", out _fail));
        main.Children.Add(kRow);

        _bar = new ProgressBar { Maximum = 100, Height = 8, Margin = new Thickness(0, 0, 0, 14) };
        main.Children.Add(_bar);

        var card = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var sp2 = new StackPanel();
        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var pHdr = new TextBlock { Text = "Windows Telemetry & Hardening Posture", FontSize = 15, FontWeight = FontWeights.Bold };
        pHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        hdr.Children.Add(pHdr);
        var btnRe = new Button { Content = "Re-Verify Now", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0) };
        btnRe.Click += (_, _) => Refresh();
        var btnFix = new Button { Content = "Remediate in Configure", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(8, 0, 0, 0) };
        btnFix.Click += (_, _) => navigate("configure");
        DockPanel.SetDock(btnFix, Dock.Right); DockPanel.SetDock(btnRe, Dock.Right);
        hdr.Children.Insert(0, btnFix); hdr.Children.Insert(0, btnRe);
        sp2.Children.Add(hdr);

        var dg = new DataGrid { ItemsSource = _rows, Height = 400, IsReadOnly = true };
        dg.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("Status"), Width = 96 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 80 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SECTION", Binding = new Binding("Section"), Width = 135 });
        dg.Columns.Add(new DataGridTextColumn { Header = "CONTROL", Binding = new Binding("Name"), Width = 240 });
        dg.Columns.Add(new DataGridTextColumn { Header = "CURRENT", Binding = new Binding("CurrentValue"), Width = 220 });
        dg.Columns.Add(new DataGridTextColumn { Header = "RECOMMENDED", Binding = new Binding("RecommendedValue"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is PostureCheck pc && Application.Current.MainWindow is Window win)
                AppDialogs.ShowTextViewer(win, $"Posture Check — {pc.Name}", $"{pc.Status} · {pc.Severity} · {pc.Section}",
                    $"Control ID: {pc.Id}\nSection: {pc.Section}\nStatus: {pc.Status}\nSeverity: {pc.Severity}\n\nCurrent Value:\n{pc.CurrentValue}\n\nRecommended Value:\n{pc.RecommendedValue}\n\nDetail:\n{pc.Detail}\n\nReference:\n{pc.Reference}");
        };
        sp2.Children.Add(dg);
        card.Child = sp2;
        main.Children.Add(card);

        var snapCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var snSp = new StackPanel();
        var snapHdr = new TextBlock { Text = "Saved Rollback Snapshots", FontSize = 14, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) };
        snapHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        snSp.Children.Add(snapHdr);
        _snaps = new TextBlock { FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
        _snaps.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        snSp.Children.Add(_snaps); snapCard.Child = snSp;
        main.Children.Add(snapCard);

        scroll.Content = main;
        Content = scroll;
        Loaded += (_, _) => Refresh();
    }

    public void Refresh()
    {
        var p = _core.Posture.CollectPosture();
        _score.Text = $"{p.ComplianceScore}%";
        _score.SetResourceReference(TextBlock.ForegroundProperty, p.ComplianceScore >= 80 ? "TextEmeraldVal" : p.ComplianceScore >= 50 ? "TextAmberVal" : "TextRoseVal");
        _bar.Value = p.ComplianceScore;
        _pass.Text = p.EnabledCount.ToString();
        _warn.Text = p.WarningCount.ToString();
        _fail.Text = p.DisabledCount.ToString();
        _rows.Clear(); foreach (var c in p.Checks) _rows.Add(c);
        _snaps.Text = p.AvailableSnapshots.Count == 0 ? "No snapshots saved yet. Toggle Enterprise Logging ON to capture a full snapshot." : string.Join(Environment.NewLine, p.AvailableSnapshots);
    }
}

// ─── 6. ANALYTICS & FORENSICS ────────────────────────────────────────────────────────────────
public sealed class AnalyticsView : UserControl
{
    private readonly WlmCore _core;
    private readonly Canvas _eps;
    private readonly StackPanel _topIds, _topSrc, _topUsers, _mitre, _storage;
    private readonly TextBlock _updatedTxt;
    private string _lastFp = "";
    private long _lastRefreshTick;

    public AnalyticsView(WlmCore core)
    {
        _core = core;
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var cEps = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var eSp = new StackPanel();
        var eh = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var anHdr = new TextBlock { Text = "Throughput Timeline (Events Per Second)", FontSize = 15, FontWeight = FontWeights.Bold };
        anHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var refBtn = new Button { Content = "Refresh", Style = (Style)Application.Current.FindResource("GlassButton") };
        refBtn.Click += (_, _) => Refresh();
        _updatedTxt = new TextBlock { Text = "Live auto-refresh active", FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
        _updatedTxt.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        DockPanel.SetDock(refBtn, Dock.Right);
        DockPanel.SetDock(_updatedTxt, Dock.Right);
        eh.Children.Add(refBtn); eh.Children.Add(_updatedTxt); eh.Children.Add(anHdr);
        eSp.Children.Add(eh);
        _eps = new Canvas { Height = 185, ClipToBounds = true };
        eSp.Children.Add(_eps); cEps.Child = eSp;
        main.Children.Add(cEps);

        Grid TwoCol(out StackPanel left, out StackPanel right)
        {
            var g = new Grid { Margin = new Thickness(0, 0, 0, 14) };
            g.ColumnDefinitions.Add(new ColumnDefinition()); g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) }); g.ColumnDefinitions.Add(new ColumnDefinition());
            var lc = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; left = new StackPanel(); lc.Child = left; Grid.SetColumn(lc, 0);
            var rc = new Border { Style = (Style)Application.Current.FindResource("GlassCard") }; right = new StackPanel(); rc.Child = right; Grid.SetColumn(rc, 2);
            g.Children.Add(lc); g.Children.Add(rc); return g;
        }
        main.Children.Add(TwoCol(out _topIds, out _topSrc));
        main.Children.Add(TwoCol(out _topUsers, out _mitre));

        var stC = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        _storage = new StackPanel(); stC.Child = _storage;
        main.Children.Add(stC);

        scroll.Content = main; Content = scroll;
        Loaded += (_, _) => Refresh();
        SizeChanged += (_, _) => LiveCharts.DrawEpsChart(_eps, _core.State.BuildStatus().EpsHistory);
    }

    public void RefreshIfChanged(bool force = false)
    {
        var now = Environment.TickCount64;
        var st = _core.State.BuildStatus();
        LiveCharts.DrawEpsChart(_eps, st.EpsHistory);
        if (!force && now - _lastRefreshTick < 3000) return;
        var fp = $"{st.TotalEventsIngested}|{st.TotalEventsBuffered}|{st.OpenAlertsCount}|{st.TotalSources}|{ThemeManager.IsLight}";
        if (!force && fp == _lastFp) return;
        Refresh();
    }

    public void Refresh()
    {
        _lastRefreshTick = Environment.TickCount64;
        var st = _core.State.BuildStatus();
        _lastFp = $"{st.TotalEventsIngested}|{st.TotalEventsBuffered}|{st.OpenAlertsCount}|{st.TotalSources}|{ThemeManager.IsLight}";
        var events = _core.State.SnapshotAllEvents();
        var sources = _core.State.GetSources();
        var alerts = _core.State.GetAlerts(take: 500);
        LiveCharts.DrawEpsChart(_eps, st.EpsHistory);
        _updatedTxt.Text = $"LIVE · {events.Count:N0} buffered · Updated {DateTime.Now:HH:mm:ss}";

        void Fill(StackPanel p, string title, IReadOnlyList<(string, double, string)> items, Color c1, Color c2)
        {
            p.Children.Clear();
            var t = new TextBlock { Text = title, FontSize = 14, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
            p.Children.Add(t);
            p.Children.Add(LiveCharts.BuildBars(items, c1, c2));
        }

        Fill(_topIds, "Top Windows Event IDs", events.Where(e => e.EventId.HasValue).GroupBy(e => e.EventId!.Value).OrderByDescending(g => g.Count()).Take(10).Select(g => ($"ID {g.Key} ({g.First().Provider})", (double)g.Count(), g.Count().ToString())).ToList(), Color.FromRgb(34, 211, 238), Color.FromRgb(59, 130, 246));
        Fill(_topSrc, "Top Active Log Sources", events.GroupBy(e => e.SourceName).OrderByDescending(g => g.Count()).Take(10).Select(g => (g.Key, (double)g.Count(), g.Count().ToString())).ToList(), Color.FromRgb(16, 185, 129), Color.FromRgb(45, 212, 191));
        Fill(_topUsers, "Top Accounts Observed", events.Where(e => !string.IsNullOrWhiteSpace(e.User)).GroupBy(e => e.User).OrderByDescending(g => g.Count()).Take(10).Select(g => (g.Key, (double)g.Count(), g.Count().ToString())).ToList(), Color.FromRgb(245, 158, 11), Color.FromRgb(251, 146, 60));
        Fill(_mitre, "MITRE ATT&CK Tactics", alerts.GroupBy(a => a.MitreTactic).OrderByDescending(g => g.Count()).Select(g => (g.Key, (double)g.Count(), g.Count().ToString())).ToList(), Color.FromRgb(244, 63, 94), Color.FromRgb(251, 113, 133));
        Fill(_storage, "Disk Footprint by Log Category", sources.GroupBy(s => s.Category).Select(g => (g.Key, (double)g.Sum(x => x.SizeBytes), AppDialogs.FormatBytes(g.Sum(x => x.SizeBytes)))).OrderByDescending(x => x.Item2).Take(12).ToList(), Color.FromRgb(34, 211, 238), Color.FromRgb(99, 102, 241));
    }
}

// ─── 7. RETENTION, BACKUPS, EXPORTS & AUDIT CHAIN ────────────────────────────────────────────
public sealed class RetentionView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly TextBlock _chainStatus;
    private readonly ObservableCollection<BackupManifestEntry> _backups = [];
    private readonly ObservableCollection<WlmAuditEntry> _audit = [];
    private string _lastFp = "";

    public RetentionView(WlmCore core, Window owner)
    {
        _core = core; _owner = owner;
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var top = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        top.ColumnDefinitions.Add(new ColumnDefinition()); top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) }); top.ColumnDefinitions.Add(new ColumnDefinition());

        var expCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var eSp = new StackPanel();
        var expHdr = new TextBlock { Text = "In-App Forensic Exports (SHA-256 Hashed)", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        expHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        eSp.Children.Add(expHdr);
        var w = new WrapPanel();
        void Add(string lbl, string fmt, string style = "GlassButton")
        {
            var b = new Button { Content = lbl, Style = (Style)Application.Current.FindResource(style), Margin = new Thickness(0, 0, 8, 8) };
            b.Click += (_, _) => { LiveEventsView.ExportWithDialog(_owner, _core, fmt); Refresh(); };
            w.Children.Add(b);
        }
        Add("Export JSON…", "json", "PrimaryButton");
        Add("Export CSV (Formula-Safe)…", "csv");
        Add("Export NDJSON / SIEM…", "jsonl");
        Add("View HTML SOC Report", "html_view");
        var zipBtn = new Button { Content = "Export Forensic Case (.zip)…", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 0, 8, 8) };
        zipBtn.Click += (_, _) =>
        {
            var (zipPath, fileName, sz, sha) = _core.Retention.ExportForensicCaseBundleZip(_core.Intelligence, _core.Posture, _core.Hunt);
            var sfd = new SaveFileDialog { FileName = fileName, Filter = "ZIP Archive (*.zip)|*.zip" };
            if (sfd.ShowDialog() == true)
            {
                File.Copy(zipPath, sfd.FileName, overwrite: true);
                MessageBox.Show(_owner, $"Forensic Case Bundle saved:\n{sfd.FileName}\n\nSize: {AppDialogs.FormatBytes(sz)}\nSHA-256: {sha}\n\nIncludes: events, alerts, intelligence, posture, compliance matrix, IoCs, FIM baseline, audit chain & manifest.sha256.", "Forensic Case Bundle Exported");
            }
            Refresh();
        };
        w.Children.Add(zipBtn);
        eSp.Children.Add(w); expCard.Child = eSp; Grid.SetColumn(expCard, 0);

        var chCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var cSp = new StackPanel();
        var chHdr = new TextBlock { Text = "Tamper-Evident Audit Chain Integrity", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        chHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        cSp.Children.Add(chHdr);
        _chainStatus = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13, FontWeight = FontWeights.SemiBold };
        _chainStatus.SetResourceReference(TextBlock.ForegroundProperty, "TextOk");
        var vb = new Button { Content = "Re-Verify Hash Chain", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 10, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        vb.Click += (_, _) => Refresh();
        cSp.Children.Add(_chainStatus); cSp.Children.Add(vb); chCard.Child = cSp; Grid.SetColumn(chCard, 2);
        top.Children.Add(expCard); top.Children.Add(chCard);
        main.Children.Add(top);

        // Storage Size & Safe Lossless Compression Card
        var storCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var stSp = new StackPanel();
        var stHdr = new TextBlock { Text = "Storage Analyzer & Safe Lossless Compression", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) };
        stHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var stSummary = new TextBlock { Text = "Click Analyze Storage to measure WLMM binary, active vs. redundant Tracking DB files, and compressible Exports (never auto-deletes databases).", FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        stSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        var stBtns = new WrapPanel();
        List<(string RelPath, long Bytes)> lastUnused = [];

        var btnAnalyze = new Button { Content = "Analyze Storage", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6) };
        var btnInspectDb = new Button { Content = "Inspect Unused Tracking DB", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6), IsEnabled = false };
        var btnCompress = new Button { Content = "Compress Old Exports (.gz)", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 0, 8, 6) };

        btnAnalyze.Click += (_, _) =>
        {
            stSummary.Text = "Scanning WLMM application, Tracking DB & ProgramData sizes…";
            btnAnalyze.IsEnabled = false;
            _ = Task.Run(() =>
            {
                long DirBytes(string d)
                {
                    if (!Directory.Exists(d)) return 0;
                    long sum = 0;
                    foreach (var f in Directory.EnumerateFiles(d, "*", SearchOption.AllDirectories))
                        try { sum += new FileInfo(f).Length; } catch { }
                    return sum;
                }
                var appBytes = DirBytes(AppContext.BaseDirectory);
                var (dbAct, dbUn, unused) = _core.TrackingDb.AnalyzeTrackingDbStorage();
                var expDir = Path.Combine(_core.State.DataRoot, "Exports");
                var expBytes = DirBytes(expDir);
                var bakBytes = DirBytes(Path.Combine(_core.State.DataRoot, "Backups"));
                int uncompCount = Directory.Exists(expDir)
                    ? Directory.EnumerateFiles(expDir, "*", SearchOption.AllDirectories)
                        .Count(f => Path.GetExtension(f).ToLowerInvariant() is ".json" or ".csv" or ".jsonl" or ".html" or ".txt")
                    : 0;
                Dispatcher.BeginInvoke(() =>
                {
                    lastUnused = unused;
                    btnInspectDb.IsEnabled = unused.Count > 0;
                    btnAnalyze.IsEnabled = true;
                    stSummary.Text = $"WLMM Binary: {AppDialogs.FormatBytes(appBytes)}  ·  Tracking DB Active Core: {AppDialogs.FormatBytes(dbAct)}  ·  Unused Duplicate CSV/BIN: {AppDialogs.FormatBytes(dbUn)} ({unused.Count} largest listed)  ·  Exports: {AppDialogs.FormatBytes(expBytes)} ({uncompCount} uncompressed)  ·  Backups: {AppDialogs.FormatBytes(bakBytes)}";
                });
            });
        };

        btnInspectDb.Click += (_, _) =>
        {
            if (lastUnused.Count == 0) return;
            var lines = new List<string>
            {
                "These files inside Tracking DB are NOT loaded by WLMM (WLMM reads binary .MMDB, Spamhaus/IPsum/Tor feeds, Natural Earth shapefile, MITRE JSON & 64px/16px flags).",
                "WLMM never deletes these automatically — review & archive/remove manually if you want to reclaim disk space:",
                ""
            };
            lines.AddRange(lastUnused.Select(u => $"{AppDialogs.FormatBytes(u.Bytes),10}  {u.RelPath}"));
            AppDialogs.ShowTextViewer(_owner, "Unused / Redundant Tracking DB Files", _core.TrackingDb.TrackingDbRoot, string.Join(Environment.NewLine, lines));
        };

        btnCompress.Click += (_, _) =>
        {
            var expDir = Path.Combine(_core.State.DataRoot, "Exports");
            if (!Directory.Exists(expDir)) { MessageBox.Show(_owner, "No Exports folder exists yet.", "Storage Compression"); return; }
            btnCompress.IsEnabled = false;
            stSummary.Text = "Losslessly compressing uncompressed Exports to .gz (verifying output before removing originals)…";
            _ = Task.Run(() =>
            {
                int done = 0; long before = 0, after = 0;
                foreach (var srcPath in Directory.EnumerateFiles(expDir, "*", SearchOption.AllDirectories).ToList())
                {
                    var ext = Path.GetExtension(srcPath).ToLowerInvariant();
                    if (ext is not (".json" or ".csv" or ".jsonl" or ".html" or ".txt")) continue;
                    try
                    {
                        var fi = new FileInfo(srcPath);
                        if (fi.Length < 4096) continue;
                        var gzPath = srcPath + ".gz";
                        using (var inFs = File.OpenRead(srcPath))
                        using (var outFs = File.Create(gzPath))
                        using (var gz = new System.IO.Compression.GZipStream(outFs, System.IO.Compression.CompressionLevel.Optimal))
                            inFs.CopyTo(gz);
                        var gzFi = new FileInfo(gzPath);
                        if (gzFi.Exists && gzFi.Length > 18)
                        {
                            before += fi.Length;
                            after += gzFi.Length;
                            File.Delete(srcPath);
                            done++;
                        }
                    }
                    catch { }
                }
                Dispatcher.BeginInvoke(() =>
                {
                    btnCompress.IsEnabled = true;
                    var saved = Math.Max(0, before - after);
                    stSummary.Text = done > 0
                        ? $"✓ Losslessly compressed {done} export file(s): {AppDialogs.FormatBytes(before)} → {AppDialogs.FormatBytes(after)} (saved {AppDialogs.FormatBytes(saved)})."
                        : "No uncompressed export files (>= 4 KB) needed compression.";
                    if (done > 0) _core.Audit.Record("COMPRESS_EXPORTS", expDir, "Success", $"Compressed {done} file(s), saved {saved} bytes");
                    Refresh();
                });
            });
        };

        stBtns.Children.Add(btnAnalyze); stBtns.Children.Add(btnInspectDb); stBtns.Children.Add(btnCompress);
        stSp.Children.Add(stHdr); stSp.Children.Add(stSummary); stSp.Children.Add(stBtns);
        storCard.Child = stSp;
        main.Children.Add(storCard);

        var bakCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var bSp = new StackPanel();
        var bakHdr = new TextBlock { Text = "Archive Backups & Exports Manifest (double-click to verify SHA-256)", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        bakHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        bSp.Children.Add(bakHdr);
        var dgB = new DataGrid { ItemsSource = _backups, Height = 230, IsReadOnly = true };
        dgB.Columns.Add(new DataGridTextColumn { Header = "CREATED", Binding = new Binding("CreatedUtc") { Converter = LocalDateTimeConverter.Full }, Width = 148 });
        dgB.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 210 });
        dgB.Columns.Add(new DataGridTextColumn { Header = "TYPE", Binding = new Binding("SourceKind"), Width = 100 });
        dgB.Columns.Add(new DataGridTextColumn { Header = "SIZE", Binding = new Binding("SizeBytes") { Converter = HumanBytesConverter.Instance }, Width = 96 });
        dgB.Columns.Add(new DataGridTextColumn { Header = "REASON", Binding = new Binding("Reason"), Width = 150 });
        dgB.Columns.Add(new DataGridTextColumn { Header = "SHA-256", Binding = new Binding("Sha256"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dgB.MouseDoubleClick += (_, _) =>
        {
            if (dgB.SelectedItem is BackupManifestEntry bm)
                MessageBox.Show(_owner, _core.Retention.VerifyBackupHash(bm.Id).ToString(), "SHA-256 Integrity Check");
        };
        bSp.Children.Add(dgB); bakCard.Child = bSp;
        main.Children.Add(bakCard);

        var auCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var aSp = new StackPanel();
        var auHdr = new TextBlock { Text = "WLMM Internal Hash-Chained Audit Trail", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        auHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        aSp.Children.Add(auHdr);
        var dgA = new DataGrid { ItemsSource = _audit, Height = 280, IsReadOnly = true };
        dgA.Columns.Add(new DataGridTextColumn { Header = "#", Binding = new Binding("Index"), Width = 50 });
        dgA.Columns.Add(new DataGridTextColumn { Header = "TIMESTAMP", Binding = new Binding("TimestampUtc") { Converter = LocalDateTimeConverter.Full }, Width = 148 });
        dgA.Columns.Add(new DataGridTextColumn { Header = "ACTION", Binding = new Binding("Action"), Width = 150 });
        dgA.Columns.Add(new DataGridTextColumn { Header = "TARGET", Binding = new Binding("Target"), Width = 175 });
        dgA.Columns.Add(new DataGridTextColumn { Header = "OUTCOME", Binding = new Binding("Outcome"), Width = 86 });
        dgA.Columns.Add(new DataGridTextColumn { Header = "DETAILS", Binding = new Binding("Details"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dgA.MouseDoubleClick += (_, _) =>
        {
            if (dgA.SelectedItem is WlmAuditEntry ae)
                AppDialogs.ShowTextViewer(_owner, $"Audit Record #{ae.Index} — {ae.Action}", $"{ae.Outcome} · {ae.TimestampUtc:u}",
                    $"Index: #{ae.Index}\nTimestamp (UTC): {ae.TimestampUtc:u}\nActor: {ae.Actor}\nAction: {ae.Action}\nTarget: {ae.Target}\nOutcome: {ae.Outcome}\n\nDetails:\n{ae.Details}\n\nPrevHash:\n{ae.PrevHash}\n\nEntryHash:\n{ae.EntryHash}");
        };
        aSp.Children.Add(dgA); auCard.Child = aSp;
        main.Children.Add(auCard);

        scroll.Content = main; Content = scroll;
        Loaded += (_, _) => Refresh();
    }

    public void RefreshIfChanged()
    {
        var baks = _core.Retention.GetBackups();
        var aud = _core.Audit.GetRecent(1);
        var fp = $"{baks.Count}|{(aud.Count > 0 ? aud[0].Index : -1)}";
        if (fp == _lastFp) return;
        Refresh();
    }

    public void Refresh()
    {
        var baks = _core.Retention.GetBackups();
        var aud = _core.Audit.GetRecent(200);
        _lastFp = $"{baks.Count}|{(aud.Count > 0 ? aud[0].Index : -1)}";
        _chainStatus.Text = _core.Audit.VerifyIntegrity().ToString();
        _backups.Clear(); foreach (var b in baks) _backups.Add(b);
        _audit.Clear(); foreach (var a in aud) _audit.Add(a);
    }
}

// ─── 8. SETTINGS & SYSTEM HEALTH ─────────────────────────────────────────────────────────────
public sealed class SettingsView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly TextBox _maxEv, _depth, _tailMs, _evMs, _excl;
    private readonly CheckBox _cSound, _cBellSound;
    private readonly ComboBox _cmbLang;
    private readonly TextBlock _cpu, _mem, _watchers, _langStatus, _lblLangTitle, _lblLangSub, _lblThemeTitle, _lblThemeSub;
    private readonly Button _btnSave;
    private bool _syncingLang;

    public SettingsView(WlmCore core, Window owner)
    {
        _core = core; _owner = owner;
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var kRow = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        for (int i = 0; i < 3; i++) kRow.ColumnDefinitions.Add(new ColumnDefinition());
        Border Make(int col, string lbl, string colorKey, out TextBlock tb)
        {
            var b = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(col == 0 ? 0 : 12, 0, 0, 0) };
            var sp = new StackPanel();
            var lTb = new TextBlock { Text = lbl, FontSize = 10.5, FontWeight = FontWeights.Bold };
            lTb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            sp.Children.Add(lTb);
            tb = new TextBlock { Text = "0", FontSize = 24, FontWeight = FontWeights.ExtraBold, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 4, 0, 0) };
            tb.SetResourceReference(TextBlock.ForegroundProperty, colorKey);
            sp.Children.Add(tb); b.Child = sp; Grid.SetColumn(b, col); return b;
        }
        kRow.Children.Add(Make(0, "WLMM CPU", "TextCyanVal", out _cpu));
        kRow.Children.Add(Make(1, "WORKING SET RAM", "TextEmeraldVal", out _mem));
        kRow.Children.Add(Make(2, "ACTIVE WATCHERS", "TextHeading", out _watchers));
        main.Children.Add(kRow);

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var sCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sp = new StackPanel();
        var s = _core.State.Settings;
        var stHdr = new TextBlock { Text = "Engine & Deep Scan Tuning", FontSize = 15, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 12) };
        stHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        sp.Children.Add(stHdr);

        // Glassy Theme Mode row (synced with topbar toggle)
        var themeRow = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };
        var themeLabel = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        _lblThemeTitle = new TextBlock { Text = LocalizationService.T("settings.theme"), FontSize = 12.5, FontWeight = FontWeights.SemiBold };
        _lblThemeTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
        _lblThemeSub = new TextBlock { Text = LocalizationService.T("settings.theme_sub"), FontSize = 11, TextWrapping = TextWrapping.Wrap };
        _lblThemeSub.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        themeLabel.Children.Add(_lblThemeTitle); themeLabel.Children.Add(_lblThemeSub);
        var setThemeToggle = new GlassyThemeToggle();
        setThemeToggle.SyncWithoutEvent(ThemeManager.IsLight);
        setThemeToggle.Toggled += isLight =>
        {
            ThemeManager.Apply(isLight);
            s.ThemeMode = isLight ? "Light" : "Dark";
            _core.State.SaveSettings(s);
            _core.Audit.Record("THEME_SWITCH", s.ThemeMode, "Success");
        };
        ThemeManager.ThemeChanged += isLight => setThemeToggle.SyncWithoutEvent(isLight);
        DockPanel.SetDock(setThemeToggle, Dock.Right);
        themeRow.Children.Add(setThemeToggle);
        themeRow.Children.Add(themeLabel);
        sp.Children.Add(themeRow);

        // Global Language & Region row (Auto-Detect + 16 Languages + RTL Support)
        var langRow = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };
        var langLabel = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
        _lblLangTitle = new TextBlock { Text = LocalizationService.T("settings.lang"), FontSize = 12.5, FontWeight = FontWeights.SemiBold };
        _lblLangTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
        _lblLangSub = new TextBlock { Text = LocalizationService.T("settings.lang_sub"), FontSize = 11, TextWrapping = TextWrapping.Wrap };
        _lblLangSub.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        _langStatus = new TextBlock { FontSize = 10.6, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 2, 0, 0) };
        _langStatus.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        langLabel.Children.Add(_lblLangTitle); langLabel.Children.Add(_lblLangSub); langLabel.Children.Add(_langStatus);

        _cmbLang = new ComboBox { Width = 250, VerticalAlignment = VerticalAlignment.Center };
        foreach (var opt in LocalizationService.Languages)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (!string.IsNullOrEmpty(opt.IsoFlag))
            {
                var fe = CountryFlagUi.BuildFlagElement(opt.IsoFlag, 18, 12, new Thickness(0, 0, 7, 0));
                if (fe is not null) row.Children.Add(fe);
            }
            row.Children.Add(new TextBlock
            {
                Text = opt.Code == "auto" ? opt.NativeName : $"{opt.NativeName} ({opt.EnglishName})",
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center
            });
            _cmbLang.Items.Add(new ComboBoxItem { Content = row, Tag = opt.Code });
        }
        _cmbLang.SelectionChanged += (_, _) =>
        {
            if (_syncingLang) return;
            if (_cmbLang.SelectedItem is ComboBoxItem ci && ci.Tag is string code)
            {
                if (_owner is MainWindow mw) mw.SelectLanguage(code);
                else { s.UiLanguage = code; _core.State.SaveSettings(s); LocalizationService.Apply(code); }
            }
        };
        LocalizationService.LanguageChanged += _ => Dispatcher.BeginInvoke(SyncLanguageSelection);
        DockPanel.SetDock(_cmbLang, Dock.Right);
        langRow.Children.Add(_cmbLang);
        langRow.Children.Add(langLabel);
        sp.Children.Add(langRow);
        SyncLanguageSelection();

        TextBox Field(string label, string val)
        {
            var fl = new TextBlock { Text = label, FontSize = 10, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 3) };
            fl.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
            sp.Children.Add(fl);
            var tb = new TextBox { Text = val, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 0, 0, 9) };
            sp.Children.Add(tb); return tb;
        }
        _maxEv = Field("MAX BUFFERED EVENTS (RING)", s.MaxEventsInMemory.ToString());
        _depth = Field("MAX SCAN DEPTH (0 = UNLIMITED)", s.MaxScanDepth.ToString());
        _tailMs = Field("FILE TAIL POLL (MS)", s.TailPollIntervalMs.ToString());
        _evMs = Field("EVENT FALLBACK POLL (MS)", s.EventPollIntervalMs.ToString());

        var scopeCard = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Margin = new Thickness(0, 2, 0, 10), Padding = new Thickness(12, 8, 12, 8) };
        var scopeTb = new TextBlock
        {
            Text = $"Scan Scope: Windows OS Drive Only (auto-detected: {DriveDeepScanner.GetWindowsSystemDriveRoot()}) — non-OS, removable, and network drives are skipped.",
            FontSize = 11.5,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap
        };
        scopeTb.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        scopeCard.Child = scopeTb;
        sp.Children.Add(scopeCard);

        var dRow = new WrapPanel { Margin = new Thickness(0, 2, 0, 10) };
        _cSound = new CheckBox { Content = "Opening & Closing Sound Effects", IsChecked = s.EnableSoundEffects, Margin = new Thickness(0, 0, 14, 4) };
        _cBellSound = new CheckBox { Content = "Alert Mini Bell Sound (on new alerts)", IsChecked = s.EnableAlertBellSound, Margin = new Thickness(0, 0, 14, 4) };
        dRow.Children.Add(_cSound); dRow.Children.Add(_cBellSound);
        sp.Children.Add(dRow);

        var sndRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        var btnTestOpen = new Button { Content = "Test Opening Sound", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6), Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5 };
        btnTestOpen.Click += (_, _) => Controls.SoundFx.PreviewStartup();
        var btnTestClose = new Button { Content = "Test Closing Sound", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6), Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5 };
        btnTestClose.Click += (_, _) => Controls.SoundFx.PreviewShutdown();
        var btnTestBell = new Button { Content = "Test Alert Mini Bell", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6), Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5 };
        btnTestBell.Click += (_, _) =>
        {
            if (_owner is MainWindow mw) mw.RingAlertBellPreview(urgent: false);
            else Controls.SoundFx.PreviewAlertBell(urgent: false);
        };
        var btnTestBellCrit = new Button { Content = "Test Urgent Bell", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 0, 6), Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5 };
        btnTestBellCrit.Click += (_, _) =>
        {
            if (_owner is MainWindow mw) mw.RingAlertBellPreview(urgent: true);
            else Controls.SoundFx.PreviewAlertBell(urgent: true);
        };
        sndRow.Children.Add(btnTestOpen); sndRow.Children.Add(btnTestClose); sndRow.Children.Add(btnTestBell); sndRow.Children.Add(btnTestBellCrit);
        sp.Children.Add(sndRow);

        var exLbl = new TextBlock { Text = "EXCLUDED DIRECTORY TOKENS (ONE PER LINE)", FontSize = 10, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 3) };
        exLbl.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
        sp.Children.Add(exLbl);
        _excl = new TextBox { Text = string.Join(Environment.NewLine, s.ExcludedDirectories), AcceptsReturn = true, Height = 120, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = new FontFamily("Cascadia Mono, Consolas") };
        sp.Children.Add(_excl);

        var save = new Button { Content = LocalizationService.T("settings.save"), Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 12, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        _btnSave = save;
        save.Click += (_, _) =>
        {
            s.MaxEventsInMemory = int.TryParse(_maxEv.Text, out var me) ? me : 25000;
            s.MaxScanDepth = int.TryParse(_depth.Text, out var md) ? md : 32;
            s.TailPollIntervalMs = int.TryParse(_tailMs.Text, out var tm) ? tm : 1000;
            s.EventPollIntervalMs = int.TryParse(_evMs.Text, out var em) ? em : 1500;
            s.ScanFixedDrives = true;
            s.ScanRemovableDrives = false;
            s.ScanNetworkDrives = false;
            s.EnableSoundEffects = _cSound.IsChecked == true;
            s.EnableAlertBellSound = _cBellSound.IsChecked == true;
            s.ExcludedDirectories = _excl.Text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            _core.State.SaveSettings(s);
            (_owner as MainWindow)?.SyncAlertBellState();
            _core.Audit.Record("UPDATE_SETTINGS", "WlmSettings", "Success");
            MessageBox.Show(_owner, LocalizationService.T("settings.saved"), LocalizationService.T("settings.save"));
        };
        sp.Children.Add(save);
        sCard.Child = sp; Grid.SetColumn(sCard, 0);

        var secCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var pSp = new StackPanel();
        var secHdr = new TextBlock { Text = "Self-Contained Architecture & Security", FontSize = 15, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 12) };
        secHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        pSp.Children.Add(secHdr);
        foreach (var line in new[]
        {
            "✓ Native Windows desktop executable (no external browser)",
            "✓ No listening localhost or network TCP ports",
            "✓ Enterprise telemetry engine runs in-process inside WLMM.exe",
            "✓ Offline operation by default (no external CDN calls)",
            "✓ ArgumentList-only OS invocations (zero command injection)",
            "✓ CSV formula injection guard (CWE-1236)",
            "✓ SHA-256 hash-chained audit trail & backup manifest"
        })
        {
            var lt = new TextBlock { Text = line, FontSize = 12.2, Margin = new Thickness(0, 0, 0, 7), TextWrapping = TextWrapping.Wrap };
            lt.SetResourceReference(TextBlock.ForegroundProperty, "TextOk");
            pSp.Children.Add(lt);
        }
        var (osRole, _, _) = TelemetryPostureService.DetectOsRole();
        var hostInfo = new TextBlock { Text = $"\nHost: {Environment.MachineName}\nOS / Role: {osRole}\nUser: {Environment.UserDomainName}\\{Environment.UserName}\nData Root: {_core.State.DataRoot}\nToken: {(_core.State.IsAdmin ? "Administrator (Elevated)" : "Standard User")}", FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11.2, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 12) };
        hostInfo.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        pSp.Children.Add(hostInfo);
        if (!_core.State.IsAdmin)
        {
            var elev = new Button { Content = "Relaunch WLMM as Administrator", Style = (Style)Application.Current.FindResource("PrimaryButton"), HorizontalAlignment = HorizontalAlignment.Left };
            elev.Click += (_, _) => MainWindow.RelaunchElevated(_owner, _core);
            pSp.Children.Add(elev);
        }

        // Open Source & Developer Support Card
        var devCard = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Margin = new Thickness(0, 14, 0, 0), Padding = new Thickness(14) };
        var devSp = new StackPanel();
        var devTop = new DockPanel { LastChildFill = true, Margin = new Thickness(0, 0, 0, 10) };
        var avatar = new System.Windows.Shapes.Ellipse
        {
            Width = 56,
            Height = 56,
            VerticalAlignment = VerticalAlignment.Center,
            StrokeThickness = 1.8,
            Fill = new ImageBrush(new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/WLMM;component/Assets/developer.png")))
            {
                Stretch = Stretch.UniformToFill,
                AlignmentY = AlignmentY.Top
            }
        };
        avatar.SetResourceReference(System.Windows.Shapes.Shape.StrokeProperty, "BorderGlow");
        RenderOptions.SetBitmapScalingMode(avatar, BitmapScalingMode.HighQuality);
        DockPanel.SetDock(avatar, Dock.Left);
        var devMeta = new StackPanel { Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
        var devName = new TextBlock { Text = "Developed by xpert4cyber", FontSize = 14.5, FontWeight = FontWeights.Bold };
        devName.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var devRole = new TextBlock { Text = "Open Source · MIT License · Community Supported", FontSize = 11 };
        devRole.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        var devDesc = new TextBlock { Text = "WLMM is free & open source. Support ongoing updates, new detection rules & Windows Server enhancements.", FontSize = 11, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 0) };
        devDesc.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
        devMeta.Children.Add(devName);
        devMeta.Children.Add(devRole);
        devMeta.Children.Add(devDesc);
        devTop.Children.Add(avatar);
        devTop.Children.Add(devMeta);
        devSp.Children.Add(devTop);

        var devBtns = new WrapPanel();
        var ghBtn = new Button { Content = "GitHub Profile (xpert4cyber)", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6), Padding = new Thickness(12, 6, 12, 6) };
        ghBtn.Click += (_, _) => MainWindow.OpenExternalUrl(_owner, MainWindow.DeveloperGitHubUrl);
        var donBtn = new Button { Content = "♥ Donate for Support & Future Updates (PayPal)", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 0, 0, 6), Padding = new Thickness(12, 6, 12, 6) };
        donBtn.Click += (_, _) => MainWindow.OpenExternalUrl(_owner, MainWindow.DeveloperDonateUrl);
        devBtns.Children.Add(ghBtn);
        devBtns.Children.Add(donBtn);
        devSp.Children.Add(devBtns);
        devCard.Child = devSp;
        pSp.Children.Add(devCard);

        secCard.Child = pSp; Grid.SetColumn(secCard, 2);

        grid.Children.Add(sCard); grid.Children.Add(secCard);
        main.Children.Add(grid);
        scroll.Content = main; Content = scroll;
        Loaded += (_, _) => Refresh();
    }

    public void SyncLanguageSelection()
    {
        if (_cmbLang is null) return;
        _syncingLang = true;
        try
        {
            foreach (var item in _cmbLang.Items)
            {
                if (item is ComboBoxItem ci && ci.Tag is string code &&
                    code.Equals(LocalizationService.SelectedPreference, StringComparison.OrdinalIgnoreCase))
                {
                    _cmbLang.SelectedItem = ci;
                    break;
                }
            }
            var dir = LocalizationService.IsRtl ? "RTL" : "LTR";
            _langStatus.Text = $"Windows UI: {System.Globalization.CultureInfo.CurrentUICulture.Name} · Active: {LocalizationService.ActiveCode} ({dir})";
            _lblLangTitle.Text = LocalizationService.T("settings.lang");
            _lblLangSub.Text = LocalizationService.T("settings.lang_sub");
            _lblThemeTitle.Text = LocalizationService.T("settings.theme");
            _lblThemeSub.Text = LocalizationService.T("settings.theme_sub");
            if (_btnSave is not null) _btnSave.Content = LocalizationService.T("settings.save");
        }
        finally { _syncingLang = false; }
    }

    public void Refresh()
    {
        var st = _core.State.BuildStatus();
        _cpu.Text = $"{st.CpuPercent:0.0}%";
        _mem.Text = $"{st.MemoryMb:0.0} MB";
        _watchers.Text = $"{st.ActiveEventWatchers + st.ActiveFileWatchers} ({st.ActiveEventWatchers}E / {st.ActiveFileWatchers}F)";
    }

    public void SyncAlertBellCheckbox() => _cBellSound.IsChecked = _core.State.Settings.EnableAlertBellSound;
}
