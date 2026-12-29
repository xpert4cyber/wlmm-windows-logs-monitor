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

public sealed class SourceRowViewModel
{
    public required DiscoveredLogSource Source { get; init; }
    public bool IsChecked { get; set; }
    public bool MonitorEnabled => Source.MonitorEnabled;
    public string Name => Source.Name;
    public string KindLabel => Source.Kind switch
    {
        LogSourceKind.WindowsEventChannel => "Event Channel",
        LogSourceKind.SystemFileLog => "System File",
        LogSourceKind.ThirdPartyFileLog => "3rd-Party File",
        LogSourceKind.PowerShellTranscript => "PS Transcript",
        LogSourceKind.CrashDumpArtifact => "Crash Dump",
        _ => Source.Kind.ToString()
    };
    public string Category => Source.Category;
    public string Format => Source.Format;
    public string SizeText => Source.RecordCount > 0 ? $"{AppDialogs.FormatBytes(Source.SizeBytes)} ({Source.RecordCount:N0})" : AppDialogs.FormatBytes(Source.SizeBytes);
    public string StatusText => !Source.Accessible ? "Access Denied" : (Source.RetentionStopOnFull && !Source.AutoBackup ? "rt:true Hazard!" : Source.StatusNote);
    public string PathOrChannel => Source.PathOrChannel;
}

public sealed class ConfigureView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly GlassyOrbButton _deepScanOrb;
    private readonly ProgressBar _scanBar;
    private readonly TextBlock _scanStatus, _scanMeta, _scanPath, _entBadge, _entSummary, _countSummary;
    private readonly Button _btnStartMon;
    private readonly GlassyToggleSwitch _entToggle;
    private readonly ComboBox _cmbRetention, _cmbAsr, _cmbSample, _cmbKind, _cmbCategory;
    private readonly CheckBox _chkFwAllow, _chkAutoOp, _chkNoisyFilter, _chkAutoSysmon, _chkSyncOs, _chkEnabledOnly;
    private readonly TextBox _txtSearch, _txtLocalSysmon, _txtLocalSysmonCfg, _txtConsole;
    private List<SourceRowViewModel> _rows = [];
    private readonly DataGrid _grid;
    private readonly HashSet<string> _checkedIds = new(StringComparer.OrdinalIgnoreCase);
    private bool _entBusy;
    private bool _reloading;
    private bool _detectingPosture;

    public ConfigureView(WlmCore core, Window owner)
    {
        _core = core;
        _owner = owner;

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 14), Background = Brushes.Transparent };
        var main = new StackPanel();

        // 1. TOP ROW: Big Circular Deep Scan Orb + Scan Progress
        var top = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(290) });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var orbCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var orbSp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        _deepScanOrb = new GlassyOrbButton(170, isDeepScanOnly: true);
        _deepScanOrb.Clicked += () =>
        {
            if (_core.State.ScanProgress.IsScanning) _core.CancelScan();
            else _core.StartDeepScanOnly();
            RefreshStatusOnly();
        };
        orbSp.Children.Add(_deepScanOrb);
        orbCard.Child = orbSp;
        Grid.SetColumn(orbCard, 0);
        top.Children.Add(orbCard);

        var stCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var stSp = new StackPanel();
        var discHdr = new TextBlock { Text = "Deep Windows OS Drive & Event Channel Discovery", FontSize = 15, FontWeight = FontWeights.Bold };
        discHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        stSp.Children.Add(discHdr);
        _scanStatus = new TextBlock { Text = "Stage: Idle", FontSize = 12, Margin = new Thickness(0, 3, 0, 10) };
        _scanStatus.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        _scanBar = new ProgressBar { Maximum = 100, Height = 9, Margin = new Thickness(0, 0, 0, 8) };
        _scanMeta = new TextBlock { FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
        _scanMeta.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        _scanPath = new TextBlock { FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 6, 0, 10) };
        _scanPath.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        _countSummary = new TextBlock { FontSize = 13, FontWeight = FontWeights.SemiBold };
        _countSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var stRow = new DockPanel();
        _btnStartMon = new Button { Content = "Start Monitoring Now", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5), FontSize = 11.5, Margin = new Thickness(10, 0, 0, 0) };
        _btnStartMon.Click += (_, _) =>
        {
            if (_core.State.Phase is MonitoringPhase.Scanning or MonitoringPhase.Monitoring)
                _core.StopMonitoring();
            else
                _core.StartMonitoringExisting();
            RefreshStatusOnly();
        };
        DockPanel.SetDock(_btnStartMon, Dock.Right);
        stRow.Children.Add(_btnStartMon);
        stRow.Children.Add(_countSummary);
        stSp.Children.Add(_scanStatus); stSp.Children.Add(_scanBar); stSp.Children.Add(_scanMeta); stSp.Children.Add(_scanPath); stSp.Children.Add(stRow);
        stCard.Child = stSp;
        Grid.SetColumn(stCard, 2);
        top.Children.Add(stCard);
        main.Children.Add(top);

        // 2. ENTERPRISE LOGGING SECTION (ANIMATED GLASSY TOGGLE + 100% IN-PROCESS C# ENGINE)
        var entCard = new Border
        {
            CornerRadius = new CornerRadius(18),
            Padding = new Thickness(20),
            Margin = new Thickness(0, 0, 0, 14),
            BorderThickness = new Thickness(1)
        };
        entCard.SetResourceReference(Border.BackgroundProperty, "BgBannerEnt");
        entCard.SetResourceReference(Border.BorderBrushProperty, "BorderBannerEnt");
        var entOuter = new StackPanel();
        var entTop = new DockPanel();

        var entRight = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(16, 0, 0, 0) };
        _entToggle = new GlassyToggleSwitch(large: true, initial: _core.State.EnterpriseLoggingActive);
        _entToggle.Toggled += OnEnterpriseToggled;
        _entBadge = new TextBlock { Text = _core.State.EnterpriseLoggingActive ? "ACTIVE" : "DISABLED", FontSize = 10.5, FontWeight = FontWeights.ExtraBold, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 6, 0, 0) };
        _entBadge.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        entRight.Children.Add(_entToggle);
        entRight.Children.Add(_entBadge);
        DockPanel.SetDock(entRight, Dock.Right);
        entTop.Children.Add(entRight);

        var entLeft = new StackPanel();
        var bRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 6) };
        bRow.Children.Add(LiveCharts.Badge("IN-PROCESS ENGINE v5.0", "Enabled"));
        var noExt = LiveCharts.Badge("FULL ROLLBACK READY", "Info");
        noExt.Margin = new Thickness(8, 0, 0, 0);
        bRow.Children.Add(noExt);
        entLeft.Children.Add(bRow);
        var entTitle = new TextBlock { Text = "Enterprise Telemetry Profile", FontSize = 17, FontWeight = FontWeights.Bold };
        entTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var entDesc = new TextBlock
        {
            Text = $"Windows 10 / 11 / Server 2016–2025: Configures {EnterpriseTelemetryEngine.TargetedChannelCount} DFIR & Server event channels, auto-discovers disabled safe channels, applies {EnterpriseTelemetryEngine.AuditSubcategoryCount} GUID audit subcategories, CmdLine 4688, NTLM (8004), LDAP (2889), RDP/MSI, PowerShell forensics, SMB1 audit, Defender + {EnterpriseTelemetryEngine.AsrRuleCount} ASR rules, 32 MB Firewall logging, and signed Sysmon (Schema 4.90) with full rollback snapshot.",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            LineHeight = 18,
            Margin = new Thickness(0, 4, 0, 12)
        };
        entDesc.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        entLeft.Children.Add(entTitle);
        entLeft.Children.Add(entDesc);

        var entBtns = new WrapPanel();
        Button AddEntBtn(string text, Action onClick, string style = "GlassButton")
        {
            var b = new Button { Content = text, Style = (Style)Application.Current.FindResource(style), Margin = new Thickness(0, 0, 8, 6), Padding = new Thickness(11, 5, 11, 5), FontSize = 12 };
            b.Click += (_, _) => onClick();
            entBtns.Children.Add(b);
            return b;
        }
        AddEntBtn("View 10 Improvements vs Original Script", () => AppDialogs.ShowScriptAuditFindings(_owner, _core.Posture.GetScriptAuditFindings()));
        AddEntBtn("Inspect Embedded Sysmon XML", () => AppDialogs.ShowTextViewer(_owner, "Built-In Enterprise Sysmon Config (Schema 4.90)", "Compiled inside WLMM.dll — XXE-safe & SHA256/IMPHASH enabled", _core.Posture.GetEmbeddedSysmonXml()));
        AddEntBtn("Dry-Run Audit Inside App", () => _ = RunEnterpriseAsync(enable: true, dryRun: true));
        AddEntBtn("Inspect Embedded .ps1 Reference", () => AppDialogs.ShowTextViewer(_owner, "Embedded WLMM-Enterprise-Telemetry-Engine.ps1", "Compiled inside WLMM.exe — no loose file needed", _core.Posture.GetEmbeddedScriptText()));
        AddEntBtn("Save .ps1 Copy…", SaveScriptCopy);
        entLeft.Children.Add(entBtns);
        entTop.Children.Add(entLeft);
        entOuter.Children.Add(entTop);

        // Hardening options panel (spacious 36px enterprise dropdowns + aligned checkbox row)
        var optPanel = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Margin = new Thickness(0, 12, 0, 0), Padding = new Thickness(16, 14, 16, 14) };
        var optStack = new StackPanel();
        var optGrid = new Grid();
        for (int i = 0; i < 3; i++) optGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        StackPanel MakeOpt(int col, string lbl, string hint, UIElement elem)
        {
            var p = new StackPanel { Margin = new Thickness(col == 0 ? 0 : 14, 0, 0, 0) };
            var lTb = new TextBlock { Text = lbl, FontSize = 10.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) };
            lTb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            p.Children.Add(lTb);
            p.Children.Add(elem);
            var hTb = new TextBlock { Text = hint, FontSize = 10.8, Margin = new Thickness(2, 4, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            hTb.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
            p.Children.Add(hTb);
            Grid.SetColumn(p, col);
            return p;
        }
        _cmbRetention = new ComboBox { MinHeight = 36, FontSize = 12.5 };
        _cmbRetention.Items.Add("Circular");
        _cmbRetention.Items.Add("ArchiveWhenFull");
        _cmbRetention.SelectedIndex = 0;

        _cmbAsr = new ComboBox { MinHeight = 36, FontSize = 12.5 };
        _cmbAsr.Items.Add("AuditMode");
        _cmbAsr.Items.Add("Enabled");
        _cmbAsr.SelectedIndex = 0;

        _cmbSample = new ComboBox { MinHeight = 36, FontSize = 12.5 };
        _cmbSample.Items.Add("2 - Never Auto-Send (DLP Safe)");
        _cmbSample.Items.Add("0 - Always Prompt");
        _cmbSample.Items.Add("1 - Send Safe Samples");
        _cmbSample.SelectedIndex = 0;

        optGrid.Children.Add(MakeOpt(0, "RETENTION MODE", "Overwrite oldest vs. archive on full", _cmbRetention));
        optGrid.Children.Add(MakeOpt(1, $"DEFENDER ASR RULES ({EnterpriseTelemetryEngine.AsrRuleCount})", "Audit logs only or enforce blocks", _cmbAsr));
        optGrid.Children.Add(MakeOpt(2, "DEFENDER SAMPLE CONSENT", "Controls automatic sample uploads", _cmbSample));
        optStack.Children.Add(optGrid);

        var sep = new Border { Height = 1, Margin = new Thickness(0, 13, 0, 11) };
        sep.SetResourceReference(Border.BackgroundProperty, "BorderSubtle");
        optStack.Children.Add(sep);

        var chkRow = new WrapPanel();
        _chkFwAllow = new CheckBox { Content = "Log Allowed Firewall Connections", Margin = new Thickness(0, 0, 22, 6), FontSize = 12.3 };
        _chkAutoOp = new CheckBox { Content = "Auto-Enable Safe Disabled Channels", IsChecked = true, Margin = new Thickness(0, 0, 22, 6), FontSize = 12.3 };
        _chkNoisyFilter = new CheckBox { Content = "Include Filtering Platform Audit (Verbose)", Margin = new Thickness(0, 0, 22, 6), FontSize = 12.3 };
        chkRow.Children.Add(_chkFwAllow);
        chkRow.Children.Add(_chkAutoOp);
        chkRow.Children.Add(_chkNoisyFilter);
        optStack.Children.Add(chkRow);

        _chkAutoSysmon = new CheckBox
        {
            Content = "Auto-download and install Microsoft-signed Sysmon with built-in config (TLS 1.2+ · WinVerifyTrust · SHA-256)",
            IsChecked = true,
            FontWeight = FontWeights.SemiBold,
            FontSize = 12.2,
            Margin = new Thickness(0, 4, 0, 2)
        };
        _chkAutoSysmon.SetResourceReference(Control.ForegroundProperty, "TextInfo");
        optStack.Children.Add(_chkAutoSysmon);
        optPanel.Child = optStack;
        entOuter.Children.Add(optPanel);

        var overrideGrid = new Grid { Margin = new Thickness(0, 12, 0, 0) };
        overrideGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        overrideGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        overrideGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var smBox = new StackPanel();
        var smLbl = new TextBlock { Text = "LOCAL SYSMON BINARY OVERRIDE (OPTIONAL)", FontSize = 10.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) };
        smLbl.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        var sysmonRow = new DockPanel();
        _txtLocalSysmon = new TextBox { MinHeight = 36, ToolTip = "Optional local Microsoft-signed Sysmon64.exe (takes priority over auto-download)" };
        var browseBtn = new Button { Content = "Browse…", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(14, 7, 14, 7), MinHeight = 36 };
        browseBtn.Click += (_, _) =>
        {
            var ofd = new OpenFileDialog { Filter = "Executable (*.exe)|*.exe|All Files (*.*)|*.*", Title = "Select Microsoft-Signed Local Sysmon Binary" };
            if (ofd.ShowDialog() == true) _txtLocalSysmon.Text = ofd.FileName;
        };
        DockPanel.SetDock(browseBtn, Dock.Right);
        sysmonRow.Children.Add(browseBtn);
        sysmonRow.Children.Add(_txtLocalSysmon);
        smBox.Children.Add(smLbl); smBox.Children.Add(sysmonRow);
        Grid.SetColumn(smBox, 0);

        var cfgBox = new StackPanel();
        var cfgLbl = new TextBlock { Text = "LOCAL SYSMON XML CONFIG OVERRIDE (OPTIONAL)", FontSize = 10.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) };
        cfgLbl.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        var sysmonCfgRow = new DockPanel();
        _txtLocalSysmonCfg = new TextBox { MinHeight = 36, ToolTip = "Optional custom Sysmon XML config (leave blank to use built-in Schema 4.90 XML)" };
        var browseCfgBtn = new Button { Content = "Browse…", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(14, 7, 14, 7), MinHeight = 36 };
        browseCfgBtn.Click += (_, _) =>
        {
            var ofd = new OpenFileDialog { Filter = "XML Config (*.xml)|*.xml|All Files (*.*)|*.*", Title = "Select Custom Sysmon XML Configuration" };
            if (ofd.ShowDialog() == true) _txtLocalSysmonCfg.Text = ofd.FileName;
        };
        DockPanel.SetDock(browseCfgBtn, Dock.Right);
        sysmonCfgRow.Children.Add(browseCfgBtn);
        sysmonCfgRow.Children.Add(_txtLocalSysmonCfg);
        cfgBox.Children.Add(cfgLbl); cfgBox.Children.Add(sysmonCfgRow);
        Grid.SetColumn(cfgBox, 2);

        overrideGrid.Children.Add(smBox);
        overrideGrid.Children.Add(cfgBox);
        entOuter.Children.Add(overrideGrid);

        _entSummary = new TextBlock { FontSize = 11.8, Margin = new Thickness(0, 8, 0, 4), TextWrapping = TextWrapping.Wrap };
        _entSummary.SetResourceReference(TextBlock.ForegroundProperty, "TextOk");
        _txtConsole = new TextBox
        {
            IsReadOnly = true, Height = 150, AcceptsReturn = true,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11,
            Text = "Enterprise Engine console ready. Toggle ON (as Admin) or click Dry-Run Audit Inside App."
        };
        _txtConsole.SetResourceReference(Control.BackgroundProperty, "BgConsole");
        _txtConsole.SetResourceReference(Control.ForegroundProperty, "TextConsole");
        entOuter.Children.Add(_entSummary);
        entOuter.Children.Add(_txtConsole);
        entCard.Child = entOuter;
        main.Children.Add(entCard);

        // 3. DISCOVERED LOGS MANAGEMENT TABLE
        var tblCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var tblSp = new StackPanel();
        var tblTitle = new TextBlock { Text = "Discovered Windows & Third-Party Logs Manager", FontSize = 15, FontWeight = FontWeights.Bold };
        tblTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var tblDesc = new TextBlock { Text = "Enable/disable monitoring per log, Select/Deselect All, Archive & Clean, or permanently Delete selected log files.", FontSize = 12, Margin = new Thickness(0, 2, 0, 10) };
        tblDesc.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        tblSp.Children.Add(tblTitle);
        tblSp.Children.Add(tblDesc);

        var actionBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        Button AddAct(string text, Action click, string style = "GlassButton")
        {
            var b = new Button { Content = text, Style = (Style)Application.Current.FindResource(style), Margin = new Thickness(0, 0, 7, 6), Padding = new Thickness(10, 5, 10, 5), FontSize = 12 };
            b.Click += (_, _) => click();
            actionBar.Children.Add(b);
            return b;
        }
        AddAct("Select All", () => { foreach (var r in _rows) { r.IsChecked = true; _checkedIds.Add(r.Source.Id); } _grid?.Items.Refresh(); });
        AddAct("Deselect All", () => { foreach (var r in _rows) { r.IsChecked = false; _checkedIds.Remove(r.Source.Id); } _checkedIds.Clear(); _grid?.Items.Refresh(); });
        AddAct("Enable Selected", () => BulkToggle(true), "PrimaryButton");
        AddAct("Disable Selected", () => BulkToggle(false));
        AddAct("Clean Selected", () => CleanRows(_rows.Where(r => r.IsChecked).ToList()), "DangerButton");
        AddAct("1-Click Clean All Visible", () => CleanRows(_rows.ToList()), "DangerButton");
        AddAct("Delete Log Files", () => DeleteSelectedLogFiles(_rows.Where(r => r.IsChecked).ToList()), "DangerButton");
        AddAct("Preview Selected", PreviewSelected);
        tblSp.Children.Add(actionBar);

        var filterBar = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        filterBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        filterBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(165) });
        filterBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(165) });
        filterBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _txtSearch = new TextBox { Margin = new Thickness(0, 0, 8, 0), ToolTip = "Search channel, filename, folder, vendor" };
        _txtSearch.TextChanged += (_, _) => ReloadTable();
        _cmbKind = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        foreach (var k in new[] { "All Types", "WindowsEventChannel", "SystemFileLog", "ThirdPartyFileLog", "PowerShellTranscript", "CrashDumpArtifact" }) _cmbKind.Items.Add(k);
        _cmbKind.SelectedIndex = 0;
        _cmbKind.SelectionChanged += (_, _) => ReloadTable();
        _cmbCategory = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        _cmbCategory.Items.Add("All Categories"); _cmbCategory.SelectedIndex = 0;
        _cmbCategory.SelectionChanged += (_, _) => ReloadTable();
        var chkWrap = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _chkEnabledOnly = new CheckBox { Content = "Enabled Only", Margin = new Thickness(4, 0, 10, 0) };
        _chkEnabledOnly.Click += (_, _) => ReloadTable();
        _chkSyncOs = new CheckBox { Content = "Sync OS Channel" };
        _chkSyncOs.SetResourceReference(Control.ForegroundProperty, "TextWarn");
        chkWrap.Children.Add(_chkEnabledOnly); chkWrap.Children.Add(_chkSyncOs);

        Grid.SetColumn(_txtSearch, 0); Grid.SetColumn(_cmbKind, 1); Grid.SetColumn(_cmbCategory, 2); Grid.SetColumn(chkWrap, 3);
        filterBar.Children.Add(_txtSearch); filterBar.Children.Add(_cmbKind); filterBar.Children.Add(_cmbCategory); filterBar.Children.Add(chkWrap);
        tblSp.Children.Add(filterBar);

        _grid = new DataGrid { ItemsSource = _rows, Height = 380 };
        _grid.Columns.Add(new DataGridCheckBoxColumn { Header = "SEL", Binding = new Binding("IsChecked") { Mode = BindingMode.TwoWay, UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged }, Width = 48 });
        var toggleCol = new DataGridTemplateColumn { Header = "ON/OFF", Width = 68 };
        var toggleFactory = new FrameworkElementFactory(typeof(CheckBox));
        toggleFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        toggleFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        toggleFactory.SetBinding(CheckBox.IsCheckedProperty, new Binding("MonitorEnabled") { Mode = BindingMode.OneWay });
        toggleFactory.AddHandler(CheckBox.ClickEvent, new RoutedEventHandler(OnRowToggleClicked));
        toggleCol.CellTemplate = new DataTemplate { VisualTree = toggleFactory };
        _grid.Columns.Add(toggleCol);
        _grid.Columns.Add(new DataGridTextColumn { Header = "NAME", Binding = new Binding("Name"), Width = 195, IsReadOnly = true });
        _grid.Columns.Add(new DataGridTextColumn { Header = "TYPE", Binding = new Binding("KindLabel"), Width = 108, IsReadOnly = true });
        _grid.Columns.Add(new DataGridTextColumn { Header = "CATEGORY", Binding = new Binding("Category"), Width = 135, IsReadOnly = true });
        _grid.Columns.Add(new DataGridTextColumn { Header = "FORMAT", Binding = new Binding("Format"), Width = 88, IsReadOnly = true });
        _grid.Columns.Add(new DataGridTextColumn { Header = "SIZE / REC", Binding = new Binding("SizeText"), Width = 120, IsReadOnly = true });
        _grid.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("StatusText"), Width = 135, IsReadOnly = true });
        _grid.Columns.Add(new DataGridTextColumn { Header = "PATH / CHANNEL", Binding = new Binding("PathOrChannel"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), MinWidth = 300, IsReadOnly = true });
        _grid.MouseDoubleClick += (_, _) =>
        {
            if (_grid.SelectedItem is SourceRowViewModel vm)
            {
                var s = vm.Source;
                var body = $"Name: {s.Name}\nType: {vm.KindLabel} ({s.Kind})\nCategory: {s.Category}\nVendor: {s.Vendor}\nFormat: {s.Format}\nDrive: {s.Drive}\n\nFull Path / Channel:\n{s.PathOrChannel}\n\nSize: {AppDialogs.FormatBytes(s.SizeBytes)} ({s.SizeBytes:N0} bytes)\nRecords: {s.RecordCount:N0}\nAccessible: {s.Accessible}\nOS Enabled: {s.OsEnabled}\nMonitor Enabled: {s.MonitorEnabled}\nRetention Stop-On-Full Hazard: {s.RetentionStopOnFull && !s.AutoBackup}\nLast Modified (UTC): {s.LastModifiedUtc?.ToString("u") ?? "—"}\nStatus Note: {s.StatusNote}";
                AppDialogs.ShowTextViewer(_owner, $"Log Source Details — {s.Name}", s.PathOrChannel, body);
            }
        };
        tblSp.Children.Add(_grid);
        tblCard.Child = tblSp;
        main.Children.Add(tblCard);

        scroll.Content = main;
        Content = scroll;

        Loaded += (_, _) => { RefreshStatusOnly(); ReloadTable(); AutoDetectEnterpriseStateAsync(); };
    }

    private void AutoDetectEnterpriseStateAsync()
    {
        if (_detectingPosture || _entBusy) return;
        _detectingPosture = true;
        _ = Task.Run(() =>
        {
            int disabledSafe = 0;
            try
            {
                _core.Posture.CollectPosture();
                (_, disabledSafe) = EnterpriseTelemetryEngine.ScanDisabledSafeChannels();
            }
            catch { }
            finally
            {
                _detectingPosture = false;
                Dispatcher.BeginInvoke(() =>
                {
                    UpdateEnterpriseBadgeVisual();
                    if (disabledSafe > 0 && !_entBusy)
                        _entSummary.Text = $"Auto-Discovery found {disabledSafe} safe Windows Event Channel(s) currently disabled — toggle ON to scan & enable maximum logging across Win 10/11/Server.";
                });
            }
        });
    }

    private void OnRowToggleClicked(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox cb && cb.DataContext is SourceRowViewModel vm)
        {
            if (!vm.Source.Accessible)
            {
                cb.IsChecked = false;
                MessageBox.Show(_owner, "This source requires Administrator privileges to monitor.", "Access Denied", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            var target = !vm.Source.MonitorEnabled;
            vm.Source.MonitorEnabled = target;
            if (_chkSyncOs.IsChecked == true && vm.Source.Kind == LogSourceKind.WindowsEventChannel)
            {
                var (ok, msg) = WindowsEventMonitor.SetChannelEnabled(vm.Source.PathOrChannel, target);
                if (ok) { vm.Source.OsEnabled = target; vm.Source.StatusNote = target ? "OS Enabled" : "OS Disabled"; }
                else MessageBox.Show(_owner, msg, "OS Channel Sync", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            _core.ReloadLiveWatchersIfMonitoring();
            _core.Audit.Record("TOGGLE_SOURCE", vm.Source.Name, "Success", $"MonitorEnabled={target}");
            RefreshStatusOnly();
            _grid.Items.Refresh();
        }
    }

    private void BulkToggle(bool enable)
    {
        var selected = _rows.Where(r => r.IsChecked).ToList();
        if (selected.Count == 0) { MessageBox.Show(_owner, "Check at least one log row first (or click Select All).", "WLMM Configure"); return; }
        int changed = 0;
        foreach (var r in selected)
        {
            if (!r.Source.Accessible && enable) continue;
            r.Source.MonitorEnabled = enable;
            if (_chkSyncOs.IsChecked == true && r.Source.Kind == LogSourceKind.WindowsEventChannel && r.Source.Accessible)
            {
                var (ok, _) = WindowsEventMonitor.SetChannelEnabled(r.Source.PathOrChannel, enable);
                if (ok) { r.Source.OsEnabled = enable; r.Source.StatusNote = enable ? "OS Enabled" : "OS Disabled"; }
            }
            changed++;
        }
        _core.ReloadLiveWatchersIfMonitoring();
        _core.Audit.Record("TOGGLE_SOURCES", $"{changed} source(s)", "Success", $"Enabled={enable}");
        ReloadTable();
    }

    private void CleanRows(List<SourceRowViewModel> targets)
    {
        if (targets.Count == 0) { MessageBox.Show(_owner, "No logs selected to clean.", "WLMM Clean"); return; }
        var (confirmed, archive, mode) = AppDialogs.ConfirmClean(_owner, targets.Count);
        if (!confirmed) return;

        var ids = targets.Select(t => t.Source.Id).ToList();
        var outcome = AppDialogs.RunCleanWithProgressDialog(_owner, _core, ids, archive, mode);
        if (outcome is not null)
        {
            foreach (var r in outcome.Results)
            {
                if (r.Status is "Cleaned" or "ArchivedAndCleaned")
                    _checkedIds.Remove(r.SourceId);
            }
            if (mode.Equals("Delete", StringComparison.OrdinalIgnoreCase))
                _core.ReloadLiveWatchersIfMonitoring();
        }
        RefreshStatusOnly();
        ReloadTable();
    }

    private void DeleteSelectedLogFiles(List<SourceRowViewModel> selected)
    {
        if (selected.Count == 0)
        {
            MessageBox.Show(_owner, "Check at least one log file row first (use the Type filter for SystemFileLog / ThirdPartyFileLog / PowerShellTranscript / CrashDumpArtifact).", "Delete Log Files");
            return;
        }

        var fileTargets = selected.Where(r => r.Source.Kind != LogSourceKind.WindowsEventChannel).ToList();
        var channelCount = selected.Count - fileTargets.Count;
        if (fileTargets.Count == 0)
        {
            MessageBox.Show(_owner,
                $"None of the {channelCount:N0} selected item(s) are standalone log files — they are Windows Event Channels.\n\nUse 'Clean Selected' to clear Windows Event Channels via wevtutil cl (deleting active .evtx backing files directly corrupts Event Viewer).",
                "Delete Log Files", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var (confirmed, archive, clearAttrs, takeOwnership, lockedPolicy) = AppDialogs.ConfirmPermanentDeleteFiles(
            _owner, fileTargets.Count, channelCount, _core.State.IsAdmin);
        if (!confirmed) return;

        var ids = fileTargets.Select(t => t.Source.Id).ToList();
        var outcome = AppDialogs.RunCleanWithProgressDialog(
            _owner,
            _core,
            ids,
            archive,
            mode: "Delete",
            clearAttributes: clearAttrs,
            takeOwnership: takeOwnership,
            lockedFilePolicy: lockedPolicy,
            removeDeleted: true,
            dialogTitleOverride: $"Deleting {fileTargets.Count:N0} Log File(s)…");
        if (outcome is not null)
        {
            foreach (var r in outcome.Results)
            {
                if (r.Status is "Cleaned" or "ArchivedAndCleaned")
                    _checkedIds.Remove(r.SourceId);
            }
            _core.ReloadLiveWatchersIfMonitoring();
        }
        RefreshStatusOnly();
        ReloadTable();
    }

    private void PreviewSelected()
    {
        if (_grid.SelectedItem is not SourceRowViewModel vm) { MessageBox.Show(_owner, "Click a row in the table first.", "Preview"); return; }
        if (vm.Source.Kind == LogSourceKind.WindowsEventChannel)
        {
            var evs = _core.State.QueryEvents(out _, sourceId: vm.Source.Id, take: 120);
            var text = evs.Count == 0 ? "(No buffered events yet for this channel. Start monitoring first.)"
                : string.Join(Environment.NewLine, evs.Select(e => $"[{e.TimestampUtc:u}] [{e.Severity}] ID={e.EventId} {e.Message}"));
            AppDialogs.ShowTextViewer(_owner, $"Channel Preview — {vm.Name}", vm.PathOrChannel, text);
        }
        else
        {
            var lines = FileLogMonitor.ReadPreviewLines(vm.PathOrChannel, 180);
            AppDialogs.ShowTextViewer(_owner, $"File Tail Preview — {vm.Name}", vm.PathOrChannel, string.Join(Environment.NewLine, lines));
        }
    }

    private void OnEnterpriseToggled(bool targetEnable)
    {
        if (_entBusy) return;

        if (targetEnable)
        {
            var sysmonNote = _chkAutoSysmon.IsChecked == true && string.IsNullOrWhiteSpace(_txtLocalSysmon.Text)
                ? "\n• Will auto-download Microsoft-signed Sysmon from live.sysinternals.com (TLS 1.2+), verify via Win32 WinVerifyTrust + SHA-256, and deploy with Built-In Enterprise XML (Schema 4.90)."
                : "";
            var autoMsg = _chkAutoOp.IsChecked == true
                ? "\n• Auto-Discovery ON: scans ALL live Windows 10/11/Server channels and enables every safe disabled /Operational, /Admin, /Audit, /Security, /Events & /Logs channel."
                : "";
            var msg = $"Apply Maximum Enterprise Telemetry Engine v5.0 inside WLMM.exe?\n\n• {EnterpriseTelemetryEngine.TargetedChannelCount} targeted DFIR/Server channels + {EnterpriseTelemetryEngine.AuditSubcategoryCount} verified GUID audit subcategories + ALL {EnterpriseTelemetryEngine.AsrRuleCount} official ASR rules + CmdLine 4688 + NTLM Audit (8004) + DC LDAP (2889) + RDP/MSI/WER + PS Forensics + SMB1 + 32 MB Firewall.{autoMsg}\n• Saves a FULL v5.0 rollback snapshot first so toggling OFF restores everything cleanly.{sysmonNote}";
            if (!AppDialogs.ConfirmAction(_owner, "Enable Maximum Enterprise Logging", msg, "Apply Now"))
            {
                UpdateEnterpriseBadgeVisual();
                return;
            }
            _ = RunEnterpriseAsync(enable: true, dryRun: false);
            return;
        }

        // Turning OFF: ALWAYS run live pre-disable check & verification BEFORE asking to confirm and reverting!
        _entBusy = true;
        _entBadge.Text = "VERIFYING…";
        _entBadge.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        _ = Task.Run(() =>
        {
            var report = _core.Posture.Engine.BuildDisableVerificationReport();
            Dispatcher.BeginInvoke(() =>
            {
                _entBusy = false;
                var activeList = report.EnabledItems.Count > 0
                    ? string.Join("\n", report.EnabledItems.Select(x => $"  ✓ {x}"))
                    : "  (None of the 6 core enterprise settings are currently active)";
                var extraList = report.ExtraActiveItems is { Count: > 0 }
                    ? "\n\nAdditional Active Telemetry / Sensors:\n" + string.Join("\n", report.ExtraActiveItems.Select(x => $"  • {x}"))
                    : "";
                var msg = $"Pre-Disable Verification ({report.EnabledCoreCount}/{report.TotalCoreCount} core active):\n{activeList}{extraList}\n\n{report.ActionSummary}";
                var (confirmed, uninstallSysmon) = AppDialogs.ConfirmDisableEnterprise(
                    _owner,
                    "Verify & Turn Off Maximum Logging",
                    msg,
                    report.SysmonServiceName,
                    defaultUninstallSysmon: true);
                if (!confirmed)
                {
                    UpdateEnterpriseBadgeVisual();
                    return;
                }
                _ = RunEnterpriseAsync(enable: false, dryRun: false, uninstallSysmon: uninstallSysmon);
            });
        });
    }

    private async Task RunEnterpriseAsync(bool enable, bool dryRun, bool uninstallSysmon = false)
    {
        _entBusy = true;
        _txtConsole.Clear();
        _entBadge.Text = "RUNNING…";
        var sampleStr = _cmbSample.SelectedItem?.ToString() ?? "2";
        var req = new EnterpriseApplyRequest
        {
            Enable = enable,
            DryRun = dryRun,
            UninstallSysmonOnDisable = uninstallSysmon,
            RetentionMode = _cmbRetention.SelectedItem?.ToString() ?? "Circular",
            AsrAction = _cmbAsr.SelectedItem?.ToString() ?? "AuditMode",
            DefenderSampleConsent = sampleStr.StartsWith('0') ? 0 : sampleStr.StartsWith('1') ? 1 : 2,
            IncludeAllowedFirewall = _chkFwAllow.IsChecked == true,
            AutoEnableSafeOperational = _chkAutoOp.IsChecked == true,
            IncludeNoisyFilteringAudit = _chkNoisyFilter.IsChecked == true,
            EnableSysmonInstall = _chkAutoSysmon.IsChecked == true,
            SysmonLocalExe = _txtLocalSysmon.Text.Trim(),
            SysmonLocalConfig = _txtLocalSysmonCfg.Text.Trim()
        };

        var (ok, _, summary) = await _core.Posture.RunEngineAsync(req, CancellationToken.None);
        _entBusy = false;
        UpdateEnterpriseBadgeVisual();
        _entSummary.Text = (ok ? "✓ " : "⚠ ") + summary;
    }

    private void UpdateEnterpriseBadgeVisual()
    {
        _entToggle.IsOn = _core.State.EnterpriseLoggingActive;
        if (_entBusy)
        {
            _entBadge.Text = "RUNNING…";
            _entBadge.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
            return;
        }
        var label = _core.State.EnterpriseStatusLabel;
        _entBadge.Text = label;
        _entBadge.SetResourceReference(TextBlock.ForegroundProperty,
            label.StartsWith("ACTIVE") ? "TextOk"
            : label.StartsWith("PARTIAL") ? "TextWarn"
            : "TextMuted");
    }

    public void RefreshThemeElements() => UpdateEnterpriseBadgeVisual();

    public void AppendEngineStep(object payload)
    {
        string line = payload switch
        {
            EnterpriseTelemetryEngine.StepEvent s => $"[{s.Status,-13}] [{s.Section}] {s.Item}{(string.IsNullOrEmpty(s.Detail) ? "" : " — " + s.Detail)}",
            _ => payload.ToString() ?? ""
        };
        _txtConsole.AppendText(line + Environment.NewLine);
        _txtConsole.ScrollToEnd();
    }

    private void SaveScriptCopy()
    {
        var sfd = new SaveFileDialog { FileName = "WLMM-Enterprise-Telemetry-Engine.ps1", Filter = "PowerShell Script (*.ps1)|*.ps1" };
        if (sfd.ShowDialog() == true)
        {
            File.WriteAllText(sfd.FileName, _core.Posture.GetEmbeddedScriptText());
            MessageBox.Show(_owner, $"Saved embedded script to:\n{sfd.FileName}", "Saved Inside WLMM");
        }
    }

    public void RefreshStatusOnly()
    {
        var sc = _core.State.ScanProgress;
        _deepScanOrb.SetMode(sc.IsScanning ? GlassyOrbButton.OrbMode.Scanning : GlassyOrbButton.OrbMode.Idle, isDeepScanOnly: true);
        _deepScanOrb.SetProgress(sc.PercentEstimate, sc.IsScanning, isMonitoring: false);
        _scanStatus.Text = $"Stage: {sc.Stage}" + (sc.CompletedUtc.HasValue ? $" · Completed {sc.CompletedUtc.Value.LocalDateTime:G}" : "");
        _scanBar.Value = Math.Clamp(sc.PercentEstimate, 0, 100);
        var hdrNote = sc.HeadersTotal > 0 ? $"   Headers: {sc.HeadersInspected:N0}/{sc.HeadersTotal:N0}" : "";
        _scanMeta.Text = $"OS Drive ({DriveDeepScanner.GetWindowsSystemDriveRoot()}): {sc.DrivesCompleted}/{sc.DrivesTotal}   Folders: {sc.FoldersScanned:N0}   Files: {sc.FilesInspected:N0}   Channels: {sc.ChannelsFound:N0} ({sc.ChannelsAccessible:N0} ok)   Artifacts: {sc.FileArtifactsFound:N0}{hdrNote}   Denied: {sc.AccessDeniedCount:N0}";
        _btnStartMon.Content = _core.State.Phase switch
        {
            MonitoringPhase.Monitoring => "Stop Monitoring",
            MonitoringPhase.Scanning => "Cancel Scan",
            _ => "Start Monitoring Now"
        };
        _scanPath.Text = DataGridReadability.ToSingleLine(sc.IsScanning
            ? sc.CurrentPath
            : sc.Stage == "Error"
                ? $"Scan error: {sc.ErrorMessage}"
                : sc.Stage == "Complete"
                    ? (_core.State.Phase == MonitoringPhase.Monitoring
                        ? "Live monitoring is ACTIVE."
                        : "Scan complete (scan only). Click 'Start Monitoring Now' or Live Dashboard → Start to begin live monitoring.")
                    : "Ready. Click Deep Scan to discover all Windows & third-party logs.");
        _scanPath.ToolTip = sc.Stage == "Error" ? sc.ErrorMessage : (string.IsNullOrWhiteSpace(sc.CurrentPath) ? null : sc.CurrentPath);
        UpdateEnterpriseBadgeVisual();
    }

    public void ReloadTable()
    {
        if (_reloading) return;
        _reloading = true;
        try
        {
            foreach (var existing in _rows)
            {
                if (existing.IsChecked) _checkedIds.Add(existing.Source.Id);
                else _checkedIds.Remove(existing.Source.Id);
            }

            var all = _core.State.GetSources();
            var cats = all.Select(s => s.Category).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(c => c).ToList();
            var curCat = _cmbCategory.SelectedItem?.ToString() ?? "All Categories";
            if (_cmbCategory.Items.Count != cats.Count + 1)
            {
                _cmbCategory.Items.Clear();
                _cmbCategory.Items.Add("All Categories");
                foreach (var c in cats) _cmbCategory.Items.Add(c);
                _cmbCategory.SelectedItem = cats.Contains(curCat) ? curCat : "All Categories";
            }

            IEnumerable<DiscoveredLogSource> q = all;
            var kind = _cmbKind.SelectedItem?.ToString() ?? "All Types";
            if (kind != "All Types") q = q.Where(s => s.Kind.ToString() == kind);
            var cat = _cmbCategory.SelectedItem?.ToString() ?? "All Categories";
            if (cat != "All Categories") q = q.Where(s => s.Category == cat);
            if (_chkEnabledOnly.IsChecked == true) q = q.Where(s => s.MonitorEnabled);
            var term = _txtSearch.Text.Trim();
            if (!string.IsNullOrEmpty(term))
                q = q.Where(s => s.Name.Contains(term, StringComparison.OrdinalIgnoreCase) || s.PathOrChannel.Contains(term, StringComparison.OrdinalIgnoreCase) || s.Vendor.Contains(term, StringComparison.OrdinalIgnoreCase));

            var list = q.ToList();
            _rows = list.Select(s => new SourceRowViewModel { Source = s, IsChecked = _checkedIds.Contains(s.Id) }).ToList();
            _grid.ItemsSource = _rows;
            _countSummary.Text = $"{all.Count:N0} total discovered · {list.Count:N0} shown · {all.Count(s => s.MonitorEnabled):N0} enabled";
        }
        finally
        {
            _reloading = false;
        }
    }
}
