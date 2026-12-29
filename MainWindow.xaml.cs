using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Wlm.Backend;
using Wlm.Views;

namespace Wlm;

public partial class MainWindow : Window
{
    private readonly WlmCore _core;
    private readonly DashboardView _dashboard;
    private readonly ConfigureView _configure;
    private readonly LiveEventsView _events;
    private readonly NetworkLogsView _networkLogs;
    private readonly ArtifactsView _artifacts;
    private readonly ThreatsView _threats;
    private readonly IntelligenceView _intelligence;
    private readonly DfirHuntView _dfir;
    private readonly PostureView _posture;
    private readonly AnalyticsView _analytics;
    private readonly RetentionView _retention;
    private readonly SettingsView _settings;
    private readonly DispatcherTimer _uiTimer;
    private string _activeRoute = "dashboard";
    private bool _playedCloseSound;
    private int _uiRefreshQueued;
    private int _netInstantQueued;
    private int _bellRingQueued;
    private int _bellPendingUrgent;
    private int _lastOpenAlertCount;

    public MainWindow(WlmCore core)
    {
        InitializeComponent();
        _core = core;
        Controls.CountryFlagUi.Bind(_core.TrackingDb);

        _dashboard = new DashboardView(_core, this, Navigate);
        _configure = new ConfigureView(_core, this);
        _events = new LiveEventsView(_core, this);
        _networkLogs = new NetworkLogsView(_core, this);
        _artifacts = new ArtifactsView(_core, this);
        _threats = new ThreatsView(_core, this);
        _intelligence = new IntelligenceView(_core, this, Navigate);
        _dfir = new DfirHuntView(_core, this);
        _posture = new PostureView(_core, Navigate);
        _analytics = new AnalyticsView(_core);
        _retention = new RetentionView(_core, this);
        _settings = new SettingsView(_core, this);

        TopToken.Text = _core.State.IsAdmin ? "ADMIN" : "STANDARD";
        TopToken.SetResourceReference(TextBlock.ForegroundProperty, _core.State.IsAdmin ? "TextEmeraldVal" : "TextWarn");
        BtnElevate.Visibility = _core.State.IsAdmin ? Visibility.Collapsed : Visibility.Visible;

        ThemeToggle.SyncWithoutEvent(Controls.ThemeManager.IsLight);
        ThemeToggle.Toggled += OnThemeToggled;
        Controls.ThemeManager.ThemeChanged += OnThemeChanged;
        LocalizationService.LanguageChanged += OnLanguageChanged;
        AlertBell.SetMuted(!_core.State.Settings.EnableAlertBellSound);
        UpdateAlertBellTooltip(0);
        ApplyLocalization();

        ViewHost.Content = _dashboard;

        // Subscribe directly to in-process events (ZERO network / ZERO SSE!)
        _core.State.UiEvent += OnBackendEvent;

        _uiTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(900) };
        _uiTimer.Tick += (_, _) => UpdateChromeAndActive();
        _uiTimer.Start();

        Loaded += (_, _) =>
        {
            UpdatePostureBadge();
            Controls.SoundFx.PlayStartupAsync(_core.State.Settings.EnableSoundEffects);
        };
        StateChanged += OnWindowStateChanged;
        Closing += (_, _) =>
        {
            if (!_playedCloseSound)
            {
                _playedCloseSound = true;
                Controls.SoundFx.PlayShutdownSync(_core.State.Settings.EnableSoundEffects);
            }
        };
        Closed += (_, _) =>
        {
            _uiTimer.Stop();
            _core.State.UiEvent -= OnBackendEvent;
            Controls.ThemeManager.ThemeChanged -= OnThemeChanged;
            LocalizationService.LanguageChanged -= OnLanguageChanged;
        };
        OnWindowStateChanged(this, EventArgs.Empty);
    }

    private void OnThemeToggled(bool isLight)
    {
        Controls.ThemeManager.Apply(isLight);
        _core.State.Settings.ThemeMode = isLight ? "Light" : "Dark";
        _core.State.SaveSettings(_core.State.Settings);
        _core.Audit.Record("THEME_SWITCH", _core.State.Settings.ThemeMode, "Success");
    }

    private void OnThemeChanged(bool isLight)
    {
        ThemeToggle.SyncWithoutEvent(isLight);
        UpdateChromeAndActive();
        _dashboard.RedrawThemeElements();
        _configure.RefreshThemeElements();
        if (_activeRoute == "artifacts") _artifacts.Refresh();
        else if (_activeRoute == "analytics") _analytics.Refresh();
        else if (_activeRoute == "intelligence") _intelligence.RefreshThemeElements();
        else if (_activeRoute == "network") _networkLogs.RefreshThemeElements();
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Maximized)
        {
            // Prevent borderless WindowChrome off-screen bleed when maximized on Windows
            ShellGrid.Margin = new Thickness(18, 18, 18, 18);
            BtnWinMax.Content = "\uE923"; // Restore glyph
            BtnWinMax.ToolTip = "Restore";
        }
        else
        {
            ShellGrid.Margin = new Thickness(12);
            BtnWinMax.Content = "\uE922"; // Maximize glyph
            BtnWinMax.ToolTip = "Maximize";
        }
    }

    private void OnBackendEvent(string type, object payload)
    {
        // Filter irrelevant high-frequency events BEFORE touching the WPF UI Dispatcher!
        if (type == "enterprise_log")
        {
            Dispatcher.BeginInvoke(() => _configure.AppendEngineStep(payload));
            return;
        }
        if (type == "alert_new")
        {
            var isUrgent = payload is ThreatAlert ta && ta.Severity is "Critical" or "High";
            Controls.SoundFx.PlayAlertBellAsync(_core.State.Settings.EnableAlertBellSound, isUrgent);
            if (isUrgent) Interlocked.Exchange(ref _bellPendingUrgent, 1);
            if (Interlocked.CompareExchange(ref _bellRingQueued, 1, 0) == 0)
            {
                Dispatcher.BeginInvoke(() =>
                {
                    try
                    {
                        var urgent = Interlocked.Exchange(ref _bellPendingUrgent, 0) == 1;
                        var openAlerts = _core.State.GetOpenAlertCount();
                        _lastOpenAlertCount = openAlerts;
                        TopAlerts.Text = openAlerts.ToString("N0");
                        BadgeAlerts.Text = openAlerts.ToString();
                        AlertBell.SetHasOpenAlerts(openAlerts > 0);
                        AlertBell.SetMuted(!_core.State.Settings.EnableAlertBellSound);
                        AlertBell.Ring(urgent);
                        UpdateAlertBellTooltip(openAlerts);
                    }
                    finally
                    {
                        Interlocked.Exchange(ref _bellRingQueued, 0);
                    }
                });
            }
            return;
        }
        if (type == "network_event")
        {
            if (Interlocked.CompareExchange(ref _netInstantQueued, 1, 0) == 0)
            {
                var latestNetEv = payload as UnifiedLogEvent;
                Dispatcher.BeginInvoke(() =>
                {
                    try
                    {
                        BadgeNetLogs.Text = _core.State.GetNetworkSummary().Total.ToString();
                        if (_activeRoute == "network")
                            _networkLogs.OnInstantNetworkEvent(latestNetEv);
                    }
                    finally
                    {
                        Interlocked.Exchange(ref _netInstantQueued, 0);
                    }
                });
            }
            return;
        }
        if (type == "events_cleared")
        {
            Dispatcher.BeginInvoke(() =>
            {
                _dashboard.OnEventsCleared();
                _events.RefreshLive(force: true);
                _networkLogs.RefreshLive(force: true);
                _analytics.RefreshIfChanged(force: true);
                UpdateChromeAndActive();
            });
            return;
        }
        if (type is not ("scan_progress" or "sources_updated" or "status" or "phase"))
            return;

        // Coalesce burst refreshes into ONE queued Dispatcher frame so UI NEVER hangs
        if (Interlocked.CompareExchange(ref _uiRefreshQueued, 1, 0) != 0)
            return;

        var needsTable = type is "sources_updated" or "status" or "phase";
        Dispatcher.BeginInvoke(() =>
        {
            try
            {
                if (needsTable)
                {
                    UpdateChromeAndActive();
                    if (_activeRoute == "configure") _configure.ReloadTable();
                    if (_activeRoute == "artifacts") _artifacts.RefreshIfChanged();
                    if (_activeRoute == "posture" && type == "status") _posture.Refresh();
                    if (type is "sources_updated" or "status") UpdatePostureBadge();
                }
                else
                {
                    if (_activeRoute == "configure") _configure.RefreshStatusOnly();
                    else if (_activeRoute == "dashboard") _dashboard.Refresh();
                }
            }
            finally
            {
                Interlocked.Exchange(ref _uiRefreshQueued, 0);
            }
        });
    }

    private void UpdateChromeAndActive()
    {
        // Dynamically adapt UI refresh rate to system load (ECO 950ms -> BALANCED 1600ms -> PROTECT 2600ms)
        var targetMs = _core.State.Governor.UiRefreshIntervalMs;
        if ((int)_uiTimer.Interval.TotalMilliseconds != targetMs)
            _uiTimer.Interval = TimeSpan.FromMilliseconds(targetMs);

        var st = _core.State.BuildStatus();
        TopEps.Text = st.EventsPerSecond.ToString("0.0");
        TopSources.Text = st.TotalSources.ToString("N0");
        TopAlerts.Text = st.OpenAlertsCount.ToString("N0");
        _lastOpenAlertCount = st.OpenAlertsCount;
        AlertBell.SetHasOpenAlerts(st.OpenAlertsCount > 0);
        AlertBell.SetMuted(!_core.State.Settings.EnableAlertBellSound);
        UpdateAlertBellTooltip(st.OpenAlertsCount);
        BadgeSources.Text = st.TotalSources.ToString();
        BadgeEvents.Text = st.TotalEventsBuffered.ToString();
        BadgeNetLogs.Text = _core.State.GetNetworkSummary().Total.ToString();
        BadgeArtifacts.Text = st.ThirdPartyArtifactsCount.ToString();
        BadgeAlerts.Text = st.OpenAlertsCount.ToString();

        PhaseLabel.Text = LocalizationService.FormatPhase(st.Phase);
        if (st.Phase == "Monitoring")
        {
            var em = Controls.ThemeManager.IsLight ? Color.FromRgb(5, 150, 105) : Color.FromRgb(52, 211, 153);
            PhasePill.Background = new SolidColorBrush(Color.FromArgb(Controls.ThemeManager.IsLight ? (byte)32 : (byte)40, em.R, em.G, em.B));
            PhasePill.BorderBrush = new SolidColorBrush(Color.FromArgb(120, em.R, em.G, em.B));
            PhaseLabel.SetResourceReference(TextBlock.ForegroundProperty, "TextOk");
            LiveDot.Fill = new SolidColorBrush(em);
        }
        else if (st.Phase == "Scanning")
        {
            var cy = Controls.ThemeManager.IsLight ? Color.FromRgb(2, 132, 199) : Color.FromRgb(34, 211, 238);
            PhasePill.Background = new SolidColorBrush(Color.FromArgb(Controls.ThemeManager.IsLight ? (byte)32 : (byte)40, cy.R, cy.G, cy.B));
            PhasePill.BorderBrush = new SolidColorBrush(Color.FromArgb(120, cy.R, cy.G, cy.B));
            PhaseLabel.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
            LiveDot.Fill = new SolidColorBrush(cy);
        }
        else
        {
            PhasePill.SetResourceReference(Border.BackgroundProperty, "BgSubtle");
            PhasePill.SetResourceReference(Border.BorderBrushProperty, "BorderButton");
            PhaseLabel.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            LiveDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, "TextDim");
        }

        if (_activeRoute == "dashboard") _dashboard.Refresh(st);
        else if (_activeRoute == "configure") _configure.RefreshStatusOnly();
        else if (_activeRoute == "events") _events.RefreshLive();
        else if (_activeRoute == "network") _networkLogs.RefreshLive();
        else if (_activeRoute == "artifacts") _artifacts.RefreshIfChanged();
        else if (_activeRoute == "threats") _threats.RefreshAlertsIfChanged();
        else if (_activeRoute == "intelligence") _intelligence.Refresh();
        else if (_activeRoute == "analytics") _analytics.RefreshIfChanged();
        else if (_activeRoute == "retention") _retention.RefreshIfChanged();
        else if (_activeRoute == "settings") _settings.Refresh();

        var (riskScore, riskLevel) = _core.Intelligence.GetCachedBadgeMetrics();
        BadgeRisk.Text = riskScore.ToString();
        BadgeRisk.SetResourceReference(TextBlock.ForegroundProperty,
            riskLevel is "CRITICAL" or "HIGH" ? "TextRoseVal"
            : riskLevel == "ELEVATED" ? "TextAmberVal"
            : "TextCyanVal");
    }

    private void UpdatePostureBadge()
    {
        _ = Task.Run(() =>
        {
            try
            {
                var p = _core.Posture.CollectPosture();
                Dispatcher.BeginInvoke(() => BadgeScore.Text = $"{p.ComplianceScore}%");
            }
            catch { }
        });
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (ViewHost is null) return;
        if (sender is RadioButton rb && rb.Tag is string key)
            SwitchView(key);
    }

    public void Navigate(string key)
    {
        var rb = key switch
        {
            "configure" => NavConfigure,
            "events" => NavEvents,
            "network" => NavNetwork,
            "artifacts" => NavArtifacts,
            "threats" => NavThreats,
            "intelligence" => NavIntelligence,
            "dfir" => NavDfir,
            "posture" => NavPosture,
            "analytics" => NavAnalytics,
            "retention" => NavRetention,
            "settings" => NavSettings,
            _ => NavDashboard
        };
        rb.IsChecked = true;
    }

    private void SwitchView(string key)
    {
        _activeRoute = key;
        switch (key)
        {
            case "configure": PageTitle.Text = LocalizationService.T("title.configure"); ViewHost.Content = _configure; _configure.ReloadTable(); _configure.RefreshStatusOnly(); break;
            case "events": PageTitle.Text = LocalizationService.T("title.events"); ViewHost.Content = _events; _events.RefreshLive(force: true); break;
            case "network": PageTitle.Text = LocalizationService.T("title.network"); ViewHost.Content = _networkLogs; _networkLogs.RefreshLive(force: true); break;
            case "artifacts": PageTitle.Text = LocalizationService.T("title.artifacts"); ViewHost.Content = _artifacts; _artifacts.Refresh(); break;
            case "threats": PageTitle.Text = LocalizationService.T("title.threats"); ViewHost.Content = _threats; _threats.Refresh(); break;
            case "intelligence": PageTitle.Text = LocalizationService.T("title.intelligence"); ViewHost.Content = _intelligence; _intelligence.Refresh(); break;
            case "dfir": PageTitle.Text = LocalizationService.T("title.dfir"); ViewHost.Content = _dfir; _dfir.Refresh(); break;
            case "posture": PageTitle.Text = LocalizationService.T("title.posture"); ViewHost.Content = _posture; _posture.Refresh(); break;
            case "analytics": PageTitle.Text = LocalizationService.T("title.analytics"); ViewHost.Content = _analytics; _analytics.Refresh(); break;
            case "retention": PageTitle.Text = LocalizationService.T("title.retention"); ViewHost.Content = _retention; _retention.Refresh(); break;
            case "settings": PageTitle.Text = LocalizationService.T("title.settings"); ViewHost.Content = _settings; _settings.Refresh(); break;
            default: PageTitle.Text = LocalizationService.T("title.dashboard"); ViewHost.Content = _dashboard; _dashboard.Refresh(); break;
        }
    }

    private void BtnElevate_Click(object sender, RoutedEventArgs e) => RelaunchElevated(this, _core);

    public static void RelaunchElevated(Window owner, WlmCore core)
    {
        if (core.State.IsAdmin) { MessageBox.Show(owner, "WLMM is already running as Administrator.", "Elevation"); return; }
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe)) return;
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory });
            core.Audit.Record("ELEVATE_UAC", exe, "Triggered", "Launched elevated WLMM.exe instance.");
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            MessageBox.Show(owner, $"Elevation cancelled or failed:\n{ex.Message}", "UAC Elevation", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public const string DeveloperGitHubUrl = "https://github.com/xpert4cyber";
    public const string DeveloperDonateUrl = "https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G";

    private void BtnGitHub_Click(object sender, RoutedEventArgs e) => OpenExternalUrl(this, DeveloperGitHubUrl);
    private void BtnDonate_Click(object sender, RoutedEventArgs e) => OpenExternalUrl(this, DeveloperDonateUrl);

    public static void OpenExternalUrl(Window owner, string url)
    {
        // Strict allowlist: only hardcoded HTTPS developer & donation URLs may launch the OS browser
        if (url is not (DeveloperGitHubUrl or DeveloperDonateUrl)) return;
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(owner, $"Could not open link:\n{url}\n\n{ex.Message}", "Open Link", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void UpdateAlertBellTooltip(int openCount)
    {
        var bellState = _core.State.Settings.EnableAlertBellSound ? "ON" : "MUTED";
        TopAlertsHost.ToolTip = $"Open Threat Alerts: {openCount:N0} · Mini Bell Sound: {bellState}\nLeft-click: open Threat Detection · Right-click: mute/unmute bell";
    }

    public void RingAlertBellPreview(bool urgent = false)
    {
        AlertBell.Ring(urgent);
        Controls.SoundFx.PreviewAlertBell(urgent);
    }

    public void SyncAlertBellState()
    {
        AlertBell.SetMuted(!_core.State.Settings.EnableAlertBellSound);
        _settings.SyncAlertBellCheckbox();
        UpdateAlertBellTooltip(_lastOpenAlertCount);
    }

    private void TopAlerts_Click(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        Navigate("threats");
    }

    private void TopAlerts_RightClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        e.Handled = true;
        var s = _core.State.Settings;
        s.EnableAlertBellSound = !s.EnableAlertBellSound;
        _core.State.SaveSettings(s);
        AlertBell.SetMuted(!s.EnableAlertBellSound);
        _settings.SyncAlertBellCheckbox();
        UpdateAlertBellTooltip(_lastOpenAlertCount);
        _core.Audit.Record("TOGGLE_ALERT_BELL", s.EnableAlertBellSound ? "Unmuted" : "Muted", "Success");
        if (s.EnableAlertBellSound)
        {
            AlertBell.Ring(urgent: false);
            Controls.SoundFx.PreviewAlertBell(urgent: false);
        }
    }

    private void OnLanguageChanged(string _) => Dispatcher.BeginInvoke(ApplyLocalization);

    private void ApplyLocalization()
    {
        ShellGrid.FlowDirection = LocalizationService.ActiveFlowDirection;
        BrandSubtitle.Text = LocalizationService.T("app.subtitle");
        LblMenu.Text = LocalizationService.T("nav.menu");
        NavDashboardText.Text = $"◈  {LocalizationService.T("nav.dashboard")}";
        NavConfigureText.Text = $"⚙  {LocalizationService.T("nav.configure")}";
        NavEventsText.Text = $"≡  {LocalizationService.T("nav.events")}";
        NavNetworkText.Text = $"◎  {LocalizationService.T("nav.network")}";
        NavArtifactsText.Text = $"▤  {LocalizationService.T("nav.artifacts")}";
        NavThreatsText.Text = $"⚠  {LocalizationService.T("nav.threats")}";
        NavIntelligenceText.Text = $"◉  {LocalizationService.T("nav.intelligence")}";
        NavDfirText.Text = $"⊞  {LocalizationService.T("nav.dfir")}";
        NavPostureText.Text = $"✓  {LocalizationService.T("nav.posture")}";
        NavAnalyticsText.Text = $"▮  {LocalizationService.T("nav.analytics")}";
        NavRetentionText.Text = $"◫  {LocalizationService.T("nav.retention")}";
        NavSettingsText.Text = $"✦  {LocalizationService.T("nav.settings")}";

        LblDevBy.Text = LocalizationService.T("footer.dev");
        LblLicense.Text = LocalizationService.T("footer.license");
        BtnGitHub.Content = LocalizationService.T("footer.github");
        BtnDonate.Content = $"♥ {LocalizationService.T("footer.donate")}";
        LblEngineActive.Text = $"● {LocalizationService.T("footer.engine")}";
        BtnElevate.Content = $"🔒 {LocalizationService.T("footer.elevate")}";

        TopEpsLbl.Text = LocalizationService.T("top.eps");
        TopSourcesLbl.Text = LocalizationService.T("top.sources");
        TopAlertsLbl.Text = LocalizationService.T("top.alerts");
        TopTokenLbl.Text = LocalizationService.T("top.token");
        TopToken.Text = _core.State.IsAdmin ? LocalizationService.T("top.admin") : LocalizationService.T("top.standard");
        LblLangBadge.Text = LocalizationService.ShortBadge;
        BtnLang.ToolTip = LocalizationService.T("top.lang_tip");
        BtnWinMin.ToolTip = LocalizationService.T("win.min");
        BtnWinMax.ToolTip = WindowState == WindowState.Maximized ? LocalizationService.T("win.restore") : LocalizationService.T("win.max");
        BtnWinClose.ToolTip = LocalizationService.T("win.close");

        PageTitle.Text = LocalizationService.T($"title.{_activeRoute}");
        PhaseLabel.Text = LocalizationService.FormatPhase(_core.State.Phase.ToString());
        _settings.SyncLanguageSelection();
        if (_activeRoute == "network") _networkLogs.UpdateDbHeader();
    }

    private void BtnLang_Click(object sender, RoutedEventArgs e)
    {
        var menu = new ContextMenu
        {
            PlacementTarget = BtnLang,
            Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom
        };
        menu.SetResourceReference(Control.BackgroundProperty, "BgComboPopup");
        menu.SetResourceReference(Control.BorderBrushProperty, "BorderComboPopup");
        menu.SetResourceReference(Control.ForegroundProperty, "TextMain");

        foreach (var opt in LocalizationService.Languages)
        {
            var isCur = string.Equals(LocalizationService.SelectedPreference, opt.Code, StringComparison.OrdinalIgnoreCase);
            var row = new DockPanel { LastChildFill = true, MinWidth = 236 };
            if (isCur)
            {
                var dot = new TextBlock
                {
                    Text = "●",
                    FontSize = 9,
                    Margin = new Thickness(12, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };
                dot.SetResourceReference(TextBlock.ForegroundProperty, "AccentCyan");
                DockPanel.SetDock(dot, Dock.Right);
                row.Children.Add(dot);
            }
            var left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (!string.IsNullOrEmpty(opt.IsoFlag))
            {
                var fe = Controls.CountryFlagUi.BuildFlagElement(opt.IsoFlag, 20, 13, new Thickness(0, 0, 9, 0));
                if (fe is not null) left.Children.Add(fe);
            }
            else
            {
                var globe = new TextBlock
                {
                    Text = "\uE774",
                    FontFamily = new FontFamily("Segoe MDL2 Assets"),
                    FontSize = 13,
                    Width = 20,
                    TextAlignment = TextAlignment.Center,
                    Margin = new Thickness(0, 0, 9, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };
                globe.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
                left.Children.Add(globe);
            }
            var lbl = new TextBlock
            {
                Text = opt.Code == "auto" ? opt.NativeName : $"{opt.NativeName}  ({opt.EnglishName})",
                FontSize = 12.2,
                FontWeight = isCur ? FontWeights.Bold : FontWeights.Normal,
                VerticalAlignment = VerticalAlignment.Center
            };
            lbl.SetResourceReference(TextBlock.ForegroundProperty, isCur ? "TextInfo" : "TextMain");
            left.Children.Add(lbl);
            row.Children.Add(left);

            var mi = new MenuItem { Header = row, Tag = opt.Code };
            var code = opt.Code;
            mi.Click += (_, _) => SelectLanguage(code);
            menu.Items.Add(mi);
            if (opt.Code == "auto") menu.Items.Add(new Separator());
        }
        menu.IsOpen = true;
    }

    public void SelectLanguage(string code)
    {
        _core.State.Settings.UiLanguage = code;
        _core.State.SaveSettings(_core.State.Settings);
        LocalizationService.Apply(code);
        _core.Audit.Record("LANGUAGE_SWITCH", code, "Success", $"Active={LocalizationService.ActiveCode}, RTL={LocalizationService.IsRtl}");
    }

    private void WinMin_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void WinMax_Click(object sender, RoutedEventArgs e) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void WinClose_Click(object sender, RoutedEventArgs e) => Close();
}
