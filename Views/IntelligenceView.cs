using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Wlm.Backend;
using Wlm.Controls;

namespace Wlm.Views;

/// <summary>
/// 100% local, explainable SOC Intelligence Hub (Dark &amp; Light Glass aware):
///   - Composite Risk Score (0..100) + Risk Level
///   - Actionable Prioritized Recommendations
///   - Multi-Stage MITRE ATT&amp;CK Kill-Chain Correlated Incidents
///   - Safely Decoded Base64 / High-Entropy Obfuscated Payloads
///   - Statistical Welford Z-Score Anomalies, Novelty &amp; Off-Hours Activity
///   - Template-Based Root-Cause Noise Clusters &amp; Signal-to-Noise Ratio
/// </summary>
public sealed class IntelligenceView : UserControl
{
    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly Action<string> _navigate;
    private readonly TextBlock _riskVal, _riskLvl, _chainsVal, _anomsVal, _decVal, _snrVal, _baseNote;
    private readonly ProgressBar _riskBar;
    private readonly StackPanel _recsPanel, _chainsPanel;
    private readonly DataGrid _dgDecoded, _dgAnomalies, _dgClusters;
    private PostureSnapshot? _cachedPosture;
    private bool _postureRefreshing;
    private string _lastFp = "";

    public IntelligenceView(WlmCore core, Window owner, Action<string> navigate)
    {
        _core = core;
        _owner = owner;
        _navigate = navigate;

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 14), Background = Brushes.Transparent };
        var main = new StackPanel();

        // Header + Refresh
        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };
        var hLeft = new StackPanel();
        var hTitle = new TextBlock { Text = "Threat Intelligence & Correlation", FontSize = 15.5, FontWeight = FontWeights.Bold };
        hTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _baseNote = new TextBlock { FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Text = "Welford online baselining, safe Base64 UTF-16LE decoder, Shannon entropy & MITRE kill-chain correlation active." };
        _baseNote.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
        hLeft.Children.Add(hTitle);
        hLeft.Children.Add(_baseNote);
        var refBtn = new Button { Content = "Analyze Now", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(14, 6, 14, 6) };
        refBtn.Click += (_, _) => { RefreshPostureAsync(); Refresh(); };
        DockPanel.SetDock(refBtn, Dock.Right);
        hdr.Children.Add(refBtn);
        hdr.Children.Add(hLeft);
        main.Children.Add(hdr);

        // Top KPI Row
        var kRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        for (int i = 0; i < 5; i++) kRow.ColumnDefinitions.Add(new ColumnDefinition());
        Border MakeKpi(int col, string lbl, string colorKey, out TextBlock valTb, out TextBlock? subTb)
        {
            var b = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(col == 0 ? 0 : 10, 0, 0, 0), Padding = new Thickness(14, 12, 14, 12) };
            var sp = new StackPanel();
            var lTb = new TextBlock { Text = lbl, FontSize = 10, FontWeight = FontWeights.Bold };
            lTb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            valTb = new TextBlock { Text = "0", FontSize = 26, FontWeight = FontWeights.ExtraBold, FontFamily = new FontFamily("Cascadia Mono, Consolas"), Margin = new Thickness(0, 4, 0, 0) };
            valTb.SetResourceReference(TextBlock.ForegroundProperty, colorKey);
            sp.Children.Add(lTb); sp.Children.Add(valTb);
            if (col == 0)
            {
                subTb = new TextBlock { Text = "LOW", FontSize = 10.5, FontWeight = FontWeights.ExtraBold, Margin = new Thickness(0, 2, 0, 0) };
                subTb.SetResourceReference(TextBlock.ForegroundProperty, "TextEmeraldVal");
                sp.Children.Add(subTb);
            }
            else subTb = null;
            b.Child = sp; Grid.SetColumn(b, col); return b;
        }
        kRow.Children.Add(MakeKpi(0, "RISK SCORE", "TextEmeraldVal", out _riskVal, out var rLvl));
        _riskLvl = rLvl!;
        kRow.Children.Add(MakeKpi(1, "ATTACK CHAINS", "TextRoseVal", out _chainsVal, out _));
        kRow.Children.Add(MakeKpi(2, "ANOMALIES / NOVELTY", "TextAmberVal", out _anomsVal, out _));
        kRow.Children.Add(MakeKpi(3, "DECODED PAYLOADS", "TextInfo", out _decVal, out _));
        kRow.Children.Add(MakeKpi(4, "SIGNAL-TO-NOISE", "TextCyanVal", out _snrVal, out _));
        main.Children.Add(kRow);

        _riskBar = new ProgressBar { Maximum = 100, Height = 8, Margin = new Thickness(0, 0, 0, 14) };
        main.Children.Add(_riskBar);

        // Recommendations + Kill-Chain Correlated Incidents
        var mid = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });

        var recCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var rSp = new StackPanel();
        var rHdr = new TextBlock { Text = "Prioritized Recommendations", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        rHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        rSp.Children.Add(rHdr);
        _recsPanel = new StackPanel();
        rSp.Children.Add(_recsPanel);
        recCard.Child = rSp;
        Grid.SetColumn(recCard, 0);

        var chCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var cSp = new StackPanel();
        var cHdr = new TextBlock { Text = "Correlated Multi-Stage Attack Chains (15m Window)", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) };
        cHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        cSp.Children.Add(cHdr);
        _chainsPanel = new StackPanel();
        cSp.Children.Add(_chainsPanel);
        chCard.Child = cSp;
        Grid.SetColumn(chCard, 2);

        mid.Children.Add(recCard);
        mid.Children.Add(chCard);
        main.Children.Add(mid);

        // Decoded Payloads & Obfuscation Table
        var decCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var dSp = new StackPanel();
        var dHdr = new TextBlock { Text = "Decoded Hidden Payloads & Obfuscation Inspector (double-click to compare raw vs decoded)", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        dHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        dSp.Children.Add(dHdr);
        _dgDecoded = new DataGrid { Height = 210, IsReadOnly = true };
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "TIME", Binding = new Binding("DetectedUtc") { Converter = LocalDateTimeConverter.TimeOnly }, Width = 86 });
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "RISK", Binding = new Binding("RiskLevel"), Width = 84 });
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "ENCODING", Binding = new Binding("EncodingType"), Width = 155 });
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "ENTROPY", Binding = new Binding("ShannonEntropy") { StringFormat = "0.00" }, Width = 84 });
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "FLAGS", Binding = new Binding("Flags"), Width = 165 });
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 150 });
        _dgDecoded.Columns.Add(new DataGridTextColumn { Header = "DECODED / PAYLOAD PREVIEW", Binding = new Binding("DecodedText"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgDecoded.MouseDoubleClick += (_, _) =>
        {
            if (_dgDecoded.SelectedItem is DecodedPayloadRecord rec)
            {
                var body = $"=== SOURCE ===\n{rec.SourceName} (Event Seq #{rec.EventSeq})\n\n" +
                           $"=== ANALYSIS ===\nEncoding: {rec.EncodingType}\nShannon Entropy: {rec.ShannonEntropy:0.00} bits/char\nFlags: {rec.Flags}\nRisk: {rec.RiskLevel}\n\n" +
                           $"=== ORIGINAL SNIPPET ===\n{rec.OriginalSnippet}\n\n" +
                           $"=== SAFELY DECODED CLEARTEXT (NEVER EXECUTED) ===\n{rec.DecodedText}";
                AppDialogs.ShowTextViewer(_owner, $"Payload Inspector — {rec.EncodingType}", $"Risk: {rec.RiskLevel} · Entropy: {rec.ShannonEntropy:0.00}", body);
            }
        };
        dSp.Children.Add(_dgDecoded);
        decCard.Child = dSp;
        main.Children.Add(decCard);

        // Anomalies & Novelty Table
        var anCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 14) };
        var aSp = new StackPanel();
        var aHdr = new TextBlock { Text = "Statistical Anomalies (Welford Z-Score), Novelty & Off-Hours Scoring", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        aHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        aSp.Children.Add(aHdr);
        _dgAnomalies = new DataGrid { Height = 230, IsReadOnly = true };
        _dgAnomalies.Columns.Add(new DataGridTextColumn { Header = "TIME", Binding = new Binding("DetectedUtc") { Converter = LocalDateTimeConverter.TimeOnly }, Width = 86 });
        _dgAnomalies.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 88 });
        _dgAnomalies.Columns.Add(new DataGridTextColumn { Header = "TYPE", Binding = new Binding("Kind"), Width = 118 });
        _dgAnomalies.Columns.Add(new DataGridTextColumn { Header = "SOURCE", Binding = new Binding("SourceName"), Width = 155 });
        _dgAnomalies.Columns.Add(new DataGridTextColumn { Header = "TITLE", Binding = new Binding("Title"), Width = 225 });
        _dgAnomalies.Columns.Add(new DataGridTextColumn { Header = "EVIDENCE", Binding = new Binding("Evidence"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgAnomalies.MouseDoubleClick += (_, _) =>
        {
            if (_dgAnomalies.SelectedItem is IntelligenceAnomaly an)
                AppDialogs.ShowTextViewer(_owner, $"Anomaly Details — {an.Title}", $"{an.Kind} · {an.Severity} · {an.SourceName}",
                    $"Detected (UTC): {an.DetectedUtc:u}\nSeverity: {an.Severity}\nType: {an.Kind}\nSource: {an.SourceName}\n\nTitle:\n{an.Title}\n\nEvidence:\n{an.Evidence}");
        };
        aSp.Children.Add(_dgAnomalies);
        anCard.Child = aSp;
        main.Children.Add(anCard);

        // Smart Root-Cause Noise Clusters Table
        var clCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var clSp = new StackPanel();
        var clHdr = new TextBlock { Text = "Root-Cause Noise Clusters (Deduplicated Templates)", FontSize = 14.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        clHdr.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        clSp.Children.Add(clHdr);
        _dgClusters = new DataGrid { Height = 240, IsReadOnly = true };
        _dgClusters.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 88 });
        _dgClusters.Columns.Add(new DataGridTextColumn { Header = "HITS", Binding = new Binding("Count"), Width = 68 });
        _dgClusters.Columns.Add(new DataGridTextColumn { Header = "TREND", Binding = new Binding("Trend"), Width = 88 });
        _dgClusters.Columns.Add(new DataGridTextColumn { Header = "TOP SOURCE", Binding = new Binding("TopSource"), Width = 165 });
        _dgClusters.Columns.Add(new DataGridTextColumn { Header = "NORMALIZED MESSAGE TEMPLATE", Binding = new Binding("Template"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _dgClusters.MouseDoubleClick += (_, _) =>
        {
            if (_dgClusters.SelectedItem is LogClusterItem cl)
                AppDialogs.ShowTextViewer(_owner, $"Noise Cluster — {cl.TopSource}", $"{cl.Severity} · {cl.Count:N0} hit(s) · {cl.Trend}",
                    $"Severity: {cl.Severity}\nTotal Hits: {cl.Count:N0}\nTrend: {cl.Trend}\nTop Source: {cl.TopSource}\n\nNormalized Message Template:\n{cl.Template}");
        };
        clSp.Children.Add(_dgClusters);
        clCard.Child = clSp;
        main.Children.Add(clCard);

        scroll.Content = main;
        Content = scroll;
        Loaded += (_, _) => { RefreshPostureAsync(); Refresh(); };
    }

    private void RefreshPostureAsync()
    {
        if (_postureRefreshing) return;
        _postureRefreshing = true;
        _ = Task.Run(() =>
        {
            try { _cachedPosture = _core.Posture.CollectPosture(); } catch { }
            finally
            {
                _postureRefreshing = false;
                Dispatcher.BeginInvoke(Refresh);
            }
        });
    }

    public void RefreshThemeElements()
    {
        _lastFp = "";
        Refresh();
    }

    public void Refresh()
    {
        var snap = _core.Intelligence.BuildSnapshot(_core.State, _cachedPosture);

        _riskVal.Text = $"{snap.RiskScore}/100";
        _riskLvl.Text = snap.RiskLevel;
        var riskColorKey = snap.RiskLevel switch
        {
            "CRITICAL" or "HIGH" => "TextRoseVal",
            "ELEVATED" => "TextAmberVal",
            _ => "TextEmeraldVal"
        };
        _riskVal.SetResourceReference(TextBlock.ForegroundProperty, riskColorKey);
        _riskLvl.SetResourceReference(TextBlock.ForegroundProperty, riskColorKey);
        _riskBar.Value = snap.RiskScore;

        _chainsVal.Text = snap.AttackChainsCount.ToString("N0");
        _anomsVal.Text = snap.AnomaliesCount.ToString("N0");
        _decVal.Text = snap.DecodedPayloadsCount.ToString("N0");
        _snrVal.Text = $"{snap.SignalToNoiseRatio:0.0}%";
        var netSum = _core.State.GetNetworkSummary();
        var dbNote = _core.TrackingDb.IsLoaded
            ? $" · Tracking DB: {_core.TrackingDb.LoadedMmdbCount} MMDB / {_core.TrackingDb.ThreatFeedCount:N0} IOC / {_core.TrackingDb.MitreTechniqueCount:N0} MITRE · Net: {netSum.UniquePublicIps} IPs, {netSum.Countries} countries, {netSum.Malicious} flagged"
            : "";
        _baseNote.Text = $"Analyzed {snap.TotalEventsAnalyzed:N0} event(s) · {snap.BaselineSourcesLearned} source baseline(s) tracked ({snap.BaselineMatureSources} mature >= 8m) · {snap.UniqueTemplates} unique error/warning template(s){dbNote} · Updated {DateTime.Now:HH:mm:ss}";

        var topChain = snap.AttackChains.Count > 0 ? $"{snap.AttackChains[0].Id}:{snap.AttackChains[0].LastSeenUtc.Ticks}" : "";
        var topAnom = snap.Anomalies.Count > 0 ? snap.Anomalies[0].Id : "";
        var topDec = snap.DecodedPayloads.Count > 0 ? snap.DecodedPayloads[0].Id : "";
        var fp = $"{snap.RiskScore}|{snap.RiskLevel}|{snap.AttackChainsCount}|{snap.AnomaliesCount}|{snap.DecodedPayloadsCount}|{snap.UniqueTemplates}|{snap.TotalEventsAnalyzed}|{snap.Recommendations.Count}|{netSum.Total}|{topChain}|{topAnom}|{topDec}|{(_cachedPosture?.ComplianceScore ?? -1)}";
        if (fp == _lastFp) return;
        _lastFp = fp;

        // Recommendations
        _recsPanel.Children.Clear();
        foreach (var r in snap.Recommendations)
        {
            var card = new Border { Style = (Style)Application.Current.FindResource("KpiCard"), Margin = new Thickness(0, 0, 0, 8), Padding = new Thickness(12, 10, 12, 10) };
            var dp = new DockPanel();
            var btn = new Button { Content = r.ActionLabel, Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(10, 0, 0, 0) };
            var route = r.ActionRoute;
            btn.Click += (_, _) => _navigate(route);
            DockPanel.SetDock(btn, Dock.Right);
            dp.Children.Add(btn);

            var sp = new StackPanel();
            var top = new DockPanel { LastChildFill = true, Margin = new Thickness(0, 0, 0, 3) };
            var kind = r.Priority == "P1" ? "Critical" : r.Priority == "P2" ? "Warning" : r.Priority == "OK" ? "Enabled" : "Info";
            var pBadge = LiveCharts.Badge(r.Priority, kind);
            DockPanel.SetDock(pBadge, Dock.Left);
            top.Children.Add(pBadge);
            var t = new TextBlock { Text = r.Title, FontWeight = FontWeights.Bold, FontSize = 12.2, Margin = new Thickness(7, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
            t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
            top.Children.Add(t);
            var rs = new TextBlock { Text = r.Reason, FontSize = 11.2, TextWrapping = TextWrapping.Wrap };
            rs.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            sp.Children.Add(top); sp.Children.Add(rs);
            dp.Children.Add(sp);
            card.Child = dp;
            _recsPanel.Children.Add(card);
        }

        // Attack Chains
        _chainsPanel.Children.Clear();
        if (snap.AttackChains.Count == 0)
        {
            var empty = new TextBlock
            {
                Text = "No multi-stage MITRE kill-chains correlated yet. Whenever 2+ tactics fire on the same host within 15 minutes (or brute-force → logon succeeds), WLMM builds an Incident Story & containment playbook here.",
                TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(2, 6, 2, 0)
            };
            empty.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
            _chainsPanel.Children.Add(empty);
        }
        else
        {
            foreach (var c in snap.AttackChains)
            {
                var card = new Border { BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(11), Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(0, 0, 0, 8) };
                card.SetResourceReference(Border.BackgroundProperty, "BgAlertCard");
                card.SetResourceReference(Border.BorderBrushProperty, "BorderAlertCard");
                var sp = new StackPanel();
                var top = new DockPanel { Margin = new Thickness(0, 0, 0, 3) };
                top.Children.Add(LiveCharts.Badge($"{c.Severity} · {c.RiskScore}/100", c.Severity));
                var sc = new TextBlock { Text = $"{c.Scope} · {c.LastSeenUtc.ToLocalTime():HH:mm:ss}", FontSize = 10.5, FontFamily = new FontFamily("Cascadia Mono, Consolas"), HorizontalAlignment = HorizontalAlignment.Right };
                sc.SetResourceReference(TextBlock.ForegroundProperty, "TextDanger");
                DockPanel.SetDock(sc, Dock.Right);
                top.Children.Insert(0, sc);
                sp.Children.Add(top);
                var ct = new TextBlock { Text = c.Title, FontWeight = FontWeights.Bold, FontSize = 12.8, TextWrapping = TextWrapping.Wrap };
                ct.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
                var nar = new TextBlock { Text = DataGridReadability.ToSingleLine(c.Narrative), FontSize = 11.4, TextWrapping = TextWrapping.Wrap, MaxHeight = 52, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 2, 0, 3), ToolTip = c.Narrative };
                nar.SetResourceReference(TextBlock.ForegroundProperty, "TextMain");
                var pb = new TextBlock { Text = "Playbook: " + DataGridReadability.ToSingleLine(c.Playbook), FontSize = 11, TextWrapping = TextWrapping.Wrap, MaxHeight = 36, TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = c.Playbook };
                pb.SetResourceReference(TextBlock.ForegroundProperty, "TextMuted");
                sp.Children.Add(ct); sp.Children.Add(nar); sp.Children.Add(pb);
                card.Child = sp;
                _chainsPanel.Children.Add(card);
            }
        }

        _dgDecoded.ItemsSource = snap.DecodedPayloads;
        _dgAnomalies.ItemsSource = snap.Anomalies;
        _dgClusters.ItemsSource = snap.NoiseClusters;
    }
}
