using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Win32;
using Wlm.Backend;
using Wlm.Controls;

namespace Wlm.Views;

/// <summary>
/// Enterprise DFIR, Live Forensics, Offline .evtx / Sigma-YAML / IoC Hunter, Compliance Matrix,
/// and File Integrity Monitoring (FIM) Hub — 100% local, on-demand (zero idle CPU overhead).
/// </summary>
public sealed class DfirHuntView : UserControl
{
    private sealed record DfirGeoSocketRow(
        string Risk,
        string Protocol,
        string State,
        string LocalEndpoint,
        string RemoteEndpoint,
        string RemoteIp,
        string CountryCode,
        string GeoSummary,
        int Pid,
        string ProcessName);

    private readonly WlmCore _core;
    private readonly Window _owner;
    private readonly TextBlock _statusText;
    private readonly ContentControl _tabBody;
    private readonly Dictionary<string, RadioButton> _tabs = new(StringComparer.OrdinalIgnoreCase);
    private string _activeTab = "persistence";

    public DfirHuntView(WlmCore core, Window owner)
    {
        _core = core;
        _owner = owner;

        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var topCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard"), Margin = new Thickness(0, 0, 0, 12), Padding = new Thickness(14, 10, 14, 10) };
        var topSp = new StackPanel();
        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var hTitle = new TextBlock { Text = "DFIR Forensics, Sigma/IoC Hunt, Compliance & FIM", FontSize = 15, FontWeight = FontWeights.Bold };
        hTitle.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        _statusText = new TextBlock { FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
        _statusText.SetResourceReference(TextBlock.ForegroundProperty, "TextInfo");
        DockPanel.SetDock(_statusText, Dock.Right);
        hdr.Children.Add(_statusText);
        hdr.Children.Add(hTitle);
        topSp.Children.Add(hdr);

        var tabRow = new WrapPanel();
        void AddTab(string key, string label)
        {
            var rb = new RadioButton
            {
                Content = label,
                GroupName = "DfirTabs",
                Style = (Style)Application.Current.FindResource("NavButton"),
                Margin = new Thickness(0, 0, 8, 4),
                Padding = new Thickness(12, 6, 12, 6),
                FontSize = 12,
                IsChecked = key == "persistence"
            };
            rb.Checked += (_, _) => { _activeTab = key; RenderTab(); };
            _tabs[key] = rb;
            tabRow.Children.Add(rb);
        }
        AddTab("persistence", "Autoruns & Persistence");
        AddTab("procnet", "Processes & Network");
        AddTab("artifacts", "Prefetch / Amcache / SRUM");
        AddTab("hunt", "Offline .evtx & Sigma/IoC Hunt");
        AddTab("corpus", "Rule Corpus & Samples");
        AddTab("compliance", "Compliance Frameworks");
        AddTab("fim", "File Integrity (FIM)");
        topSp.Children.Add(tabRow);
        topCard.Child = topSp;
        Grid.SetRow(topCard, 0);

        _tabBody = new ContentControl();
        Grid.SetRow(_tabBody, 1);

        root.Children.Add(topCard);
        root.Children.Add(_tabBody);
        Content = root;

        Loaded += (_, _) => RenderTab();
    }

    public void Refresh() => RenderTab();

    private void RenderTab()
    {
        _tabBody.Content = _activeTab switch
        {
            "procnet" => BuildProcNetTab(),
            "artifacts" => BuildArtifactsTab(),
            "hunt" => BuildHuntTab(),
            "corpus" => BuildCorpusTab(),
            "compliance" => BuildComplianceTab(),
            "fim" => BuildFimTab(),
            _ => BuildPersistenceTab()
        };
    }

    private UIElement BuildPersistenceTab()
    {
        var card = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sp = new Grid();
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var t = new TextBlock { Text = "Registry Autoruns, Winlogon, IFEO, AppInit, Startup Folders & Non-OS Services", FontSize = 13.5, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var btn = new Button { Content = "Scan Persistence Now", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5) };
        DockPanel.SetDock(btn, Dock.Right);
        hdr.Children.Add(btn); hdr.Children.Add(t);
        Grid.SetRow(hdr, 0);

        var dg = new DataGrid { IsReadOnly = true };
        dg.Columns.Add(new DataGridTextColumn { Header = "RISK", Binding = new Binding("Risk"), Width = 72 });
        dg.Columns.Add(new DataGridTextColumn { Header = "CATEGORY", Binding = new Binding("Category"), Width = 115 });
        dg.Columns.Add(new DataGridTextColumn { Header = "NAME", Binding = new Binding("Name"), Width = 185 });
        dg.Columns.Add(new DataGridTextColumn { Header = "FINDING", Binding = new Binding("Finding"), Width = 240 });
        dg.Columns.Add(new DataGridTextColumn { Header = "LOCATION", Binding = new Binding("Location"), Width = 230 });
        dg.Columns.Add(new DataGridTextColumn { Header = "COMMAND / IMAGE", Binding = new Binding("Command"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is PersistenceEntry pe)
                AppDialogs.ShowTextViewer(_owner, $"Persistence Entry — {pe.Name}", $"{pe.Risk} · {pe.Category}",
                    $"Risk: {pe.Risk}\nCategory: {pe.Category}\nName: {pe.Name}\n\nFinding:\n{pe.Finding}\n\nLocation:\n{pe.Location}\n\nCommand / Image:\n{pe.Command}");
        };
        Grid.SetRow(dg, 1);

        void RunScan()
        {
            _statusText.Text = "Scanning persistence mechanisms…";
            _ = Task.Run(() =>
            {
                var items = DfirArtifactsCollector.CollectPersistenceEntries();
                Dispatcher.BeginInvoke(() =>
                {
                    dg.ItemsSource = items;
                    _statusText.Text = $"{items.Count} entries ({items.Count(x => x.Risk == "High")} high-risk)";
                });
            });
        }
        btn.Click += (_, _) => RunScan();
        sp.Children.Add(hdr); sp.Children.Add(dg);
        card.Child = sp;
        RunScan();
        return card;
    }

    private UIElement BuildProcNetTab()
    {
        var grid = new Grid();
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(12) });
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var pCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var pG = new Grid();
        pG.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        pG.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var pHdr = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var pt = new TextBlock { Text = "Live Running Processes (double-click binary to SHA-256 / SHA-1 hash)", FontSize = 13.5, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        pt.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var btnRef = new Button { Content = "Refresh Snapshot", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 4, 12, 4) };
        DockPanel.SetDock(btnRef, Dock.Right);
        pHdr.Children.Add(btnRef); pHdr.Children.Add(pt);
        Grid.SetRow(pHdr, 0);

        var dgP = new DataGrid { IsReadOnly = true };
        dgP.Columns.Add(new DataGridTextColumn { Header = "RISK", Binding = new Binding("Risk"), Width = 70 });
        dgP.Columns.Add(new DataGridTextColumn { Header = "PID", Binding = new Binding("Pid"), Width = 68 });
        dgP.Columns.Add(new DataGridTextColumn { Header = "NAME", Binding = new Binding("Name"), Width = 175 });
        dgP.Columns.Add(new DataGridTextColumn { Header = "RAM (MB)", Binding = new Binding("MemoryMb") { StringFormat = "0.0" }, Width = 84 });
        dgP.Columns.Add(new DataGridTextColumn { Header = "THR", Binding = new Binding("Threads"), Width = 54 });
        dgP.Columns.Add(new DataGridTextColumn { Header = "FINDING", Binding = new Binding("Finding"), Width = 230 });
        dgP.Columns.Add(new DataGridTextColumn { Header = "EXECUTABLE PATH", Binding = new Binding("Path"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dgP.MouseDoubleClick += (_, _) =>
        {
            if (dgP.SelectedItem is ProcessRiskItem pr && File.Exists(pr.Path))
            {
                try
                {
                    var (sha256, sha1, sz) = DfirArtifactsCollector.HashFile(pr.Path);
                    var sig = WinVerifyTrustHelper.VerifyMicrosoftAuthenticode(pr.Path);
                    var iocHit = _core.Hunt.IocEntries.Any(i => i.Equals(sha256, StringComparison.OrdinalIgnoreCase) || i.Equals(sha1, StringComparison.OrdinalIgnoreCase));
                    var sigHit = _core.Corpus.IsKnownBadHash(sha256);
                    var drvHit = _core.Corpus.LookupVulnerableDriver(sha256, pr.Name);
                    var lolHit = _core.Corpus.LookupLolbas(pr.Name);
                    var extra = (drvHit is null ? "" : $"\nLOLDrivers BYOVD MATCH: {drvHit.Name} ({drvHit.Category} · {drvHit.MitreId})") +
                                (lolHit is null ? "" : $"\nLOLBAS Entry: {lolHit.Name} ({lolHit.MitreId}) — {lolHit.Description}");
                    AppDialogs.ShowTextViewer(_owner, $"Binary Hash & Signature — {pr.Name}", pr.Path,
                        $"Size: {AppDialogs.FormatBytes(sz)}\nSHA-256: {sha256}\nSHA-1:   {sha1}\n\nAuthenticode (Microsoft): {sig.IsValid} ({sig.StatusCodeHex})\nSigner: {sig.SignerSubject}\nIoC Watchlist Match: {(iocHit ? "MATCH! HIGH ALERT" : "No match")}\nsignature-base Hash IOC: {(sigHit ? "MATCH! KNOWN MALICIOUS HASH" : "Clean")}{extra}");
                }
                catch (Exception ex) { MessageBox.Show(_owner, ex.Message, "Hash Error"); }
            }
        };
        Grid.SetRow(dgP, 1);
        pG.Children.Add(pHdr); pG.Children.Add(dgP); pCard.Child = pG;
        Grid.SetRow(pCard, 0);

        var nCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var nG = new Grid();
        nG.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        nG.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var nt = new TextBlock { Text = "Active TCP/UDP Endpoints & Listening Ports (PID Correlated)", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        nt.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        Grid.SetRow(nt, 0);
        var dgN = new DataGrid { IsReadOnly = true };
        dgN.Columns.Add(new DataGridTextColumn { Header = "RISK", Binding = new Binding("Risk"), Width = 72 });
        dgN.Columns.Add(new DataGridTextColumn { Header = "PROTO", Binding = new Binding("Protocol"), Width = 66 });
        dgN.Columns.Add(new DataGridTextColumn { Header = "STATE", Binding = new Binding("State"), Width = 115 });
        dgN.Columns.Add(new DataGridTextColumn { Header = "LOCAL", Binding = new Binding("LocalEndpoint"), Width = 175 });
        dgN.Columns.Add(new DataGridTextColumn { Header = "REMOTE", Binding = new Binding("RemoteEndpoint"), Width = 175 });
        dgN.Columns.Add(CountryFlagUi.BuildFlagColumn("GEO / CC", "CountryCode", "GeoSummary", 172));
        dgN.Columns.Add(new DataGridTextColumn { Header = "PID", Binding = new Binding("Pid"), Width = 62 });
        dgN.Columns.Add(new DataGridTextColumn { Header = "PROCESS", Binding = new Binding("ProcessName"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dgN.MouseDoubleClick += (_, _) =>
        {
            if (dgN.SelectedItem is DfirGeoSocketRow ne)
            {
                var g = _core.TrackingDb.Lookup(ne.RemoteIp);
                var geoInfo = g.IsPublic
                    ? $"\n\n=== TRACKING DB GEO / THREAT INTEL ===\nGeo: {g.GeoSummary}\nCountry: {g.CountryName} ({g.CountryCode})\nRegion/City: {g.Region}, {g.City}\nCoords: {g.Latitude:0.000}, {g.Longitude:0.000} · TZ: {g.TimeZone}\nASN: {g.Asn} {g.AsnOrg}\nProxy/VPN/Tor: {g.ProxyType} (Tor={g.IsTor}, FraudScore={g.FraudScore})\nSpamhaus: {(string.IsNullOrEmpty(g.SpamhausSblId) ? "Clean" : g.SpamhausSblId)} · IPsum: {g.IpsumScore}\nRisk: {g.RiskScore}/100 ({g.RiskLabel})\nSources: {g.SourcesHit}"
                    : $"\n\nGeoIP: {g.GeoSummary}";
                var body = $"Risk: {ne.Risk}\nProtocol: {ne.Protocol}\nState: {ne.State}\nLocal Endpoint: {ne.LocalEndpoint}\nRemote Endpoint: {ne.RemoteEndpoint}\nPID: {ne.Pid}\nProcess: {ne.ProcessName}{geoInfo}";
                if (g.IsPublic && !string.IsNullOrEmpty(g.CountryCode))
                    AppDialogs.ShowGeoDetailsDialog(_owner, $"Network Endpoint — {ne.ProcessName} (PID {ne.Pid})", $"{ne.Risk} · {ne.Protocol} · {ne.State}", g.CountryCode, $"{CountryFlagUi.FormatCountryLabel(g.CountryCode)} · {g.RiskLabel}", body);
                else
                    AppDialogs.ShowTextViewer(_owner, $"Network Endpoint — {ne.ProcessName} (PID {ne.Pid})", $"{ne.Risk} · {ne.Protocol} · {ne.State}", body);
            }
        };
        Grid.SetRow(dgN, 1);
        nG.Children.Add(nt); nG.Children.Add(dgN); nCard.Child = nG;
        Grid.SetRow(nCard, 2);

        void RunSnap()
        {
            _statusText.Text = "Collecting live process & socket snapshot…";
            _ = Task.Run(() =>
            {
                var procs = DfirArtifactsCollector.CollectRunningProcesses();
                var nets = DfirArtifactsCollector.CollectNetworkEndpoints();
                var geoNets = new List<DfirGeoSocketRow>(nets.Count);
                foreach (var ne in nets)
                {
                    var ep = ne.RemoteEndpoint;
                    var rip = ep is "*:*" or "-" or "0.0.0.0:0" or "[::]:0"
                        ? ""
                        : (ep.StartsWith('[') && ep.IndexOf(']') > 1 ? ep[1..ep.IndexOf(']')] : (ep.LastIndexOf(':') > 0 ? ep[..ep.LastIndexOf(':')] : ep));
                    var g = !string.IsNullOrEmpty(rip) ? _core.TrackingDb.Lookup(rip) : null;
                    var geoLabel = g is null ? "" : (g.IsPublic ? $"{g.CountryCode} · {g.City}{(string.IsNullOrEmpty(g.City) ? g.CountryName : "")}".Trim(' ', '·') : g.GeoSummary);
                    geoNets.Add(new DfirGeoSocketRow(ne.Risk, ne.Protocol, ne.State, ne.LocalEndpoint, ne.RemoteEndpoint, rip, g?.IsPublic == true ? g.CountryCode : "", geoLabel, ne.Pid, ne.ProcessName));
                }
                Dispatcher.BeginInvoke(() =>
                {
                    dgP.ItemsSource = procs;
                    dgN.ItemsSource = geoNets;
                    _statusText.Text = $"{procs.Count} processes · {geoNets.Count} sockets ({procs.Count(x => x.Risk == "High") + geoNets.Count(x => x.Risk == "High")} high-risk)";
                });
            });
        }
        btnRef.Click += (_, _) => RunSnap();
        grid.Children.Add(pCard); grid.Children.Add(nCard);
        RunSnap();
        return grid;
    }

    private UIElement BuildArtifactsTab()
    {
        var card = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sp = new Grid();
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var t = new TextBlock { Text = "OS Forensic Artifacts Beyond Event Logs (Prefetch, Amcache, SRUM, Minidumps, Hosts, PS Transcripts)", FontSize = 13.5, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var btn = new Button { Content = "Scan Artifacts", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5) };
        DockPanel.SetDock(btn, Dock.Right);
        hdr.Children.Add(btn); hdr.Children.Add(t);
        Grid.SetRow(hdr, 0);

        var dg = new DataGrid { IsReadOnly = true };
        dg.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("Status"), Width = 100 });
        dg.Columns.Add(new DataGridTextColumn { Header = "TYPE", Binding = new Binding("ArtifactType"), Width = 100 });
        dg.Columns.Add(new DataGridTextColumn { Header = "NAME", Binding = new Binding("Name"), Width = 225 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SIZE", Binding = new Binding("SizeBytes") { Converter = HumanBytesConverter.Instance }, Width = 96 });
        dg.Columns.Add(new DataGridTextColumn { Header = "MODIFIED", Binding = new Binding("LastModifiedUtc") { Converter = LocalDateTimeConverter.Short }, Width = 132 });
        dg.Columns.Add(new DataGridTextColumn { Header = "NOTE", Binding = new Binding("Note"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is ForensicArtifactItem ar)
                AppDialogs.ShowTextViewer(_owner, $"OS Forensic Artifact — {ar.Name}", $"{ar.Status} · {ar.ArtifactType}",
                    $"Status: {ar.Status}\nType: {ar.ArtifactType}\nName: {ar.Name}\nPath:\n{ar.Path}\n\nSize: {AppDialogs.FormatBytes(ar.SizeBytes)} ({ar.SizeBytes:N0} bytes)\nModified (UTC): {ar.LastModifiedUtc?.ToString("u") ?? "—"}\n\nNote:\n{ar.Note}");
        };
        Grid.SetRow(dg, 1);

        void RunScan()
        {
            _statusText.Text = "Inspecting OS forensic artifacts…";
            _ = Task.Run(() =>
            {
                var items = DfirArtifactsCollector.CollectOsForensicArtifacts(_core.State.Settings.TranscriptDirectory);
                Dispatcher.BeginInvoke(() =>
                {
                    dg.ItemsSource = items;
                    _statusText.Text = $"{items.Count} artifact(s) ({items.Count(x => x.Status == "Suspicious")} LOLBin Prefetch)";
                });
            });
        }
        btn.Click += (_, _) => RunScan();
        sp.Children.Add(hdr); sp.Children.Add(dg); card.Child = sp;
        RunScan();
        return card;
    }

    private UIElement BuildHuntTab()
    {
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 12), Background = Brushes.Transparent };
        var main = new StackPanel();

        var topGrid = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        topGrid.ColumnDefinitions.Add(new ColumnDefinition());
        topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        topGrid.ColumnDefinitions.Add(new ColumnDefinition());

        // Left: Custom Sigma-YAML Importer
        var sigCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sSp = new StackPanel();
        var sh = new TextBlock { Text = $"Custom Sigma-YAML Rule Importer ({_core.Hunt.SigmaRules.Count} loaded)", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) };
        sh.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var txtSig = new TextBox
        {
            AcceptsReturn = true, Height = 120, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11,
            Text = "title: Custom Suspicious PsExec / Encoded PS\nlevel: high\ntags:\n  - attack.t1569.002\ndetection:\n  EventID:\n    - 7045\n  keywords:\n    - psexec\n    - -encodedcommand\ncondition: any"
        };
        var sigBtn = new Button { Content = "Import Sigma Rule", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 8, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        sigBtn.Click += (_, _) =>
        {
            int added = _core.Hunt.ImportSigmaRules([txtSig.Text]);
            sh.Text = $"Custom Sigma-YAML Rule Importer ({_core.Hunt.SigmaRules.Count} loaded)";
            MessageBox.Show(_owner, added > 0 ? $"Imported {added} Sigma rule successfully." : "Rule must specify at least one EventID or keyword.", "Sigma Import");
        };
        sSp.Children.Add(sh); sSp.Children.Add(txtSig); sSp.Children.Add(sigBtn);
        sigCard.Child = sSp; Grid.SetColumn(sigCard, 0);

        // Right: Local IoC Watchlist
        var iocCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var iSp = new StackPanel();
        var ih = new TextBlock { Text = $"Local IoC Watchlist ({_core.Hunt.IocEntries.Count} entries — IP / Domain / SHA-256 / Keyword)", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) };
        ih.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var txtIoc = new TextBox
        {
            AcceptsReturn = true, Height = 120, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11,
            Text = string.Join(Environment.NewLine, _core.Hunt.IocEntries)
        };
        var iocBtn = new Button { Content = "Save IoC Watchlist", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 8, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        iocBtn.Click += (_, _) =>
        {
            _core.Hunt.SaveIocs(txtIoc.Text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            ih.Text = $"Local IoC Watchlist ({_core.Hunt.IocEntries.Count} entries — IP / Domain / SHA-256 / Keyword)";
            MessageBox.Show(_owner, $"Saved {_core.Hunt.IocEntries.Count} IoC entry/entries.", "IoC Watchlist");
        };
        iSp.Children.Add(ih); iSp.Children.Add(txtIoc); iSp.Children.Add(iocBtn);
        iocCard.Child = iSp; Grid.SetColumn(iocCard, 2);

        topGrid.Children.Add(sigCard); topGrid.Children.Add(iocCard);
        main.Children.Add(topGrid);

        // Hunt Actions + Results
        var resCard = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var rSp = new StackPanel();
        var bar = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        var btnLive = new Button { Content = "Hunt All Buffered Live Events", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 0, 8, 6) };
        var btnEvtx = new Button { Content = "Hunt Offline .evtx File (Hayabusa-Style)…", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6) };
        var dgRes = new DataGrid { Height = 300, IsReadOnly = true };
        dgRes.Columns.Add(new DataGridTextColumn { Header = "TIME", Binding = new Binding("TimestampUtc") { Converter = LocalDateTimeConverter.Full }, Width = 148 });
        dgRes.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 80 });
        dgRes.Columns.Add(new DataGridTextColumn { Header = "ID", Binding = new Binding("EventId"), Width = 60 });
        dgRes.Columns.Add(new DataGridTextColumn { Header = "RULE", Binding = new Binding("RuleTitle"), Width = 240 });
        dgRes.Columns.Add(new DataGridTextColumn { Header = "MATCHED", Binding = new Binding("MatchedOn"), Width = 125 });
        dgRes.Columns.Add(new DataGridTextColumn { Header = "SNIPPET", Binding = new Binding("Snippet"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dgRes.MouseDoubleClick += (_, _) =>
        {
            if (dgRes.SelectedItem is HuntMatchResult hh)
                AppDialogs.ShowTextViewer(_owner, $"Hunt Match — {hh.RuleTitle}", $"{hh.Severity} · Event ID {hh.EventId} · {hh.MatchedOn}",
                    $"Timestamp (UTC): {hh.TimestampUtc:u}\nSource: {hh.Source}\nSeverity: {hh.Severity}\nEvent ID: {hh.EventId}\nRule: {hh.RuleTitle}\nMatched On: {hh.MatchedOn}\n\nSnippet:\n{hh.Snippet}");
        };

        btnLive.Click += (_, _) =>
        {
            var evs = _core.State.SnapshotAllEvents();
            var hits = _core.Hunt.HuntEvents(evs);
            dgRes.ItemsSource = hits;
            _statusText.Text = $"Live Hunt: {hits.Count} match(es) across {evs.Count:N0} events";
        };
        btnEvtx.Click += (_, _) =>
        {
            var ofd = new OpenFileDialog { Filter = "Windows Event Log (*.evtx)|*.evtx|All Files (*.*)|*.*", Title = "Select Offline .evtx File to Threat Hunt" };
            if (!string.IsNullOrEmpty(_core.Corpus.EvtxSamplesDir) && Directory.Exists(_core.Corpus.EvtxSamplesDir))
                ofd.InitialDirectory = _core.Corpus.EvtxSamplesDir;
            if (ofd.ShowDialog() != true) return;
            _statusText.Text = $"Hunting {Path.GetFileName(ofd.FileName)}…";
            _ = Task.Run(() =>
            {
                var (scanned, hits, err) = _core.Hunt.HuntEvtxFile(ofd.FileName);
                Dispatcher.BeginInvoke(() =>
                {
                    if (!string.IsNullOrEmpty(err))
                        MessageBox.Show(_owner, err, "Offline EVTX Hunt", MessageBoxButton.OK, MessageBoxImage.Warning);
                    dgRes.ItemsSource = hits;
                    _statusText.Text = $"Offline Hunt: {hits.Count} match(es) in {scanned:N0} record(s)";
                });
            });
        };

        bar.Children.Add(btnLive); bar.Children.Add(btnEvtx);
        rSp.Children.Add(bar); rSp.Children.Add(dgRes); resCard.Child = rSp;
        main.Children.Add(resCard);

        scroll.Content = main;
        return scroll;
    }

    private UIElement BuildCorpusTab()
    {
        var card = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sp = new Grid();
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var t = new TextBlock
        {
            Text = $"External Rule Corpus — {_core.Corpus.ExternalRuleCount:N0} Rules (SigmaHQ, Hayabusa, Elastic, Splunk, Sentinel) · {_core.Corpus.LolbasCount} LOLBAS · {_core.Corpus.LolDriversCount:N0} LOLDrivers · {_core.Corpus.AtomicTechniqueCount} Atomic · {_core.Corpus.EvtxSampleCount:N0} EVTX Samples",
            FontSize = 13, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center
        };
        t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        hdr.Children.Add(t);
        Grid.SetRow(hdr, 0);

        var bar = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(132) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(108) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var txtQ = new TextBox { Margin = new Thickness(0, 0, 8, 0), ToolTip = "Search rule title, MITRE ID (e.g. T1059), Event ID (e.g. 4688), or keyword" };
        var cmbRepo = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        foreach (var rp in new[] { "All Repos", "SigmaHQ", "Hayabusa", "Elastic", "Splunk", "Sentinel" }) cmbRepo.Items.Add(rp);
        cmbRepo.SelectedIndex = 0;
        var cmbSev = new ComboBox { Margin = new Thickness(0, 0, 8, 0) };
        foreach (var sv in new[] { "All", "Critical", "High", "Medium", "Low" }) cmbSev.Items.Add(sv);
        cmbSev.SelectedIndex = 0;
        var btns = new StackPanel { Orientation = Orientation.Horizontal };
        var btnHuntCorpus = new Button { Content = "Hunt Live Events w/ Corpus", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(11, 5, 11, 5), Margin = new Thickness(0, 0, 6, 0) };
        var btnSamples = new Button { Content = "Hunt EVTX-ATTACK-SAMPLES…", Style = (Style)Application.Current.FindResource("GlassButton"), Padding = new Thickness(11, 5, 11, 5) };
        btns.Children.Add(btnHuntCorpus); btns.Children.Add(btnSamples);

        Grid.SetColumn(txtQ, 0); Grid.SetColumn(cmbRepo, 1); Grid.SetColumn(cmbSev, 2); Grid.SetColumn(btns, 3);
        bar.Children.Add(txtQ); bar.Children.Add(cmbRepo); bar.Children.Add(cmbSev); bar.Children.Add(btns);
        Grid.SetRow(bar, 1);

        var dg = new DataGrid { IsReadOnly = true };
        dg.Columns.Add(new DataGridTextColumn { Header = "REPO", Binding = new Binding("Repo"), Width = 88 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SEVERITY", Binding = new Binding("Severity"), Width = 80 });
        dg.Columns.Add(new DataGridTextColumn { Header = "MITRE", Binding = new Binding("MitreId"), Width = 92 });
        dg.Columns.Add(new DataGridTextColumn { Header = "TITLE", Binding = new Binding("Title"), Width = 310 });
        dg.Columns.Add(new DataGridTextColumn { Header = "RELATIVE PATH (double-click to view YAML/TOML)", Binding = new Binding("RelativePath"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });

        void RunSearch()
        {
            var rows = _core.Corpus.SearchExternalRules(txtQ.Text, cmbRepo.SelectedItem?.ToString(), cmbSev.SelectedItem?.ToString(), maxResults: 600);
            dg.ItemsSource = rows;
            _statusText.Text = _core.Corpus.IsLoaded
                ? $"Showing {rows.Count:N0} of {_core.Corpus.ExternalRuleCount:N0} indexed external rule(s) (double-click to view full source)"
                : "Indexing external rule corpus in background…";
        }
        txtQ.TextChanged += (_, _) => RunSearch();
        cmbRepo.SelectionChanged += (_, _) => RunSearch();
        cmbSev.SelectionChanged += (_, _) => RunSearch();

        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is ExternalRuleEntry re)
            {
                var body = _core.Corpus.ReadRuleFile(re);
                var atomic = _core.Corpus.LookupAtomic(re.MitreId);
                var atomicHdr = atomic is null ? "" : $"\n// Atomic Red Team ({re.MitreId}): {atomic.TestCount} test(s) — {atomic.SampleNames}\n\n";
                AppDialogs.ShowTextViewer(_owner, $"{re.Repo} — {re.Title}", $"{_core.Corpus.TrackingDbRoot}\\{re.RelativePath}", atomicHdr + body);
            }
        };

        btnHuntCorpus.Click += (_, _) =>
        {
            var evs = _core.State.SnapshotAllEvents();
            var repo = cmbRepo.SelectedItem?.ToString();
            _statusText.Text = $"Hunting {evs.Count:N0} live event(s) with {repo} corpus…";
            _ = Task.Run(() =>
            {
                var hits = _core.Corpus.HuntEventsWithCorpus(evs, repo, maxHits: 400);
                Dispatcher.BeginInvoke(() =>
                {
                    _statusText.Text = $"Corpus Hunt: {hits.Count} match(es) across {evs.Count:N0} event(s)";
                    var summary = hits.Count == 0
                        ? "No matches found in the currently buffered live events for the selected repository filter."
                        : string.Join("\n\n", hits.Take(100).Select(h => $"[{h.Severity}] {h.Source} · Event {h.EventId}\nRule: {h.RuleTitle} (matched: {h.MatchedOn})\n{h.Snippet}"));
                    AppDialogs.ShowTextViewer(_owner, $"Corpus Hunt Results ({hits.Count} match(es))", $"Repo: {repo} · Scanned: {evs.Count:N0} events", summary);
                });
            });
        };

        btnSamples.Click += (_, _) =>
        {
            var ofd = new OpenFileDialog { Filter = "Windows Event Log (*.evtx)|*.evtx|All Files (*.*)|*.*", Title = "Select Attack Sample .evtx to Hunt" };
            if (!string.IsNullOrEmpty(_core.Corpus.EvtxSamplesDir) && Directory.Exists(_core.Corpus.EvtxSamplesDir))
                ofd.InitialDirectory = _core.Corpus.EvtxSamplesDir;
            if (ofd.ShowDialog() != true) return;
            _statusText.Text = $"Hunting sample {Path.GetFileName(ofd.FileName)}…";
            _ = Task.Run(() =>
            {
                var (scanned, hits, err) = _core.Hunt.HuntEvtxFile(ofd.FileName);
                Dispatcher.BeginInvoke(() =>
                {
                    if (!string.IsNullOrEmpty(err))
                        MessageBox.Show(_owner, err, "EVTX Sample Hunt", MessageBoxButton.OK, MessageBoxImage.Warning);
                    _statusText.Text = $"Sample Hunt: {hits.Count} match(es) in {scanned:N0} record(s)";
                    var summary = hits.Count == 0
                        ? $"Scanned {scanned:N0} event record(s) from {Path.GetFileName(ofd.FileName)} — 0 custom Sigma/IoC hits."
                        : string.Join("\n\n", hits.Take(100).Select(h => $"[{h.Severity}] Event {h.EventId} · {h.RuleTitle} ({h.MatchedOn})\n{h.Snippet}"));
                    AppDialogs.ShowTextViewer(_owner, $"EVTX Sample Hunt — {Path.GetFileName(ofd.FileName)}", ofd.FileName, summary);
                });
            });
        };

        Grid.SetRow(dg, 2);
        sp.Children.Add(hdr); sp.Children.Add(bar); sp.Children.Add(dg);
        card.Child = sp;
        RunSearch();
        return card;
    }

    private UIElement BuildComplianceTab()
    {
        var card = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sp = new Grid();
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var t = new TextBlock { Text = "Real-Time Compliance Framework Mapping (CIS, NIST 800-53, PCI-DSS v4.0, HIPAA, ISO 27001, SOC 2)", FontSize = 13.5, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        var btn = new Button { Content = "Re-Evaluate Frameworks", Style = (Style)Application.Current.FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5) };
        DockPanel.SetDock(btn, Dock.Right);
        hdr.Children.Add(btn); hdr.Children.Add(t);
        Grid.SetRow(hdr, 0);

        var dg = new DataGrid { IsReadOnly = true };
        dg.Columns.Add(new DataGridTextColumn { Header = "FRAMEWORK", Binding = new Binding("Framework"), Width = 195 });
        dg.Columns.Add(new DataGridTextColumn { Header = "VERSION", Binding = new Binding("Version"), Width = 120 });
        dg.Columns.Add(new DataGridTextColumn { Header = "SCORE %", Binding = new Binding("ScorePercent") { StringFormat = "{0}%" }, Width = 80 });
        dg.Columns.Add(new DataGridTextColumn { Header = "PASSED", Binding = new Binding("PassedControls"), Width = 68 });
        dg.Columns.Add(new DataGridTextColumn { Header = "GAPS", Binding = new Binding("Gaps"), Width = 60 });
        dg.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("Status"), Width = 92 });
        dg.Columns.Add(new DataGridTextColumn { Header = "MAPPED CONTROLS", Binding = new Binding("MappedControls"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is ComplianceFrameworkRow cf)
                AppDialogs.ShowTextViewer(_owner, $"Compliance — {cf.Framework} ({cf.Version})", $"{cf.Status} · {cf.ScorePercent}%",
                    $"Framework: {cf.Framework} ({cf.Version})\nScore: {cf.ScorePercent}%\nPassed Controls: {cf.PassedControls}\nGaps: {cf.Gaps}\nStatus: {cf.Status}\n\nMapped Controls:\n{cf.MappedControls}");
        };
        Grid.SetRow(dg, 1);

        void RunEval()
        {
            _statusText.Text = "Evaluating live compliance posture…";
            _ = Task.Run(() =>
            {
                var p = _core.Posture.CollectPosture();
                var rows = CustomHuntEngine.BuildComplianceMatrix(p);
                Dispatcher.BeginInvoke(() =>
                {
                    dg.ItemsSource = rows;
                    _statusText.Text = $"6 Frameworks evaluated (Overall Posture {p.ComplianceScore}%)";
                });
            });
        }
        btn.Click += (_, _) => RunEval();
        sp.Children.Add(hdr); sp.Children.Add(dg); card.Child = sp;
        RunEval();
        return card;
    }

    private UIElement BuildFimTab()
    {
        var card = new Border { Style = (Style)Application.Current.FindResource("GlassCard") };
        var sp = new Grid();
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var t = new TextBlock { Text = "On-Demand SHA-256 File Integrity Monitoring (FIM) — Baseline & Tamper Drift Detector", FontSize = 13.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 8) };
        t.SetResourceReference(TextBlock.ForegroundProperty, "TextHeading");
        Grid.SetRow(t, 0);

        var bar = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        var defaultPaths = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe")
        };
        var txtPath = new TextBox { Width = 360, Margin = new Thickness(0, 0, 8, 6), ToolTip = "Add critical file path to FIM baseline" };
        var btnAdd = new Button { Content = "Add File to Baseline…", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6) };
        var btnBase = new Button { Content = "Capture / Reset SHA-256 Baseline", Style = (Style)Application.Current.FindResource("PrimaryButton"), Margin = new Thickness(0, 0, 8, 6) };
        var btnVerify = new Button { Content = "Verify Drift Now", Style = (Style)Application.Current.FindResource("GlassButton"), Margin = new Thickness(0, 0, 8, 6) };
        var dg = new DataGrid { IsReadOnly = true };
        dg.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new Binding("Status"), Width = 115 });
        dg.Columns.Add(new DataGridTextColumn { Header = "PATH", Binding = new Binding("Path"), Width = 320 });
        dg.Columns.Add(new DataGridTextColumn { Header = "BASELINE SHA-256", Binding = new Binding("ExpectedSha256"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.Columns.Add(new DataGridTextColumn { Header = "CURRENT SHA-256", Binding = new Binding("CurrentSha256"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        dg.MouseDoubleClick += (_, _) =>
        {
            if (dg.SelectedItem is FimDriftItem fr)
                AppDialogs.ShowTextViewer(_owner, $"FIM Entry — {fr.Status}", fr.Path,
                    $"Status: {fr.Status}\nPath:\n{fr.Path}\n\nBaseline SHA-256:\n{fr.ExpectedSha256}\n\nCurrent SHA-256:\n{fr.CurrentSha256}");
        };

        btnAdd.Click += (_, _) =>
        {
            var ofd = new OpenFileDialog { Filter = "All Files (*.*)|*.*", Title = "Add Critical File to FIM Baseline" };
            if (ofd.ShowDialog() == true)
            {
                txtPath.Text = ofd.FileName;
                var merged = _core.Hunt.FimBaseline.Select(b => b.Path).Concat([ofd.FileName]);
                var bList = DfirArtifactsCollector.CaptureFimBaseline(merged);
                _core.Hunt.SaveFimBaseline(bList);
                dg.ItemsSource = DfirArtifactsCollector.CheckFimDrift(bList);
                _statusText.Text = $"FIM Baseline updated ({bList.Count} file(s))";
            }
        };
        btnBase.Click += (_, _) =>
        {
            var paths = _core.Hunt.FimBaseline.Select(b => b.Path).Concat(defaultPaths).Concat(string.IsNullOrWhiteSpace(txtPath.Text) ? [] : [txtPath.Text.Trim()]);
            var bList = DfirArtifactsCollector.CaptureFimBaseline(paths);
            _core.Hunt.SaveFimBaseline(bList);
            dg.ItemsSource = DfirArtifactsCollector.CheckFimDrift(bList);
            _core.Audit.Record("FIM_BASELINE", $"{bList.Count} file(s)", "Success");
            _statusText.Text = $"Captured SHA-256 baseline for {bList.Count} critical file(s)";
        };
        btnVerify.Click += (_, _) =>
        {
            if (_core.Hunt.FimBaseline.Count == 0) { MessageBox.Show(_owner, "Capture a baseline first.", "FIM"); return; }
            var drift = DfirArtifactsCollector.CheckFimDrift(_core.Hunt.FimBaseline);
            dg.ItemsSource = drift;
            var changed = drift.Count(d => d.Status is "MODIFIED" or "DELETED");
            _statusText.Text = changed > 0 ? $"⚠ FIM DRIFT: {changed} file(s) changed/deleted!" : $"✓ FIM Verified: {drift.Count} file(s) intact";
        };

        bar.Children.Add(txtPath); bar.Children.Add(btnAdd); bar.Children.Add(btnBase); bar.Children.Add(btnVerify);
        Grid.SetRow(bar, 1); Grid.SetRow(dg, 2);
        sp.Children.Add(t); sp.Children.Add(bar); sp.Children.Add(dg); card.Child = sp;

        if (_core.Hunt.FimBaseline.Count > 0)
            dg.ItemsSource = DfirArtifactsCollector.CheckFimDrift(_core.Hunt.FimBaseline);

        return card;
    }
}
