using System.Globalization;
using System.Windows;

namespace Wlm.Backend;

public sealed record LanguageOption(string Code, string NativeName, string EnglishName, string IsoFlag, bool IsRtl);

/// <summary>
/// Zero-dependency global localization &amp; RTL engine for WLMM.
/// Supports Auto-Detect from any country's Windows UI locale (CultureInfo.CurrentUICulture) plus
/// 16 built-in languages covering every continent, automatic RTL chrome mirroring (Arabic, Hebrew,
/// Urdu, Persian, etc.), and instant live UI switching with zero restart.
/// Technical forensic evidence (raw XML, Event IDs, MITRE IDs, paths, hashes, CLI commands) stays
/// in canonical LTR form so SIEM/DFIR integrity is preserved globally.
/// </summary>
public static class LocalizationService
{
    public static readonly IReadOnlyList<LanguageOption> Languages =
    [
        new("auto",  "Auto (Windows System)", "System Default",      "",   false),
        new("en",    "English",               "English",             "US", false),
        new("hi",    "हिन्दी",                  "Hindi",               "IN", false),
        new("es",    "Español",               "Spanish",             "ES", false),
        new("fr",    "Français",              "French",              "FR", false),
        new("de",    "Deutsch",               "German",              "DE", false),
        new("pt",    "Português",             "Portuguese",          "BR", false),
        new("ar",    "العربية",               "Arabic (RTL)",        "SA", true),
        new("zh-CN", "简体中文",               "Chinese Simplified",  "CN", false),
        new("zh-TW", "繁體中文",               "Chinese Traditional", "TW", false),
        new("ja",    "日本語",                 "Japanese",            "JP", false),
        new("ko",    "한국어",                 "Korean",              "KR", false),
        new("ru",    "Русский",               "Russian",             "RU", false),
        new("id",    "Bahasa Indonesia",      "Indonesian",          "ID", false),
        new("tr",    "Türkçe",                "Turkish",             "TR", false),
        new("it",    "Italiano",              "Italian",             "IT", false),
        new("nl",    "Nederlands",            "Dutch",               "NL", false)
    ];

    public static string SelectedPreference { get; private set; } = "auto";
    public static string ActiveCode { get; private set; } = "en";
    public static bool IsRtl { get; private set; }
    public static FlowDirection ActiveFlowDirection => IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
    public static string ShortBadge => ActiveCode.Equals("zh-CN", StringComparison.OrdinalIgnoreCase) ? "简"
        : ActiveCode.Equals("zh-TW", StringComparison.OrdinalIgnoreCase) ? "繁"
        : ActiveCode.Split('-')[0].ToUpperInvariant();

    public static event Action<string>? LanguageChanged;

    public static string ResolveEffectiveCode(string? preference, CultureInfo? systemUiCulture = null)
    {
        var pref = string.IsNullOrWhiteSpace(preference) ? "auto" : preference.Trim();
        if (!pref.Equals("auto", StringComparison.OrdinalIgnoreCase))
        {
            var exact = Languages.FirstOrDefault(l => l.Code.Equals(pref, StringComparison.OrdinalIgnoreCase));
            if (exact is not null) return exact.Code;
        }

        var ui = systemUiCulture ?? CultureInfo.CurrentUICulture;
        var name = ui.Name;
        if (name.StartsWith("zh-Hant", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("zh-TW", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("zh-HK", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("zh-MO", StringComparison.OrdinalIgnoreCase))
            return "zh-TW";
        if (name.StartsWith("zh", StringComparison.OrdinalIgnoreCase))
            return "zh-CN";

        var two = ui.TwoLetterISOLanguageName.ToLowerInvariant();
        return two switch
        {
            "hi" or "es" or "fr" or "de" or "pt" or "ar" or "ja" or "ko" or "ru" or "id" or "tr" or "it" or "nl" => two,
            _ => "en"
        };
    }

    public static bool ResolveIsRtl(string effectiveCode, string? preference = null, CultureInfo? systemUiCulture = null)
    {
        if (effectiveCode.Equals("ar", StringComparison.OrdinalIgnoreCase)) return true;
        if (string.IsNullOrWhiteSpace(preference) || preference.Equals("auto", StringComparison.OrdinalIgnoreCase))
        {
            var ui = systemUiCulture ?? CultureInfo.CurrentUICulture;
            if (ui.TextInfo.IsRightToLeft) return true;
            var two = ui.TwoLetterISOLanguageName.ToLowerInvariant();
            if (two is "ar" or "he" or "ur" or "fa" or "ps" or "sd" or "yi" or "ku") return true;
        }
        return false;
    }

    public static void Apply(string? preference, CultureInfo? systemUiCulture = null)
    {
        SelectedPreference = string.IsNullOrWhiteSpace(preference) ? "auto" : preference.Trim();
        ActiveCode = ResolveEffectiveCode(SelectedPreference, systemUiCulture);
        IsRtl = ResolveIsRtl(ActiveCode, SelectedPreference, systemUiCulture);
        LanguageChanged?.Invoke(ActiveCode);
    }

    public static string T(string key)
    {
        if (Catalog.TryGetValue(ActiveCode, out var map) && map.TryGetValue(key, out var val))
            return val;
        return English.TryGetValue(key, out var fallback) ? fallback : key;
    }

    public static string FormatPhase(string phase) => phase switch
    {
        "Monitoring" => T("phase.monitoring"),
        "Scanning" => T("phase.scanning"),
        "Stopping" => T("phase.stopping"),
        _ => T("phase.idle")
    };

    private static readonly Dictionary<string, string> English = new(StringComparer.OrdinalIgnoreCase)
    {
        ["app.subtitle"] = "Windows Logs Management & Monitoring",
        ["nav.menu"] = "MENU",
        ["nav.dashboard"] = "Live Dashboard",
        ["nav.configure"] = "Configure",
        ["nav.events"] = "Live Events",
        ["nav.network"] = "Network Logs",
        ["nav.artifacts"] = "Third-Party Artifacts",
        ["nav.threats"] = "Threat Detection",
        ["nav.intelligence"] = "Intelligence Hub",
        ["nav.dfir"] = "DFIR & Hunt",
        ["nav.posture"] = "Audit & Posture",
        ["nav.analytics"] = "Analytics & Forensics",
        ["nav.retention"] = "Retention & Exports",
        ["nav.settings"] = "Settings & Health",

        ["title.dashboard"] = "Live Dashboard",
        ["title.configure"] = "Configure",
        ["title.events"] = "Live Events Explorer",
        ["title.network"] = "Network Logs & Geo-Location Tracker",
        ["title.artifacts"] = "Third-Party Artifacts",
        ["title.threats"] = "Threat & Anomaly Detection",
        ["title.intelligence"] = "Intelligence Hub",
        ["title.dfir"] = "DFIR, Forensics & Hunt",
        ["title.posture"] = "Audit & Telemetry Posture",
        ["title.analytics"] = "Analytics & Forensics",
        ["title.retention"] = "Retention, Backups & Exports",
        ["title.settings"] = "Settings & System Health",

        ["top.eps"] = "EPS",
        ["top.sources"] = "SOURCES",
        ["top.alerts"] = "ALERTS",
        ["top.token"] = "TOKEN",
        ["top.admin"] = "ADMIN",
        ["top.standard"] = "STANDARD",
        ["top.lang_tip"] = "Switch Display Language (Global / RTL)",
        ["win.min"] = "Minimize",
        ["win.max"] = "Maximize",
        ["win.restore"] = "Restore",
        ["win.close"] = "Close",

        ["phase.idle"] = "IDLE",
        ["phase.scanning"] = "SCANNING",
        ["phase.monitoring"] = "MONITORING",
        ["phase.stopping"] = "STOPPING",

        ["footer.dev"] = "Developed by Xpert4Cyber",
        ["footer.license"] = "Open Source · MIT License",
        ["footer.github"] = "GitHub",
        ["footer.donate"] = "Donate",
        ["footer.engine"] = "In-Process Engine Active",
        ["footer.elevate"] = "Run as Administrator",

        ["orb.start"] = "START",
        ["orb.stop"] = "STOP",
        ["orb.live"] = "LIVE",
        ["orb.cancel"] = "CANCEL",
        ["orb.scanning"] = "SCANNING",
        ["orb.deepscan"] = "DEEP SCAN",
        ["orb.sub_start"] = "Deep Scan OS Drive & Monitor",
        ["orb.sub_deepscan"] = "OS Drive · Files · Channels",
        ["orb.sub_stop"] = "Click to stop monitoring",
        ["orb.sub_live"] = "Monitoring active",
        ["orb.sub_scanning"] = "Scanning OS drive…",
        ["dash.caption"] = "Click Start to deep-scan the Windows OS drive & Event Logs first, then stream live telemetry right here inside WLMM.",
        ["dash.overview"] = "Telemetry Command Overview",
        ["dash.overview_sub"] = "In-process Windows telemetry & third-party log monitoring",
        ["dash.open_cfg"] = "Open Configure",
        ["kpi.sources"] = "LOG SOURCES",
        ["kpi.channels"] = "EVENT CHANNELS",
        ["kpi.files"] = "3RD-PARTY FILES",
        ["kpi.eps"] = "LIVE EPS",
        ["kpi.alerts"] = "OPEN ALERTS",
        ["kpi.enterprise"] = "ENTERPRISE ENGINE",

        ["settings.lang"] = "Language & Region (Global / RTL)",
        ["settings.lang_sub"] = "Auto-detects Windows language or choose any language instantly (no restart)",
        ["settings.theme"] = "Appearance (Dark / Light Glass Mode)",
        ["settings.theme_sub"] = "Switches instantly across every panel, chart, dialog & scrollbar",
        ["settings.save"] = "Save Settings",
        ["settings.saved"] = "Settings saved inside WLMM.",
        ["net.missing_db"] = "Optional offline Tracking DB folder not found — place Tracking DB next to WLMM.exe to enable GeoIP maps, threat feeds & external rule packs. Live log monitoring & 159 built-in rules remain active."
    };

    private static Dictionary<string, string> Pack(params (string K, string V)[] items)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in items) d[k] = v;
        return d;
    }

    private static readonly Dictionary<string, Dictionary<string, string>> Catalog = new(StringComparer.OrdinalIgnoreCase)
    {
        ["en"] = English,
        ["hi"] = Pack(
            ("app.subtitle", "विंडोज लॉग प्रबंधन और निगरानी"),
            ("nav.menu", "मेनू"),
            ("nav.dashboard", "लाइव डैशबोर्ड"), ("title.dashboard", "लाइव डैशबोर्ड"),
            ("nav.configure", "कॉन्फ़िगर करें"), ("title.configure", "कॉन्फ़िगर करें"),
            ("nav.events", "लाइव इवेंट्स"), ("title.events", "लाइव इवेंट्स एक्सप्लोरर"),
            ("nav.network", "नेटवर्क लॉग्स"), ("title.network", "नेटवर्क लॉग्स और जियो-लोकेशन"),
            ("nav.artifacts", "थर्ड-पार्टी लॉग्स"), ("title.artifacts", "थर्ड-पार्टी लॉग आर्टिफैक्ट्स"),
            ("nav.threats", "खतरा पहचान"), ("title.threats", "खतरा और विसंगति पहचान"),
            ("nav.intelligence", "इंटेलिजेंस हब"), ("title.intelligence", "इंटेलिजेंस हब"),
            ("nav.dfir", "DFIR और हंट"), ("title.dfir", "DFIR, फ़ोरेंसिक और हंट"),
            ("nav.posture", "ऑडिट और सुरक्षा"), ("title.posture", "ऑडिट और टेलीमेट्री स्थिति"),
            ("nav.analytics", "विश्लेषण"), ("title.analytics", "विश्लेषण और फ़ोरेंसिक"),
            ("nav.retention", "बैकअप और एक्सपोर्ट"), ("title.retention", "रिटेंशन, बैकअप और एक्सपोर्ट"),
            ("nav.settings", "सेटिंग्स और स्वास्थ्य"), ("title.settings", "सेटिंग्स और सिस्टम स्वास्थ्य"),
            ("top.eps", "EPS"), ("top.sources", "स्रोत"), ("top.alerts", "अलर्ट"), ("top.token", "टोकन"),
            ("top.admin", "एडमिन"), ("top.standard", "मानक"), ("top.lang_tip", "प्रदर्शन भाषा बदलें (ग्लोबल / RTL)"),
            ("phase.idle", "निष्क्रिय"), ("phase.scanning", "स्कैन हो रहा है"), ("phase.monitoring", "निगरानी सक्रिय"), ("phase.stopping", "रुक रहा है"),
            ("footer.dev", "Xpert4Cyber द्वारा विकसित"), ("footer.license", "ओपन सोर्स · MIT लाइसेंस"), ("footer.github", "GitHub"),
            ("footer.donate", "दान करें"), ("footer.engine", "इन-प्रोसेस इंजन सक्रिय"), ("footer.elevate", "एडमिन के रूप में चलाएँ"),
            ("orb.start", "शुरू करें"), ("orb.stop", "रोकें"), ("orb.live", "लाइव"), ("orb.cancel", "रद्द"), ("orb.scanning", "स्कैन"), ("orb.deepscan", "डीप स्कैन"),
            ("orb.sub_start", "OS ड्राइव डीप स्कैन और निगरानी"), ("orb.sub_deepscan", "OS ड्राइव · फ़ाइलें · चैनल"),
            ("orb.sub_stop", "निगरानी रोकने के लिए क्लिक करें"), ("orb.sub_live", "निगरानी सक्रिय है"), ("orb.sub_scanning", "OS ड्राइव स्कैन हो रही है…"),
            ("dash.caption", "विंडोज OS ड्राइव और इवेंट लॉग को डीप स्कैन कर लाइव निगरानी शुरू करने के लिए स्टार्ट दबाएँ।"),
            ("dash.overview", "टेलीमेट्री कमांड अवलोकन"), ("dash.overview_sub", "इन-प्रोसेस विंडोज टेलीमेट्री और थर्ड-पार्टी लॉग निगरानी"), ("dash.open_cfg", "कॉन्फ़िगर खोलें"),
            ("kpi.sources", "लॉग स्रोत"), ("kpi.channels", "इवेंट चैनल"), ("kpi.files", "थर्ड-पार्टी फ़ाइलें"),
            ("kpi.eps", "लाइव EPS"), ("kpi.alerts", "खुले अलर्ट"), ("kpi.enterprise", "एंटरप्राइज इंजन"),
            ("settings.lang", "भाषा और क्षेत्र (ग्लोबल / RTL)"), ("settings.lang_sub", "विंडोज भाषा स्वतः पहचानें या तुरंत बदलें (रीस्टार्ट नहीं)"),
            ("settings.theme", "थीम (डार्क / लाइट ग्लास मोड)"), ("settings.theme_sub", "सभी पैनल, चार्ट और डायलॉग तुरंत बदलें"),
            ("settings.save", "सेटिंग्स सहेजें"), ("settings.saved", "सेटिंग्स WLMM में सहेजी गईं।"),
            ("win.min", "छोटा करें"), ("win.max", "बड़ा करें"), ("win.restore", "पुनर्स्थापित करें"), ("win.close", "बंद करें"),
            ("net.missing_db", "वैकल्पिक ऑफ़लाइन Tracking DB फ़ोल्डर नहीं मिला — GeoIP मानचित्र और थ्रेट फ़ीड के लिए इसे WLMM.exe के पास रखें। लाइव निगरानी और 159 अंतर्निर्मित नियम सक्रिय रहते हैं।")
        ),
        ["es"] = Pack(
            ("app.subtitle", "Gestión y Monitoreo de Registros"),
            ("nav.menu", "MENÚ"),
            ("nav.dashboard", "Panel en Vivo"), ("title.dashboard", "Panel en Vivo"),
            ("nav.configure", "Configurar"), ("title.configure", "Configurar"),
            ("nav.events", "Eventos en Vivo"), ("title.events", "Explorador de Eventos"),
            ("nav.network", "Registros de Red"), ("title.network", "Registros de Red y Geolocalización"),
            ("nav.artifacts", "Registros de Terceros"), ("title.artifacts", "Artefactos de Terceros"),
            ("nav.threats", "Detección de Amenazas"), ("title.threats", "Detección de Amenazas"),
            ("nav.intelligence", "Centro de Inteligencia"), ("title.intelligence", "Centro de Inteligencia"),
            ("nav.dfir", "DFIR y Caza"), ("title.dfir", "DFIR, Forense y Caza"),
            ("nav.posture", "Auditoría y Postura"), ("title.posture", "Auditoría y Postura"),
            ("nav.analytics", "Analítica"), ("title.analytics", "Analítica y Forense"),
            ("nav.retention", "Retención y Exportación"), ("title.retention", "Retención, Copias y Exportación"),
            ("nav.settings", "Ajustes y Estado"), ("title.settings", "Ajustes y Salud del Sistema"),
            ("top.eps", "EPS"), ("top.sources", "FUENTES"), ("top.alerts", "ALERTAS"), ("top.token", "TOKEN"),
            ("top.admin", "ADMIN"), ("top.standard", "ESTÁNDAR"), ("top.lang_tip", "Cambiar idioma de interfaz (Global / RTL)"),
            ("phase.idle", "INACTIVO"), ("phase.scanning", "ESCANEANDO"), ("phase.monitoring", "MONITOREANDO"), ("phase.stopping", "DETENIENDO"),
            ("footer.dev", "Desarrollado por Xpert4Cyber"), ("footer.license", "Código Abierto · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Donar"), ("footer.engine", "Motor Interno Activo"), ("footer.elevate", "Ejecutar como Admin"),
            ("orb.start", "INICIAR"), ("orb.stop", "PARAR"), ("orb.live", "EN VIVO"), ("orb.cancel", "CANCELAR"), ("orb.scanning", "ESCANEO"), ("orb.deepscan", "ESCANEO"),
            ("orb.sub_start", "Escanear unidad OS y monitorear"), ("orb.sub_deepscan", "Unidad OS · Archivos · Canales"),
            ("orb.sub_stop", "Clic para detener monitoreo"), ("orb.sub_live", "Monitoreo activo"), ("orb.sub_scanning", "Escaneando unidad OS…"),
            ("dash.caption", "Haz clic en Iniciar para escanear profundamente la unidad OS de Windows y los registros antes de monitorear en vivo."),
            ("dash.overview", "Resumen de Telemetría"), ("dash.overview_sub", "Telemetría interna de Windows y monitoreo de terceros"), ("dash.open_cfg", "Abrir Configurar"),
            ("kpi.sources", "FUENTES"), ("kpi.channels", "CANALES"), ("kpi.files", "ARCHIVOS 3º"),
            ("kpi.eps", "EPS VIVO"), ("kpi.alerts", "ALERTAS"), ("kpi.enterprise", "MOTOR ENTERPRISE"),
            ("settings.lang", "Idioma y Región (Global / RTL)"), ("settings.lang_sub", "Detecta el idioma de Windows o cámbialo al instante"),
            ("settings.theme", "Apariencia (Modo Oscuro / Claro)"), ("settings.theme_sub", "Cambia al instante en todos los paneles, gráficos y diálogos"),
            ("settings.save", "Guardar Ajustes"), ("settings.saved", "Ajustes guardados en WLMM."),
            ("win.min", "Minimizar"), ("win.max", "Maximizar"), ("win.restore", "Restaurar"), ("win.close", "Cerrar"),
            ("net.missing_db", "No se encontró la carpeta opcional Tracking DB — colócala junto a WLMM.exe para mapas GeoIP y reglas externas. El monitoreo en vivo y 159 reglas integradas siguen activos.")
        ),
        ["fr"] = Pack(
            ("app.subtitle", "Gestion et Surveillance des Journaux"),
            ("nav.menu", "MENU"),
            ("nav.dashboard", "Tableau de Bord"), ("title.dashboard", "Tableau de Bord en Direct"),
            ("nav.configure", "Configurer"), ("title.configure", "Configurer"),
            ("nav.events", "Événements en Direct"), ("title.events", "Explorateur d'Événements"),
            ("nav.network", "Journaux Réseau"), ("title.network", "Journaux Réseau & Géolocalisation"),
            ("nav.artifacts", "Journaux Tiers"), ("title.artifacts", "Artefacts Tiers"),
            ("nav.threats", "Détection Menaces"), ("title.threats", "Détection des Menaces"),
            ("nav.intelligence", "Centre d'Analyse"), ("title.intelligence", "Centre d'Intelligence"),
            ("nav.dfir", "DFIR & Chasse"), ("title.dfir", "DFIR, Forensique & Chasse"),
            ("nav.posture", "Audit & Posture"), ("title.posture", "Audit & Posture Télémétrie"),
            ("nav.analytics", "Analytique"), ("title.analytics", "Analytique & Forensique"),
            ("nav.retention", "Rétention & Exports"), ("title.retention", "Rétention, Sauvegardes & Exports"),
            ("nav.settings", "Paramètres & Santé"), ("title.settings", "Paramètres & Santé Système"),
            ("top.eps", "EPS"), ("top.sources", "SOURCES"), ("top.alerts", "ALERTES"), ("top.token", "JETON"),
            ("top.admin", "ADMIN"), ("top.standard", "STANDARD"), ("top.lang_tip", "Changer la langue d'affichage (Global / RTL)"),
            ("phase.idle", "INACTIF"), ("phase.scanning", "ANALYSE"), ("phase.monitoring", "ACTIF"), ("phase.stopping", "ARRÊT"),
            ("footer.dev", "Développé par Xpert4Cyber"), ("footer.license", "Open Source · Licence MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Faire un don"), ("footer.engine", "Moteur Intégré Actif"), ("footer.elevate", "Exécuter en Admin"),
            ("orb.start", "DÉMARRER"), ("orb.stop", "ARRÊTER"), ("orb.live", "EN DIRECT"), ("orb.cancel", "ANNULER"), ("orb.scanning", "ANALYSE"), ("orb.deepscan", "SCAN"),
            ("orb.sub_start", "Analyser disque OS et surveiller"), ("orb.sub_deepscan", "Disque OS · Fichiers · Canaux"),
            ("orb.sub_stop", "Cliquer pour arrêter la surveillance"), ("orb.sub_live", "Surveillance active"), ("orb.sub_scanning", "Analyse du disque OS…"),
            ("dash.caption", "Cliquez sur Démarrer pour analyser en profondeur le disque OS Windows et les journaux avant la surveillance en direct."),
            ("dash.overview", "Vue d'Ensemble Télémétrie"), ("dash.overview_sub", "Télémétrie Windows intégrée et surveillance de journaux tiers"), ("dash.open_cfg", "Ouvrir Configurer"),
            ("kpi.sources", "SOURCES"), ("kpi.channels", "CANAUX"), ("kpi.files", "FICHIERS TIERS"),
            ("kpi.eps", "EPS DIRECT"), ("kpi.alerts", "ALERTES"), ("kpi.enterprise", "MOTEUR ENTERPRISE"),
            ("settings.lang", "Langue et Région (Global / RTL)"), ("settings.lang_sub", "Détection auto Windows ou changement instantané"),
            ("settings.theme", "Apparence (Mode Sombre / Clair)"), ("settings.theme_sub", "Changement instantané sur chaque panneau, graphique et dialogue"),
            ("settings.save", "Enregistrer"), ("settings.saved", "Paramètres enregistrés."),
            ("win.min", "Réduire"), ("win.max", "Agrandir"), ("win.restore", "Restaurer"), ("win.close", "Fermer"),
            ("net.missing_db", "Dossier optionnel Tracking DB introuvable — placez-le près de WLMM.exe pour activer les cartes GeoIP et règles externes. La surveillance et 159 règles intégrées restent actives.")
        ),
        ["de"] = Pack(
            ("app.subtitle", "Windows-Protokollverwaltung & Monitoring"),
            ("nav.menu", "MENÜ"),
            ("nav.dashboard", "Live-Dashboard"), ("title.dashboard", "Live-Dashboard"),
            ("nav.configure", "Konfigurieren"), ("title.configure", "Konfigurieren"),
            ("nav.events", "Live-Ereignisse"), ("title.events", "Live-Ereignis-Explorer"),
            ("nav.network", "Netzwerk-Logs"), ("title.network", "Netzwerk-Logs & Geo-Tracking"),
            ("nav.artifacts", "Drittanbieter-Logs"), ("title.artifacts", "Drittanbieter-Artefakte"),
            ("nav.threats", "Bedrohungserkennung"), ("title.threats", "Bedrohungs- & Anomalieerkennung"),
            ("nav.intelligence", "Analyse-Zentrum"), ("title.intelligence", "Intelligence Hub"),
            ("nav.dfir", "DFIR & Suche"), ("title.dfir", "DFIR, Forensik & Jagd"),
            ("nav.posture", "Audit & Status"), ("title.posture", "Audit & Telemetrie-Status"),
            ("nav.analytics", "Analytik"), ("title.analytics", "Analytik & Forensik"),
            ("nav.retention", "Aufbewahrung & Export"), ("title.retention", "Aufbewahrung, Backups & Export"),
            ("nav.settings", "Einstellungen"), ("title.settings", "Einstellungen & Systemstatus"),
            ("top.eps", "EPS"), ("top.sources", "QUELLEN"), ("top.alerts", "ALARME"), ("top.token", "TOKEN"),
            ("top.admin", "ADMIN"), ("top.standard", "STANDARD"), ("top.lang_tip", "Anzeigesprache wechseln (Global / RTL)"),
            ("phase.idle", "BEREIT"), ("phase.scanning", "SCANNT"), ("phase.monitoring", "ÜBERWACHT"), ("phase.stopping", "STOPPT"),
            ("footer.dev", "Entwickelt von Xpert4Cyber"), ("footer.license", "Open Source · MIT-Lizenz"), ("footer.github", "GitHub"),
            ("footer.donate", "Spenden"), ("footer.engine", "Interne Engine Aktiv"), ("footer.elevate", "Als Admin starten"),
            ("orb.start", "START"), ("orb.stop", "STOPP"), ("orb.live", "LIVE"), ("orb.cancel", "ABBRUCH"), ("orb.scanning", "SCANNT"), ("orb.deepscan", "TIEFENSCAN"),
            ("orb.sub_start", "OS-Laufwerk tief scannen"), ("orb.sub_deepscan", "OS-Laufwerk · Dateien · Kanäle"),
            ("orb.sub_stop", "Klicken zum Stoppen"), ("orb.sub_live", "Überwachung aktiv"), ("orb.sub_scanning", "OS-Laufwerk wird gescannt…"),
            ("dash.caption", "Start klicken, um das Windows-OS-Laufwerk und Ereignisprotokolle tief zu scannen und live zu überwachen."),
            ("dash.overview", "Telemetrie-Übersicht"), ("dash.overview_sub", "Interne Windows-Telemetrie & Drittanbieter-Log-Monitoring"), ("dash.open_cfg", "Konfiguration öffnen"),
            ("kpi.sources", "LOG-QUELLEN"), ("kpi.channels", "KANÄLE"), ("kpi.files", "DRITT-DATEIEN"),
            ("kpi.eps", "LIVE-EPS"), ("kpi.alerts", "ALARME"), ("kpi.enterprise", "ENTERPRISE-ENGINE"),
            ("settings.lang", "Sprache & Region (Global / RTL)"), ("settings.lang_sub", "Windows-Sprache automatisch erkennen oder sofort wechseln"),
            ("settings.theme", "Design (Dunkel / Hell)"), ("settings.theme_sub", "Wechselt sofort in jedem Panel, Diagramm und Dialog"),
            ("settings.save", "Speichern"), ("settings.saved", "Einstellungen gespeichert."),
            ("win.min", "Minimieren"), ("win.max", "Maximieren"), ("win.restore", "Wiederherstellen"), ("win.close", "Schließen"),
            ("net.missing_db", "Optionaler Tracking DB-Ordner nicht gefunden — neben WLMM.exe legen für GeoIP-Karten und externe Regeln. Live-Monitoring & 159 integrierte Regeln bleiben aktiv.")
        ),
        ["pt"] = Pack(
            ("app.subtitle", "Gerenciamento e Monitoramento de Logs"),
            ("nav.menu", "MENU"),
            ("nav.dashboard", "Painel ao Vivo"), ("title.dashboard", "Painel ao Vivo"),
            ("nav.configure", "Configurar"), ("title.configure", "Configurar"),
            ("nav.events", "Eventos ao Vivo"), ("title.events", "Explorador de Eventos"),
            ("nav.network", "Logs de Rede"), ("title.network", "Logs de Rede e Geolocalização"),
            ("nav.artifacts", "Logs de Terceiros"), ("title.artifacts", "Artefatos de Terceiros"),
            ("nav.threats", "Detecção de Ameaças"), ("title.threats", "Detecção de Ameaças"),
            ("nav.intelligence", "Central de Inteligência"), ("title.intelligence", "Central de Inteligência"),
            ("nav.dfir", "DFIR e Caça"), ("title.dfir", "DFIR, Forense e Caça"),
            ("nav.posture", "Auditoria e Postura"), ("title.posture", "Auditoria e Postura"),
            ("nav.analytics", "Análise"), ("title.analytics", "Análise e Forense"),
            ("nav.retention", "Retenção e Exportação"), ("title.retention", "Retenção, Backups e Exportação"),
            ("nav.settings", "Configurações"), ("title.settings", "Configurações e Saúde"),
            ("top.eps", "EPS"), ("top.sources", "FONTES"), ("top.alerts", "ALERTAS"), ("top.token", "TOKEN"),
            ("top.admin", "ADMIN"), ("top.standard", "PADRÃO"), ("top.lang_tip", "Alterar idioma de exibição (Global / RTL)"),
            ("phase.idle", "OCIOSO"), ("phase.scanning", "VERIFICANDO"), ("phase.monitoring", "ATIVO"), ("phase.stopping", "PARANDO"),
            ("footer.dev", "Desenvolvido por Xpert4Cyber"), ("footer.license", "Código Aberto · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Doar"), ("footer.engine", "Motor Interno Ativo"), ("footer.elevate", "Executar como Admin"),
            ("orb.start", "INICIAR"), ("orb.stop", "PARAR"), ("orb.live", "AO VIVO"), ("orb.cancel", "CANCELAR"), ("orb.scanning", "VARREDURA"), ("orb.deepscan", "SCAN"),
            ("orb.sub_start", "Escanear disco OS e monitorar"), ("orb.sub_deepscan", "Disco OS · Arquivos · Canais"),
            ("orb.sub_stop", "Clique para parar"), ("orb.sub_live", "Monitoramento ativo"), ("orb.sub_scanning", "Verificando disco OS…"),
            ("dash.caption", "Clique em Iniciar para fazer varredura profunda no disco OS do Windows e iniciar o monitoramento ao vivo."),
            ("dash.overview", "Visão Geral da Telemetria"), ("dash.overview_sub", "Telemetria Windows integrada e monitoramento de logs de terceiros"), ("dash.open_cfg", "Abrir Configurar"),
            ("kpi.sources", "FONTES"), ("kpi.channels", "CANAIS"), ("kpi.files", "ARQUIVOS 3º"),
            ("kpi.eps", "EPS VIVO"), ("kpi.alerts", "ALERTAS"), ("kpi.enterprise", "MOTOR ENTERPRISE"),
            ("settings.lang", "Idioma e Região (Global / RTL)"), ("settings.lang_sub", "Detecta o idioma do Windows ou altera instantaneamente"),
            ("settings.theme", "Aparência (Escuro / Claro)"), ("settings.theme_sub", "Alterna instantaneamente em todos os painéis, gráficos e diálogos"),
            ("settings.save", "Salvar"), ("settings.saved", "Configurações salvas no WLMM."),
            ("win.min", "Minimizar"), ("win.max", "Maximizar"), ("win.restore", "Restaurar"), ("win.close", "Fechar"),
            ("net.missing_db", "Pasta opcional Tracking DB não encontrada — coloque-a ao lado de WLMM.exe para mapas GeoIP e regras externas. O monitoramento e 159 regras integradas seguem ativos.")
        ),
        ["ar"] = Pack(
            ("app.subtitle", "إدارة ومراقبة سجلات ويندوز"),
            ("nav.menu", "القائمة"),
            ("nav.dashboard", "لوحة القيادة"), ("title.dashboard", "لوحة القيادة المباشرة"),
            ("nav.configure", "الإعدادات والفحص"), ("title.configure", "التهيئة والفحص العميق"),
            ("nav.events", "الأحداث المباشرة"), ("title.events", "مستكشف الأحداث المباشرة"),
            ("nav.network", "سجلات الشبكة"), ("title.network", "سجلات الشبكة والخريطة الجغرافية"),
            ("nav.artifacts", "سجلات البرامج"), ("title.artifacts", "سجلات الطرف الثالث"),
            ("nav.threats", "كشف التهديدات"), ("title.threats", "كشف التهديدات والشذوذ"),
            ("nav.intelligence", "مركز التحليل"), ("title.intelligence", "مركز الاستخبارات"),
            ("nav.dfir", "التحقيق الجنائي"), ("title.dfir", "التحقيق الرقمي والصيد"),
            ("nav.posture", "التدقيق والأمان"), ("title.posture", "التدقيق وحالة الأمان"),
            ("nav.analytics", "التحليلات"), ("title.analytics", "التحليلات والأدلة الرقمية"),
            ("nav.retention", "النسخ والتصدير"), ("title.retention", "الاحتفاظ والنسخ والتصدير"),
            ("nav.settings", "الإعدادات والصحة"), ("title.settings", "الإعدادات وصحة النظام"),
            ("top.eps", "EPS"), ("top.sources", "المصادر"), ("top.alerts", "التنبيهات"), ("top.token", "الصلاحية"),
            ("top.admin", "مسؤول"), ("top.standard", "قياسي"), ("top.lang_tip", "تغيير لغة العرض (عالمي / RTL)"),
            ("phase.idle", "خامل"), ("phase.scanning", "فحص"), ("phase.monitoring", "مراقبة"), ("phase.stopping", "إيقاف"),
            ("footer.dev", "تطوير Xpert4Cyber"), ("footer.license", "مفتوح المصدر · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "تبرع"), ("footer.engine", "المحرك الداخلي نشط"), ("footer.elevate", "تشغيل كمسؤول"),
            ("orb.start", "ابدأ"), ("orb.stop", "إيقاف"), ("orb.live", "مباشر"), ("orb.cancel", "إلغاء"), ("orb.scanning", "جاري الفحص"), ("orb.deepscan", "فحص عميق"),
            ("orb.sub_start", "فحص قرص النظام والمراقبة"), ("orb.sub_deepscan", "قرص النظام · الملفات · القنوات"),
            ("orb.sub_stop", "انقر لإيقاف المراقبة"), ("orb.sub_live", "المراقبة نشطة"), ("orb.sub_scanning", "جاري فحص قرص النظام…"),
            ("dash.caption", "انقر على ابدأ للفحص العميق لقرص نظام ويندوز وسجلات الأحداث ثم عرض المراقبة المباشرة."),
            ("dash.overview", "نظرة عامة على المراقبة"), ("dash.overview_sub", "مراقبة داخلية لسجلات ويندوز وبرامج الطرف الثالث"), ("dash.open_cfg", "فتح التهيئة"),
            ("kpi.sources", "مصادر السجل"), ("kpi.channels", "قنوات الأحداث"), ("kpi.files", "ملفات الطرف الثالث"),
            ("kpi.eps", "أحداث/ثانية"), ("kpi.alerts", "التنبيهات"), ("kpi.enterprise", "المحرك المؤسسي"),
            ("settings.lang", "اللغة والمنطقة (عالمي / RTL)"), ("settings.lang_sub", "كشف لغة ويندوز تلقائياً أو التبديل فوراً بدون إعادة تشغيل"),
            ("settings.theme", "المظهر (داكن / فاتح)"), ("settings.theme_sub", "يتبدل فوراً عبر جميع اللوحات والرسوم والنوافذ"),
            ("settings.save", "حفظ الإعدادات"), ("settings.saved", "تم حفظ الإعدادات."),
            ("win.min", "تصغير"), ("win.max", "تكبير"), ("win.restore", "استعادة"), ("win.close", "إغلاق"),
            ("net.missing_db", "مجلد Tracking DB الاختياري غير موجود — ضعه بجوار WLMM.exe لتفعيل خرائط GeoIP وقواعد التهديد. المراقبة المباشرة و159 قاعدة مدمجة تظل نشطة.")
        ),
        ["zh-CN"] = Pack(
            ("app.subtitle", "Windows 日志管理与监控"),
            ("nav.menu", "菜单"),
            ("nav.dashboard", "实时仪表盘"), ("title.dashboard", "实时仪表盘"),
            ("nav.configure", "配置与扫描"), ("title.configure", "配置与深度扫描"),
            ("nav.events", "实时事件"), ("title.events", "实时事件浏览器"),
            ("nav.network", "网络日志"), ("title.network", "网络日志与地理定位"),
            ("nav.artifacts", "第三方日志"), ("title.artifacts", "第三方日志构件"),
            ("nav.threats", "威胁检测"), ("title.threats", "威胁与异常检测"),
            ("nav.intelligence", "智能分析中心"), ("title.intelligence", "智能分析中心"),
            ("nav.dfir", "DFIR 取证与狩猎"), ("title.dfir", "DFIR 取证与威胁狩猎"),
            ("nav.posture", "审计与合规"), ("title.posture", "审计与遥测状态"),
            ("nav.analytics", "统计分析"), ("title.analytics", "分析与取证"),
            ("nav.retention", "保留与导出"), ("title.retention", "保留、备份与导出"),
            ("nav.settings", "设置与健康"), ("title.settings", "设置与系统健康"),
            ("top.eps", "EPS"), ("top.sources", "来源"), ("top.alerts", "告警"), ("top.token", "权限"),
            ("top.admin", "管理员"), ("top.standard", "标准"), ("top.lang_tip", "切换显示语言（全球 / RTL）"),
            ("phase.idle", "空闲"), ("phase.scanning", "扫描中"), ("phase.monitoring", "监控中"), ("phase.stopping", "停止中"),
            ("footer.dev", "由 Xpert4Cyber 开发"), ("footer.license", "开源软件 · MIT 协议"), ("footer.github", "GitHub"),
            ("footer.donate", "赞助"), ("footer.engine", "内置引擎运行中"), ("footer.elevate", "以管理员运行"),
            ("orb.start", "启动"), ("orb.stop", "停止"), ("orb.live", "实时"), ("orb.cancel", "取消"), ("orb.scanning", "扫描中"), ("orb.deepscan", "深度扫描"),
            ("orb.sub_start", "扫描系统盘并监控"), ("orb.sub_deepscan", "系统盘 · 文件 · 通道"),
            ("orb.sub_stop", "点击停止监控"), ("orb.sub_live", "监控运行中"), ("orb.sub_scanning", "正在扫描系统盘…"),
            ("dash.caption", "点击启动以深度扫描 Windows 系统盘与事件日志，随后在此实时显示遥测流。"),
            ("dash.overview", "遥测指挥概览"), ("dash.overview_sub", "进程内 Windows 遥测与第三方日志监控"), ("dash.open_cfg", "打开配置"),
            ("kpi.sources", "日志来源"), ("kpi.channels", "事件通道"), ("kpi.files", "第三方文件"),
            ("kpi.eps", "实时 EPS"), ("kpi.alerts", "待处理告警"), ("kpi.enterprise", "企业级引擎"),
            ("settings.lang", "语言与区域 (全球 / RTL)"), ("settings.lang_sub", "自动检测系统语言或即时切换（无需重启）"),
            ("settings.theme", "外观 (深色 / 浅色玻璃)"), ("settings.theme_sub", "即时切换所有面板、图表与对话框"),
            ("settings.save", "保存设置"), ("settings.saved", "设置已保存。"),
            ("win.min", "最小化"), ("win.max", "最大化"), ("win.restore", "还原"), ("win.close", "关闭"),
            ("net.missing_db", "未找到可选离线 Tracking DB 文件夹 — 请放在 WLMM.exe 同级目录以启用 GeoIP 地图与外部规则。实时监控和 159 条内置规则仍保持可用。")
        ),
        ["zh-TW"] = Pack(
            ("app.subtitle", "Windows 日誌管理與監控"),
            ("nav.menu", "選單"),
            ("nav.dashboard", "即時儀表板"), ("title.dashboard", "即時儀表板"),
            ("nav.configure", "設定與掃描"), ("title.configure", "設定與深度掃描"),
            ("nav.events", "即時事件"), ("title.events", "即時事件瀏覽器"),
            ("nav.network", "網路日誌"), ("title.network", "網路日誌與地理定位"),
            ("nav.artifacts", "第三方日誌"), ("title.artifacts", "第三方日誌構件"),
            ("nav.threats", "威脅偵測"), ("title.threats", "威脅與異常偵測"),
            ("nav.intelligence", "智慧分析中心"), ("title.intelligence", "智慧分析中心"),
            ("nav.dfir", "DFIR 鑑識與狩獵"), ("title.dfir", "DFIR 鑑識與威脅狩獵"),
            ("nav.posture", "稽核與合規"), ("title.posture", "稽核與遙測狀態"),
            ("nav.analytics", "統計分析"), ("title.analytics", "分析與鑑識"),
            ("nav.retention", "保留與匯出"), ("title.retention", "保留、備份與匯出"),
            ("nav.settings", "設定與健康"), ("title.settings", "設定與系統健康"),
            ("top.eps", "EPS"), ("top.sources", "來源"), ("top.alerts", "警報"), ("top.token", "權限"),
            ("top.admin", "管理員"), ("top.standard", "標準"), ("top.lang_tip", "切換顯示語言（全球 / RTL）"),
            ("phase.idle", "閒置"), ("phase.scanning", "掃描中"), ("phase.monitoring", "監控中"), ("phase.stopping", "停止中"),
            ("footer.dev", "由 Xpert4Cyber 開發"), ("footer.license", "開源軟體 · MIT 授權"), ("footer.github", "GitHub"),
            ("footer.donate", "贊助"), ("footer.engine", "內建引擎運行中"), ("footer.elevate", "以管理員執行"),
            ("orb.start", "啟動"), ("orb.stop", "停止"), ("orb.live", "即時"), ("orb.cancel", "取消"), ("orb.scanning", "掃描中"), ("orb.deepscan", "深度掃描"),
            ("orb.sub_start", "掃描系統碟並監控"), ("orb.sub_deepscan", "系統碟 · 檔案 · 通道"),
            ("orb.sub_stop", "點擊停止監控"), ("orb.sub_live", "監控執行中"), ("orb.sub_scanning", "正在掃描系統碟…"),
            ("dash.caption", "點擊啟動以深度掃描 Windows 系統碟與事件日誌，隨後在此即時顯示遙測資料。"),
            ("dash.overview", "遙測指揮概覽"), ("dash.overview_sub", "處理程序內 Windows 遙測與第三方日誌監控"), ("dash.open_cfg", "開啟設定"),
            ("kpi.sources", "日誌來源"), ("kpi.channels", "事件通道"), ("kpi.files", "第三方檔案"),
            ("kpi.eps", "即時 EPS"), ("kpi.alerts", "待處理警報"), ("kpi.enterprise", "企業級引擎"),
            ("settings.lang", "語言與區域 (全球 / RTL)"), ("settings.lang_sub", "自動偵測 Windows 語言或即時切換（免重啟）"),
            ("settings.theme", "外觀 (深色 / 淺色)"), ("settings.theme_sub", "即時套用至所有面板、圖表與對話框"),
            ("settings.save", "儲存設定"), ("settings.saved", "設定已儲存。"),
            ("win.min", "最小化"), ("win.max", "最大化"), ("win.restore", "還原"), ("win.close", "關閉"),
            ("net.missing_db", "找不到選用的離線 Tracking DB 資料夾 — 請置於 WLMM.exe 旁以啟用 GeoIP 地圖與外部規則。即時監控與 159 條內建規則仍正常運作。")
        ),
        ["ja"] = Pack(
            ("app.subtitle", "Windows ログ管理・監視ツール"),
            ("nav.menu", "メニュー"),
            ("nav.dashboard", "ダッシュボード"), ("title.dashboard", "ライブダッシュボード"),
            ("nav.configure", "構成・スキャン"), ("title.configure", "構成と詳細スキャン"),
            ("nav.events", "ライブイベント"), ("title.events", "ライブイベント一覧"),
            ("nav.network", "ネットワークログ"), ("title.network", "ネットワークログ・位置追跡"),
            ("nav.artifacts", "外部アプリログ"), ("title.artifacts", "サードパーティログ"),
            ("nav.threats", "脅威検出"), ("title.threats", "脅威・異常検出"),
            ("nav.intelligence", "分析ハブ"), ("title.intelligence", "インテリジェンスハブ"),
            ("nav.dfir", "DFIR・調査"), ("title.dfir", "DFIR・フォレンジック"),
            ("nav.posture", "監査・態勢"), ("title.posture", "監査とテレメトリ態勢"),
            ("nav.analytics", "分析"), ("title.analytics", "分析・フォレンジック"),
            ("nav.retention", "保管・出力"), ("title.retention", "保管・バックアップ・出力"),
            ("nav.settings", "設定・状態"), ("title.settings", "設定とシステム状態"),
            ("top.eps", "EPS"), ("top.sources", "ソース"), ("top.alerts", "アラート"), ("top.token", "権限"),
            ("top.admin", "管理者"), ("top.standard", "標準"), ("top.lang_tip", "表示言語を切替 (グローバル / RTL)"),
            ("phase.idle", "待機中"), ("phase.scanning", "スキャン中"), ("phase.monitoring", "監視中"), ("phase.stopping", "停止中"),
            ("footer.dev", "開発: Xpert4Cyber"), ("footer.license", "オープンソース · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "支援"), ("footer.engine", "内蔵エンジン稼働中"), ("footer.elevate", "管理者として実行"),
            ("orb.start", "開始"), ("orb.stop", "停止"), ("orb.live", "監視中"), ("orb.cancel", "中止"), ("orb.scanning", "スキャン"), ("orb.deepscan", "スキャン"),
            ("orb.sub_start", "OSドライブを詳細スキャン"), ("orb.sub_deepscan", "OSドライブ · ファイル · チャネル"),
            ("orb.sub_stop", "クリックで監視停止"), ("orb.sub_live", "監視稼働中"), ("orb.sub_scanning", "OSドライブをスキャン中…"),
            ("dash.caption", "開始をクリックして Windows OS ドライブとイベントログを詳細スキャンし、リアルタイム監視を開始します。"),
            ("dash.overview", "テレメトリ概要"), ("dash.overview_sub", "内蔵 Windows テレメトリ・サードパーティログ監視"), ("dash.open_cfg", "構成を開く"),
            ("kpi.sources", "ログソース"), ("kpi.channels", "チャネル"), ("kpi.files", "外部ファイル"),
            ("kpi.eps", "ライブEPS"), ("kpi.alerts", "アラート"), ("kpi.enterprise", "エンタープライズ"),
            ("settings.lang", "言語と地域 (グローバル / RTL)"), ("settings.lang_sub", "Windows の言語を自動検出または再起動なしで即時切替"),
            ("settings.theme", "外観 (ダーク / ライト)"), ("settings.theme_sub", "全パネル・グラフ・ダイアログに即時反映"),
            ("settings.save", "保存"), ("settings.saved", "設定を保存しました。"),
            ("win.min", "最小化"), ("win.max", "最大化"), ("win.restore", "元に戻す"), ("win.close", "閉じる"),
            ("net.missing_db", "任意のオフライン Tracking DB フォルダが見つかりません — WLMM.exe の横に配置すると GeoIP マップと外部ルールが有効になります。ライブ監視と 159 の内蔵ルールは引き続き動作します。")
        ),
        ["ko"] = Pack(
            ("app.subtitle", "Windows 로그 관리 및 모니터링"),
            ("nav.menu", "메뉴"),
            ("nav.dashboard", "실시간 대시보드"), ("title.dashboard", "실시간 대시보드"),
            ("nav.configure", "구성 및 스캔"), ("title.configure", "구성 및 정밀 스캔"),
            ("nav.events", "실시간 이벤트"), ("title.events", "실시간 이벤트 탐색기"),
            ("nav.network", "네트워크 로그"), ("title.network", "네트워크 로그 및 위치 추적"),
            ("nav.artifacts", "타사 로그"), ("title.artifacts", "타사 로그 아티팩트"),
            ("nav.threats", "위협 탐지"), ("title.threats", "위협 및 이상 탐지"),
            ("nav.intelligence", "분석 허브"), ("title.intelligence", "인텔리전스 허브"),
            ("nav.dfir", "DFIR 및 추적"), ("title.dfir", "DFIR, 포렌식 및 위협 추적"),
            ("nav.posture", "감사 및 보안"), ("title.posture", "감사 및 텔레메트리 상태"),
            ("nav.analytics", "통계 분석"), ("title.analytics", "분석 및 포렌식"),
            ("nav.retention", "보관 및 내보내기"), ("title.retention", "보관, 백업 및 내보내기"),
            ("nav.settings", "설정 및 상태"), ("title.settings", "설정 및 시스템 상태"),
            ("top.eps", "EPS"), ("top.sources", "소스"), ("top.alerts", "알림"), ("top.token", "권한"),
            ("top.admin", "관리자"), ("top.standard", "표준"), ("top.lang_tip", "표시 언어 전환 (글로벌 / RTL)"),
            ("phase.idle", "대기"), ("phase.scanning", "스캔 중"), ("phase.monitoring", "모니터링"), ("phase.stopping", "중지 중"),
            ("footer.dev", "개발: Xpert4Cyber"), ("footer.license", "오픈 소스 · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "후원"), ("footer.engine", "내장 엔진 활성"), ("footer.elevate", "관리자 권한 실행"),
            ("orb.start", "시작"), ("orb.stop", "중지"), ("orb.live", "실시간"), ("orb.cancel", "취소"), ("orb.scanning", "스캔"), ("orb.deepscan", "정밀 스캔"),
            ("orb.sub_start", "OS 드라이브 스캔 및 감시"), ("orb.sub_deepscan", "OS 드라이브 · 파일 · 채널"),
            ("orb.sub_stop", "클릭하여 모니터링 중지"), ("orb.sub_live", "모니터링 활성"), ("orb.sub_scanning", "OS 드라이브 스캔 중…"),
            ("dash.caption", "시작을 눌러 Windows OS 드라이브와 이벤트 로그를 정밀 스캔한 뒤 실시간 텔레메트리를 모니터링하세요."),
            ("dash.overview", "텔레메트리 개요"), ("dash.overview_sub", "내장 Windows 텔레메트리 및 타사 로그 모니터링"), ("dash.open_cfg", "구성 열기"),
            ("kpi.sources", "로그 소스"), ("kpi.channels", "이벤트 채널"), ("kpi.files", "타사 파일"),
            ("kpi.eps", "실시간 EPS"), ("kpi.alerts", "열린 알림"), ("kpi.enterprise", "엔터프라이즈 엔진"),
            ("settings.lang", "언어 및 지역 (글로벌 / RTL)"), ("settings.lang_sub", "Windows 언어 자동 감지 또는 재시작 없이 즉시 변경"),
            ("settings.theme", "테마 (다크 / 라이트)"), ("settings.theme_sub", "모든 패널, 차트 및 대화 상자에 즉시 적용"),
            ("settings.save", "설정 저장"), ("settings.saved", "설정이 저장되었습니다."),
            ("win.min", "최소화"), ("win.max", "최대화"), ("win.restore", "복원"), ("win.close", "닫기"),
            ("net.missing_db", "선택 사항인 오프라인 Tracking DB 폴더를 찾을 수 없습니다 — WLMM.exe 옆에 두면 GeoIP 지도와 외부 규칙이 활성화됩니다. 실시간 모니터링과 159개 내장 규칙은 계속 작동합니다.")
        ),
        ["ru"] = Pack(
            ("app.subtitle", "Управление и мониторинг журналов"),
            ("nav.menu", "МЕНЮ"),
            ("nav.dashboard", "Главная панель"), ("title.dashboard", "Панель мониторинга"),
            ("nav.configure", "Настройка"), ("title.configure", "Настройка и сканирование"),
            ("nav.events", "События"), ("title.events", "Просмотр событий"),
            ("nav.network", "Сетевые журналы"), ("title.network", "Сетевые журналы и карта"),
            ("nav.artifacts", "Сторонние логи"), ("title.artifacts", "Сторонние журналы"),
            ("nav.threats", "Обнаружение угроз"), ("title.threats", "Обнаружение угроз"),
            ("nav.intelligence", "Аналитика угроз"), ("title.intelligence", "Центр аналитики"),
            ("nav.dfir", "DFIR и поиск"), ("title.dfir", "DFIR, криминалистика и поиск"),
            ("nav.posture", "Аудит и статус"), ("title.posture", "Аудит и телеметрия"),
            ("nav.analytics", "Аналитика"), ("title.analytics", "Аналитика и криминалистика"),
            ("nav.retention", "Архив и экспорт"), ("title.retention", "Хранение и экспорт"),
            ("nav.settings", "Параметры"), ("title.settings", "Параметры и состояние"),
            ("top.eps", "EPS"), ("top.sources", "ИСТОЧНИКИ"), ("top.alerts", "ТРЕВОГИ"), ("top.token", "ПРАВА"),
            ("top.admin", "АДМИН"), ("top.standard", "ОБЫЧНЫЙ"), ("top.lang_tip", "Сменить язык интерфейса (Глобальный / RTL)"),
            ("phase.idle", "ОЖИДАНИЕ"), ("phase.scanning", "СКАН"), ("phase.monitoring", "АКТИВЕН"), ("phase.stopping", "СТОП"),
            ("footer.dev", "Разработал Xpert4Cyber"), ("footer.license", "Открытый код · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Поддержать"), ("footer.engine", "Встроенный движок активен"), ("footer.elevate", "Запуск от админа"),
            ("orb.start", "СТАРТ"), ("orb.stop", "СТОП"), ("orb.live", "LIVE"), ("orb.cancel", "ОТМЕНА"), ("orb.scanning", "СКАН"), ("orb.deepscan", "СКАН"),
            ("orb.sub_start", "Сканировать диск ОС"), ("orb.sub_deepscan", "Диск ОС · Файлы · Каналы"),
            ("orb.sub_stop", "Нажмите для остановки"), ("orb.sub_live", "Мониторинг активен"), ("orb.sub_scanning", "Сканирование диска ОС…"),
            ("dash.caption", "Нажмите Старт для глубокого сканирования системного диска Windows и запуска мониторинга."),
            ("dash.overview", "Обзор телеметрии"), ("dash.overview_sub", "Встроенная телеметрия Windows и мониторинг сторонних логов"), ("dash.open_cfg", "Открыть настройку"),
            ("kpi.sources", "ИСТОЧНИКИ"), ("kpi.channels", "КАНАЛЫ"), ("kpi.files", "ФАЙЛЫ 3-Й СТОРОНЫ"),
            ("kpi.eps", "LIVE EPS"), ("kpi.alerts", "ТРЕВОГИ"), ("kpi.enterprise", "ENTERPRISE ДВИЖОК"),
            ("settings.lang", "Язык и регион (Глобальный / RTL)"), ("settings.lang_sub", "Автоопределение языка Windows или мгновенное переключение"),
            ("settings.theme", "Тема (Тёмная / Светлая)"), ("settings.theme_sub", "Мгновенное переключение во всех панелях, графиках и окнах"),
            ("settings.save", "Сохранить"), ("settings.saved", "Настройки сохранены."),
            ("win.min", "Свернуть"), ("win.max", "Развернуть"), ("win.restore", "Восстановить"), ("win.close", "Закрыть"),
            ("net.missing_db", "Дополнительная папка Tracking DB не найдена — поместите её рядом с WLMM.exe для карт GeoIP и внешних правил. Мониторинг и 159 встроенное правило активны.")
        ),
        ["id"] = Pack(
            ("app.subtitle", "Manajemen & Pemantauan Log Windows"),
            ("nav.menu", "MENU"),
            ("nav.dashboard", "Dasbor Langsung"), ("title.dashboard", "Dasbor Langsung"),
            ("nav.configure", "Konfigurasi"), ("title.configure", "Konfigurasi & Pindai"),
            ("nav.events", "Event Langsung"), ("title.events", "Penjelajah Event"),
            ("nav.network", "Log Jaringan"), ("title.network", "Log Jaringan & Peta Geo"),
            ("nav.artifacts", "Log Pihak Ketiga"), ("title.artifacts", "Artefak Pihak Ketiga"),
            ("nav.threats", "Deteksi Ancaman"), ("title.threats", "Deteksi Ancaman & Anomali"),
            ("nav.intelligence", "Pusat Analisis"), ("title.intelligence", "Pusat Intelijen"),
            ("nav.dfir", "DFIR & Berburu"), ("title.dfir", "DFIR, Forensik & Berburu"),
            ("nav.posture", "Audit & Postur"), ("title.posture", "Audit & Postur Telemetri"),
            ("nav.analytics", "Analitik"), ("title.analytics", "Analitik & Forensik"),
            ("nav.retention", "Retensi & Ekspor"), ("title.retention", "Retensi, Cadangan & Ekspor"),
            ("nav.settings", "Pengaturan"), ("title.settings", "Pengaturan & Kesehatan"),
            ("top.eps", "EPS"), ("top.sources", "SUMBER"), ("top.alerts", "PERINGATAN"), ("top.token", "TOKEN"),
            ("top.admin", "ADMIN"), ("top.standard", "STANDAR"), ("top.lang_tip", "Ubah bahasa tampilan (Global / RTL)"),
            ("phase.idle", "SIAGA"), ("phase.scanning", "MEMINDAI"), ("phase.monitoring", "MEMANTAU"), ("phase.stopping", "BERHENTI"),
            ("footer.dev", "Dikembangkan oleh Xpert4Cyber"), ("footer.license", "Sumber Terbuka · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Donasi"), ("footer.engine", "Mesin Internal Aktif"), ("footer.elevate", "Jalankan sebagai Admin"),
            ("orb.start", "MULAI"), ("orb.stop", "BERHENTI"), ("orb.live", "LANGSUNG"), ("orb.cancel", "BATAL"), ("orb.scanning", "MEMINDAI"), ("orb.deepscan", "PINDAI"),
            ("orb.sub_start", "Pindai drive OS & pantau"), ("orb.sub_deepscan", "Drive OS · File · Saluran"),
            ("orb.sub_stop", "Klik untuk berhenti memantau"), ("orb.sub_live", "Pemantauan aktif"), ("orb.sub_scanning", "Memindai drive OS…"),
            ("dash.caption", "Klik Mulai untuk memindai mendalam drive OS Windows dan log peristiwa sebelum pemantauan langsung."),
            ("dash.overview", "Ringkasan Telemetri"), ("dash.overview_sub", "Telemetri Windows internal & pemantauan log pihak ketiga"), ("dash.open_cfg", "Buka Konfigurasi"),
            ("kpi.sources", "SUMBER LOG"), ("kpi.channels", "SALURAN"), ("kpi.files", "FILE PIHAK KE-3"),
            ("kpi.eps", "EPS LANGSUNG"), ("kpi.alerts", "PERINGATAN"), ("kpi.enterprise", "MESIN ENTERPRISE"),
            ("settings.lang", "Bahasa & Wilayah (Global / RTL)"), ("settings.lang_sub", "Deteksi otomatis bahasa Windows atau ubah seketika"),
            ("settings.theme", "Tampilan (Gelap / Terang)"), ("settings.theme_sub", "Berubah seketika di semua panel, grafik, dan dialog"),
            ("settings.save", "Simpan"), ("settings.saved", "Pengaturan disimpan."),
            ("win.min", "Perkecil"), ("win.max", "Perbesar"), ("win.restore", "Pulihkan"), ("win.close", "Tutup"),
            ("net.missing_db", "Folder opsional Tracking DB tidak ditemukan — letakkan di sebelah WLMM.exe untuk peta GeoIP dan aturan eksternal. Pemantauan & 159 aturan bawaan tetap aktif.")
        ),
        ["tr"] = Pack(
            ("app.subtitle", "Windows Günlük Yönetimi ve İzleme"),
            ("nav.menu", "MENÜ"),
            ("nav.dashboard", "Canlı Panel"), ("title.dashboard", "Canlı Panel"),
            ("nav.configure", "Yapılandır"), ("title.configure", "Yapılandır ve Tara"),
            ("nav.events", "Canlı Olaylar"), ("title.events", "Olay Gezgini"),
            ("nav.network", "Ağ Günlükleri"), ("title.network", "Ağ Günlükleri ve Konum"),
            ("nav.artifacts", "Üçüncü Taraf"), ("title.artifacts", "Üçüncü Taraf Günlükleri"),
            ("nav.threats", "Tehdit Algılama"), ("title.threats", "Tehdit ve Anomali Algılama"),
            ("nav.intelligence", "İstihbarat Merkezi"), ("title.intelligence", "İstihbarat Merkezi"),
            ("nav.dfir", "DFIR ve Av"), ("title.dfir", "DFIR, Adli Bilişim ve Av"),
            ("nav.posture", "Denetim ve Durum"), ("title.posture", "Denetim ve Telemetri"),
            ("nav.analytics", "Analiz"), ("title.analytics", "Analiz ve Adli Bilişim"),
            ("nav.retention", "Saklama ve Dışa Aktar"), ("title.retention", "Saklama ve Dışa Aktarım"),
            ("nav.settings", "Ayarlar ve Sağlık"), ("title.settings", "Ayarlar ve Sistem Sağlığı"),
            ("top.eps", "EPS"), ("top.sources", "KAYNAK"), ("top.alerts", "UYARI"), ("top.token", "YETKİ"),
            ("top.admin", "YÖNETİCİ"), ("top.standard", "STANDART"), ("top.lang_tip", "Görüntüleme dilini değiştir (Küresel / RTL)"),
            ("phase.idle", "BOŞTA"), ("phase.scanning", "TARIYOR"), ("phase.monitoring", "İZLİYOR"), ("phase.stopping", "DURUYOR"),
            ("footer.dev", "Xpert4Cyber tarafından geliştirildi"), ("footer.license", "Açık Kaynak · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Bağış"), ("footer.engine", "Dahili Motor Aktif"), ("footer.elevate", "Yönetici olarak çalıştır"),
            ("orb.start", "BAŞLAT"), ("orb.stop", "DURDUR"), ("orb.live", "CANLI"), ("orb.cancel", "İPTAL"), ("orb.scanning", "TARAMA"), ("orb.deepscan", "TARA"),
            ("orb.sub_start", "OS sürücüsünü tara ve izle"), ("orb.sub_deepscan", "OS Sürücü · Dosya · Kanal"),
            ("orb.sub_stop", "İzlemeyi durdurmak için tıklayın"), ("orb.sub_live", "İzleme aktif"), ("orb.sub_scanning", "OS sürücüsü taranıyor…"),
            ("dash.caption", "Windows OS sürücüsünü ve olay günlüklerini derinlemesine tarayıp canlı izlemeyi başlatmak için Başlat'a tıklayın."),
            ("dash.overview", "Telemetri Genel Bakış"), ("dash.overview_sub", "Dahili Windows telemetrisi ve üçüncü taraf günlük izleme"), ("dash.open_cfg", "Yapılandır'ı Aç"),
            ("kpi.sources", "GÜNLÜK KAYNAĞI"), ("kpi.channels", "KANALLAR"), ("kpi.files", "3. TARAF DOSYA"),
            ("kpi.eps", "CANLI EPS"), ("kpi.alerts", "UYARILAR"), ("kpi.enterprise", "KURUMSAL MOTOR"),
            ("settings.lang", "Dil ve Bölge (Küresel / RTL)"), ("settings.lang_sub", "Windows dilini otomatik algılar veya yeniden başlatmadan değiştirir"),
            ("settings.theme", "Görünüm (Koyu / Açık)"), ("settings.theme_sub", "Tüm paneller, grafikler ve pencerelerde anında değişir"),
            ("settings.save", "Kaydet"), ("settings.saved", "Ayarlar kaydedildi."),
            ("win.min", "Küçült"), ("win.max", "Büyüt"), ("win.restore", "Geri Yükle"), ("win.close", "Kapat"),
            ("net.missing_db", "İsteğe bağlı Tracking DB klasörü bulunamadı — GeoIP haritaları ve harici kurallar için WLMM.exe yanına yerleştirin. Canlı izleme ve 159 yerleşik kural aktif kalır.")
        ),
        ["it"] = Pack(
            ("app.subtitle", "Gestione e Monitoraggio Log Windows"),
            ("nav.menu", "MENU"),
            ("nav.dashboard", "Dashboard Live"), ("title.dashboard", "Dashboard Live"),
            ("nav.configure", "Configura"), ("title.configure", "Configura"),
            ("nav.events", "Eventi Live"), ("title.events", "Esplora Eventi Live"),
            ("nav.network", "Log di Rete"), ("title.network", "Log di Rete e Geolocalizzazione"),
            ("nav.artifacts", "Log di Terze Parti"), ("title.artifacts", "Artefatti di Terze Parti"),
            ("nav.threats", "Rilevamento Minacce"), ("title.threats", "Rilevamento Minacce"),
            ("nav.intelligence", "Centro Intelligence"), ("title.intelligence", "Centro Intelligence"),
            ("nav.dfir", "DFIR e Caccia"), ("title.dfir", "DFIR, Forense e Caccia"),
            ("nav.posture", "Audit e Postura"), ("title.posture", "Audit e Postura"),
            ("nav.analytics", "Analitica"), ("title.analytics", "Analitica e Forense"),
            ("nav.retention", "Conservazione"), ("title.retention", "Conservazione ed Esportazione"),
            ("nav.settings", "Impostazioni"), ("title.settings", "Impostazioni e Stato"),
            ("top.eps", "EPS"), ("top.sources", "FONTI"), ("top.alerts", "AVVISI"), ("top.token", "TOKEN"),
            ("top.admin", "ADMIN"), ("top.standard", "STANDARD"), ("top.lang_tip", "Cambia lingua visualizzata (Globale / RTL)"),
            ("phase.idle", "INATTIVO"), ("phase.scanning", "SCANSIONE"), ("phase.monitoring", "ATTIVO"), ("phase.stopping", "ARRESTO"),
            ("footer.dev", "Sviluppato da Xpert4Cyber"), ("footer.license", "Open Source · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Dona"), ("footer.engine", "Motore Interno Attivo"), ("footer.elevate", "Esegui come Admin"),
            ("orb.start", "AVVIA"), ("orb.stop", "FERMA"), ("orb.live", "LIVE"), ("orb.cancel", "ANNULLA"), ("orb.scanning", "SCANSIONE"), ("orb.deepscan", "SCANSIONE"),
            ("orb.sub_start", "Scansiona disco OS e monitora"), ("orb.sub_deepscan", "Disco OS · File · Canali"),
            ("orb.sub_stop", "Clicca per fermare il monitoraggio"), ("orb.sub_live", "Monitoraggio attivo"), ("orb.sub_scanning", "Scansione disco OS…"),
            ("dash.caption", "Clicca Avvia per scansionare in profondità il disco OS di Windows e avviare il monitoraggio live."),
            ("dash.overview", "Panoramica Telemetria"), ("dash.overview_sub", "Telemetria Windows integrata e log di terze parti"), ("dash.open_cfg", "Apri Configura"),
            ("kpi.sources", "FONTI LOG"), ("kpi.channels", "CANALI"), ("kpi.files", "FILE TERZI"),
            ("kpi.eps", "EPS LIVE"), ("kpi.alerts", "AVVISI"), ("kpi.enterprise", "MOTORE ENTERPRISE"),
            ("settings.lang", "Lingua e Regione (Globale / RTL)"), ("settings.lang_sub", "Rileva automaticamente la lingua Windows o cambia subito"),
            ("settings.theme", "Aspetto (Scuro / Chiaro)"), ("settings.theme_sub", "Cambia istantaneamente in ogni pannello, grafico e finestra"),
            ("settings.save", "Salva"), ("settings.saved", "Impostazioni salvate."),
            ("win.min", "Riduci a icona"), ("win.max", "Ingrandisci"), ("win.restore", "Ripristina"), ("win.close", "Chiudi"),
            ("net.missing_db", "Cartella opzionale Tracking DB non trovata — posizionala accanto a WLMM.exe per mappe GeoIP e regole esterne. Monitoraggio e 159 regole integrate restano attivi.")
        ),
        ["nl"] = Pack(
            ("app.subtitle", "Windows Logbeheer & Monitoring"),
            ("nav.menu", "MENU"),
            ("nav.dashboard", "Live Dashboard"), ("title.dashboard", "Live Dashboard"),
            ("nav.configure", "Configureren"), ("title.configure", "Configureren"),
            ("nav.events", "Live Gebeurtenissen"), ("title.events", "Live Gebeurtenissen"),
            ("nav.network", "Netwerklogs"), ("title.network", "Netwerklogs & Geolocatie"),
            ("nav.artifacts", "Externe Logs"), ("title.artifacts", "Externe Logbestanden"),
            ("nav.threats", "Dreigingsdetectie"), ("title.threats", "Dreigingsdetectie"),
            ("nav.intelligence", "Analysecentrum"), ("title.intelligence", "Intelligence Hub"),
            ("nav.dfir", "DFIR & Opsporing"), ("title.dfir", "DFIR & Forensisch"),
            ("nav.posture", "Audit & Status"), ("title.posture", "Audit & Telemetrie"),
            ("nav.analytics", "Analyse"), ("title.analytics", "Analyse & Forensisch"),
            ("nav.retention", "Bewaring & Export"), ("title.retention", "Bewaring & Export"),
            ("nav.settings", "Instellingen"), ("title.settings", "Instellingen & Status"),
            ("top.eps", "EPS"), ("top.sources", "BRONNEN"), ("top.alerts", "MELDINGEN"), ("top.token", "TOKEN"),
            ("top.admin", "ADMIN"), ("top.standard", "STANDAARD"), ("top.lang_tip", "Weergavetaal wijzigen (Wereldwijd / RTL)"),
            ("phase.idle", "INACTIEF"), ("phase.scanning", "SCANNEN"), ("phase.monitoring", "ACTIEF"), ("phase.stopping", "STOPPEN"),
            ("footer.dev", "Ontwikkeld door Xpert4Cyber"), ("footer.license", "Open Source · MIT"), ("footer.github", "GitHub"),
            ("footer.donate", "Doneren"), ("footer.engine", "Interne Engine Actief"), ("footer.elevate", "Als Admin starten"),
            ("orb.start", "START"), ("orb.stop", "STOP"), ("orb.live", "LIVE"), ("orb.cancel", "ANNULEREN"), ("orb.scanning", "SCANNEN"), ("orb.deepscan", "SCAN"),
            ("orb.sub_start", "OS-schijf diep scannen"), ("orb.sub_deepscan", "OS-schijf · Bestanden · Kanalen"),
            ("orb.sub_stop", "Klik om monitoring te stoppen"), ("orb.sub_live", "Monitoring actief"), ("orb.sub_scanning", "OS-schijf scannen…"),
            ("dash.caption", "Klik op Start om de Windows OS-schijf en gebeurtenislogboeken diep te scannen en live te monitoren."),
            ("dash.overview", "Telemetrie-overzicht"), ("dash.overview_sub", "Interne Windows-telemetrie en externe logmonitoring"), ("dash.open_cfg", "Open Configureren"),
            ("kpi.sources", "LOGBRONNEN"), ("kpi.channels", "KANALEN"), ("kpi.files", "EXTERNE BESTANDEN"),
            ("kpi.eps", "LIVE EPS"), ("kpi.alerts", "MELDINGEN"), ("kpi.enterprise", "ENTERPRISE ENGINE"),
            ("settings.lang", "Taal & Regio (Wereldwijd / RTL)"), ("settings.lang_sub", "Detecteert Windows-taal automatisch of wisselt direct"),
            ("settings.theme", "Uiterlijk (Donker / Licht)"), ("settings.theme_sub", "Wisselt direct in elk paneel, grafiek en dialoogvenster"),
            ("settings.save", "Opslaan"), ("settings.saved", "Instellingen opgeslagen."),
            ("win.min", "Minimaliseren"), ("win.max", "Maximaliseren"), ("win.restore", "Herstellen"), ("win.close", "Sluiten"),
            ("net.missing_db", "Optionele map Tracking DB niet gevonden — plaats deze naast WLMM.exe voor GeoIP-kaarten en externe regels. Live monitoring en 159 ingebouwde regels blijven actief.")
        )
    };
}
