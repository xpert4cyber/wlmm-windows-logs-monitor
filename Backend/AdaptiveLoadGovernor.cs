namespace Wlm.Backend;

public enum GovernorGear
{
    Eco,      // Calm / normal system load: full decoding & crisp UI refresh
    Balanced, // Moderate load: skip slow RPC FormatDescription when XML exists, wider UI tick
    Protect   // Heavy load / event storm: survival throttling so OS & UI NEVER hang or freeze
}

/// <summary>
/// Real-time self-regulating performance governor.
/// Continuously measures actual WLMM CPU%, system memory load, WLMM RAM, EPS, and ingest queue depth,
/// smoothly shifting between ECO, BALANCED, and PROTECT gears with hysteresis to prevent UI/OS hangs.
/// </summary>
public sealed class AdaptiveLoadGovernor
{
    private volatile int _gear = (int)GovernorGear.Eco;
    private int _calmTicks;

    public GovernorGear Gear => (GovernorGear)_gear;
    public double LastCpuPercent { get; private set; }
    public double LastSystemMemLoadPercent { get; private set; }
    public double LastProcessMemMb { get; private set; }
    public int LastQueueDepth { get; private set; }
    public double LastEps { get; private set; }

    public bool SkipFormatDescription => Gear is GovernorGear.Balanced or GovernorGear.Protect;
    public bool DropVerboseUnderStorm => Gear == GovernorGear.Protect;
    public int UiRefreshIntervalMs => Gear switch
    {
        GovernorGear.Protect => 2600,
        GovernorGear.Balanced => 1600,
        _ => 950
    };
    public double PollBackoffMultiplier => Gear switch
    {
        GovernorGear.Protect => 4.0,
        GovernorGear.Balanced => 2.0,
        _ => 1.0
    };
    public string StatusLabel => Gear switch
    {
        GovernorGear.Protect => "PROTECT",
        GovernorGear.Balanced => "BALANCED",
        _ => "ECO"
    };

    public void Update(double wlmmCpuPercent, double processMemMb, double eps, int queueDepth)
    {
        double sysMemPct = 0;
        try
        {
            var mi = GC.GetGCMemoryInfo();
            if (mi.TotalAvailableMemoryBytes > 0)
                sysMemPct = Math.Clamp((double)mi.MemoryLoadBytes / mi.TotalAvailableMemoryBytes * 100.0, 0, 100);
        }
        catch { }

        LastCpuPercent = wlmmCpuPercent;
        LastSystemMemLoadPercent = Math.Round(sysMemPct, 1);
        LastProcessMemMb = processMemMb;
        LastQueueDepth = queueDepth;
        LastEps = eps;

        // Determine desired gear from real measured load signals
        var target = GovernorGear.Eco;
        if (wlmmCpuPercent >= 45 || eps >= 450 || queueDepth >= 1200 || processMemMb >= 750 || sysMemPct >= 92)
            target = GovernorGear.Protect;
        else if (wlmmCpuPercent >= 18 || eps >= 140 || queueDepth >= 300 || processMemMb >= 450 || sysMemPct >= 84)
            target = GovernorGear.Balanced;

        var cur = Gear;
        if (target > cur)
        {
            // Step UP immediately to protect responsiveness!
            _calmTicks = 0;
            _gear = (int)target;
        }
        else if (target < cur)
        {
            // Step DOWN smoothly only after 4 consecutive calm seconds (prevents flapping)
            _calmTicks++;
            if (_calmTicks >= 4)
            {
                _calmTicks = 0;
                _gear = (int)(cur - 1);
            }
        }
        else
        {
            _calmTicks = 0;
        }
    }
}
