using System.Media;

namespace Wlm.Controls;

/// <summary>
/// 100% self-contained procedural cyber-glass audio chime &amp; realistic mini brass bell synthesizer
/// (zero external .wav/.mp3 files). Synthesizes 16-bit 44.1 kHz PCM audio directly in memory.
/// </summary>
public static class SoundFx
{
    private const int SampleRate = 44100;
    private const long AlertBellCooldownMs = 850;
    private const long UrgentEscalationCooldownMs = 450;

    private static readonly Lazy<byte[]> StartupWav = new(BuildStartupChime);
    private static readonly Lazy<byte[]> ShutdownWav = new(BuildShutdownChime);
    private static readonly Lazy<byte[]> AlertBellStandardWav = new(() => BuildRealisticMiniBell(baseHz: 1864.66, secondTapGain: 1.00, tailSec: 1.18));
    private static readonly Lazy<byte[]> AlertBellUrgentWav = new(() => BuildRealisticMiniBell(baseHz: 2217.46, secondTapGain: 1.15, tailSec: 1.32));

    private static long _lastBellTickMs;
    private static int _bellPlaying;

    public static void PlayStartupAsync(bool enabled)
    {
        if (!enabled) return;
        _ = Task.Run(() => PlayBytes(StartupWav.Value, sync: true));
    }

    public static void PlayShutdownSync(bool enabled)
    {
        if (!enabled) return;
        PlayBytes(ShutdownWav.Value, sync: true);
    }

    /// <summary>
    /// Plays a physically-modeled miniature brass alert bell with inharmonic partials,
    /// micro-detuned shimmer beating, striker transient click, and gentle double-tap ring.
    /// Burst-protected so rapid alert storms never distort or spawn runaway audio threads.
    /// </summary>
    public static void PlayAlertBellAsync(bool enabled, bool isCriticalOrHigh = false, bool bypassCooldown = false)
    {
        if (!enabled) return;

        var now = Environment.TickCount64;
        var prev = Interlocked.Read(ref _lastBellTickMs);
        var minGap = isCriticalOrHigh ? UrgentEscalationCooldownMs : AlertBellCooldownMs;
        if (!bypassCooldown && prev > 0 && now - prev < minGap)
            return;

        if (!bypassCooldown && Interlocked.CompareExchange(ref _bellPlaying, 1, 0) != 0)
            return;

        Interlocked.Exchange(ref _lastBellTickMs, now);
        var wav = isCriticalOrHigh ? AlertBellUrgentWav.Value : AlertBellStandardWav.Value;
        _ = Task.Run(() =>
        {
            try
            {
                PlayBytes(wav, sync: true);
            }
            finally
            {
                if (!bypassCooldown) Interlocked.Exchange(ref _bellPlaying, 0);
            }
        });
    }

    public static void PreviewStartup() => _ = Task.Run(() => PlayBytes(StartupWav.Value, sync: true));
    public static void PreviewShutdown() => _ = Task.Run(() => PlayBytes(ShutdownWav.Value, sync: true));
    public static void PreviewAlertBell(bool urgent = false) => PlayAlertBellAsync(enabled: true, isCriticalOrHigh: urgent, bypassCooldown: true);

    // Expose synthesized WAV buffers internally for automated acoustic verification tests
    internal static byte[] GetAlertBellWavBytes(bool urgent = false) => urgent ? AlertBellUrgentWav.Value : AlertBellStandardWav.Value;

    private static void PlayBytes(byte[] wavData, bool sync)
    {
        try
        {
            using var ms = new MemoryStream(wavData, writable: false);
            using var player = new SoundPlayer(ms);
            if (sync) player.PlaySync();
            else player.Play();
        }
        catch
        {
            // Never crash UI if audio device is absent/muted
        }
    }

    private static byte[] BuildStartupChime()
    {
        // Soft ascending glass chord: C5 (523.25) -> E5 (659.25) -> G5 (783.99) -> C6 (1046.50) + warm C4 undertone
        const double durationSec = 0.92;
        int totalSamples = (int)(SampleRate * durationSec);
        var mix = new double[totalSamples];

        AddTone(mix, 261.63, 0.00, 0.85, 0.09, attack: 0.08, harmonic: 0.12);
        AddTone(mix, 523.25, 0.00, 0.58, 0.16, attack: 0.015, harmonic: 0.18);
        AddTone(mix, 659.25, 0.09, 0.62, 0.16, attack: 0.015, harmonic: 0.16);
        AddTone(mix, 783.99, 0.18, 0.66, 0.17, attack: 0.015, harmonic: 0.15);
        AddTone(mix, 1046.50, 0.27, 0.65, 0.19, attack: 0.018, harmonic: 0.10);

        return EncodePcm16Wav(mix, masterGain: 0.72);
    }

    private static byte[] BuildShutdownChime()
    {
        // Calm descending glass power-down: G5 (783.99) -> E5 (659.25) -> C5 (523.25) + gentle low fade
        const double durationSec = 0.68;
        int totalSamples = (int)(SampleRate * durationSec);
        var mix = new double[totalSamples];

        AddTone(mix, 783.99, 0.00, 0.38, 0.15, attack: 0.014, harmonic: 0.14);
        AddTone(mix, 659.25, 0.11, 0.42, 0.15, attack: 0.014, harmonic: 0.12);
        AddTone(mix, 523.25, 0.22, 0.46, 0.18, attack: 0.018, harmonic: 0.08);
        AddTone(mix, 261.63, 0.18, 0.50, 0.10, attack: 0.05, harmonic: 0.08);

        return EncodePcm16Wav(mix, masterGain: 0.68);
    }

    private static void AddTone(double[] buffer, double freqHz, double startSec, double durSec, double amp, double attack, double harmonic)
    {
        int start = Math.Max(0, (int)(startSec * SampleRate));
        int len = (int)(durSec * SampleRate);
        int end = Math.Min(buffer.Length, start + len);
        double atkSamples = Math.Max(1.0, attack * SampleRate);

        for (int i = start; i < end; i++)
        {
            double local = i - start;
            double t = local / SampleRate;
            double env;
            if (local < atkSamples)
            {
                env = Math.Sin((local / atkSamples) * Math.PI * 0.5);
            }
            else
            {
                double rem = (local - atkSamples) / Math.Max(1.0, len - atkSamples);
                env = Math.Pow(1.0 - rem, 2.1); // Silky exponential glass tail
            }

            double sample = Math.Sin(2.0 * Math.PI * freqHz * t)
                          + harmonic * Math.Sin(4.0 * Math.PI * freqHz * t)
                          + (harmonic * 0.35) * Math.Sin(6.0 * Math.PI * freqHz * t);
            buffer[i] += sample * amp * env;
        }
    }

    private static byte[] BuildRealisticMiniBell(double baseHz, double secondTapGain, double tailSec)
    {
        // Physically modeled miniature spun-brass desk/alert bell:
        // • Inharmonic modal partial ratios (real metal bell overtones, not harmonic organ tones)
        // • Paired micro-detuned doublets producing alive shimmering beating
        // • Crisp metallic striker impact transient (high-passed burst + brief clink)
        // • Authentic gentle double-tap ring gesture ("ding-ding!")
        double tap2Time = 0.140;
        double durationSec = tap2Time + tailSec;
        int totalSamples = (int)(SampleRate * durationSec);
        var mix = new double[totalSamples];

        // (ratio to nominal, amplitude, exponential decay 1/s, doublet detune Hz)
        ReadOnlySpan<(double Ratio, double Amp, double Decay, double BeatHz)> partials =
        [
            (0.500, 0.065, 2.3, 0.5),   // Subtle warm hum body
            (1.000, 0.430, 3.0, 1.9),   // Nominal fundamental
            (1.196, 0.235, 3.8, 2.3),   // Iconic minor-third bell partial
            (1.504, 0.145, 5.1, 1.5),   // Brassy fifth
            (2.000, 0.210, 6.2, 3.0),   // Sparkling upper octave
            (2.756, 0.105, 8.9, 3.5),   // Crystalline shimmer
            (3.005, 0.068, 11.2, 2.7),  // Bell metallic ring
            (4.072, 0.044, 17.0, 4.2),  // Upper rim sheen
            (4.825, 0.024, 24.5, 5.1)   // Crisp tiny brass ping
        ];

        uint rngState = 0x51F2A91Bu;
        AddBellStrike(mix, 0.000, 0.62, baseHz, partials, ref rngState, seedOffset: 0.13);
        AddBellStrike(mix, tap2Time, 0.88 * secondTapGain, baseHz * 1.004, partials, ref rngState, seedOffset: 1.71);

        // Gentle 12 ms tail fade-out so playback ends at exact zero crossing
        int fadeSamples = Math.Min(totalSamples, (int)(SampleRate * 0.012));
        for (int i = 0; i < fadeSamples; i++)
        {
            double w = i / (double)fadeSamples;
            mix[totalSamples - 1 - i] *= w;
        }

        return EncodePcm16Wav(mix, masterGain: 0.78, softLimit: true);
    }

    private static void AddBellStrike(
        double[] buffer,
        double startSec,
        double strikeGain,
        double baseHz,
        ReadOnlySpan<(double Ratio, double Amp, double Decay, double BeatHz)> partials,
        ref uint rngState,
        double seedOffset)
    {
        int start = Math.Max(0, (int)(startSec * SampleRate));
        int len = buffer.Length - start;
        if (len <= 0) return;

        // 1. Metallic striker transient (~6 ms high-passed noise + high brass click)
        int atkNoiseLen = Math.Min(len, (int)(SampleRate * 0.0065));
        double prevWhite = 0;
        for (int i = 0; i < atkNoiseLen; i++)
        {
            rngState ^= rngState << 13;
            rngState ^= rngState >> 17;
            rngState ^= rngState << 5;
            double white = ((rngState & 0xFFFFu) / 32768.0) - 1.0;
            double hp = white - 0.82 * prevWhite; // High-pass metallic scrape/click
            prevWhite = white;

            double t = i / (double)SampleRate;
            double clickEnv = Math.Exp(-t * 520.0);
            double clink = Math.Sin(2.0 * Math.PI * (baseHz * 3.41) * t) * 0.28 + hp * 0.14;
            buffer[start + i] += clink * clickEnv * strikeGain;
        }

        // 2. Resonant inharmonic bell modes with micro-detuned shimmer doublets
        double attackSamples = SampleRate * 0.0014; // Very crisp metallic onset (1.4 ms)
        double twoPiOverSr = (2.0 * Math.PI) / SampleRate;
        for (int p = 0; p < partials.Length; p++)
        {
            var mode = partials[p];
            double fCenter = baseHz * mode.Ratio;
            if (fCenter >= SampleRate * 0.45) continue; // Strict Nyquist safety

            double fA = fCenter - mode.BeatHz * 0.5;
            double fB = fCenter + mode.BeatHz * 0.5;
            double wA = fA * twoPiOverSr;
            double wB = fB * twoPiOverSr;
            double phA = seedOffset + p * 0.73;
            double phB = seedOffset + p * 1.49;
            double ampA = mode.Amp * strikeGain * 0.56;
            double ampB = mode.Amp * strikeGain * 0.44;
            double decayStep = Math.Exp(-mode.Decay / SampleRate);

            double env = 1.0;
            for (int i = 0; i < len; i++)
            {
                double ramp = i < attackSamples ? (i / attackSamples) : 1.0;
                double s = ampA * Math.Sin(phA + i * wA) + ampB * Math.Sin(phB + i * wB);
                buffer[start + i] += s * env * ramp;
                env *= decayStep;
                if (env < 0.00018) break;
            }
        }
    }

    private static byte[] EncodePcm16Wav(double[] samples, double masterGain, bool softLimit = false)
    {
        int dataBytes = samples.Length * 2;
        using var ms = new MemoryStream(44 + dataBytes);
        using var bw = new BinaryWriter(ms);

        // RIFF / WAVE header (Mono, 44.1 kHz, 16-bit PCM)
        bw.Write("RIFF"u8.ToArray());
        bw.Write(36 + dataBytes);
        bw.Write("WAVE"u8.ToArray());
        bw.Write("fmt "u8.ToArray());
        bw.Write(16);
        bw.Write((short)1); // PCM
        bw.Write((short)1); // Mono
        bw.Write(SampleRate);
        bw.Write(SampleRate * 2);
        bw.Write((short)2);
        bw.Write((short)16);
        bw.Write("data"u8.ToArray());
        bw.Write(dataBytes);

        double norm = Math.Tanh(1.18);
        for (int i = 0; i < samples.Length; i++)
        {
            double v = samples[i] * masterGain;
            double clamped = softLimit
                ? Math.Clamp(Math.Tanh(v * 1.18) / norm, -0.98, 0.98)
                : Math.Clamp(v, -0.98, 0.98);
            short pcm = (short)(clamped * short.MaxValue);
            bw.Write(pcm);
        }
        bw.Flush();
        return ms.ToArray();
    }
}
