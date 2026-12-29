using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace Wlm.Backend;

/// <summary>
/// Full Win32 WinVerifyTrust Authenticode signature validator &amp; XXE-safe XML validator.
/// Validates certificate chain, embedded digest, timestamp, and signer subject before executing any binary.
/// </summary>
public static class WinVerifyTrustHelper
{
    private static readonly Guid WintrustActionGenericVerifyV2 = new("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_WHOLECHAIN = 1;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

    public sealed record SignatureCheckResult(bool IsValid, string StatusCodeHex, string SignerSubject, string Sha256, string Detail);

    public static SignatureCheckResult VerifyMicrosoftAuthenticode(string filePath)
    {
        if (!File.Exists(filePath))
            return new SignatureCheckResult(false, "FILE_MISSING", "", "", "File does not exist.");

        string sha;
        using (var fs = File.OpenRead(filePath))
            sha = Convert.ToHexStringLower(SHA256.HashData(fs));

        IntPtr pathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;
        IntPtr dataPtr = IntPtr.Zero;
        int hr;

        try
        {
            pathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fi = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = pathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };
            fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fi, fileInfoPtr, false);

            var wd = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
            Marshal.StructureToPtr(wd, dataPtr, false);

            hr = WinVerifyTrust(IntPtr.Zero, WintrustActionGenericVerifyV2, dataPtr);

            // Always close WVT state handle
            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(wd, dataPtr, false);
            WinVerifyTrust(IntPtr.Zero, WintrustActionGenericVerifyV2, dataPtr);
        }
        finally
        {
            if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
            if (pathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(pathPtr);
        }

        var hex = $"0x{hr:X8}";
        if (hr != 0)
        {
            return new SignatureCheckResult(false, hex, "", sha, $"WinVerifyTrust rejected binary ({hex}).");
        }

        string subject = "";
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            subject = cert.Subject;
        }
        catch (Exception ex)
        {
            return new SignatureCheckResult(false, hex, "", sha, $"Could not read signer certificate: {ex.Message}");
        }

        var isMicrosoft = subject.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase);
        return new SignatureCheckResult(
            isMicrosoft,
            hex,
            subject,
            sha,
            isMicrosoft
                ? $"WinVerifyTrust VALID & signed by Microsoft Corporation (SHA256={sha})."
                : $"Valid signature, but UNEXPECTED signer (not Microsoft Corporation): {subject}");
    }

    public static (bool Valid, string Sha256, string Detail) ValidateXmlXxeSafe(string xmlPath)
    {
        if (!File.Exists(xmlPath))
            return (false, "", "XML file does not exist.");

        try
        {
            using var fs = File.OpenRead(xmlPath);
            var sha = Convert.ToHexStringLower(SHA256.HashData(fs));
            fs.Position = 0;

            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            using var reader = XmlReader.Create(fs, settings);
            var sawSysmonRoot = false;
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element && reader.Name.Equals("Sysmon", StringComparison.OrdinalIgnoreCase))
                    sawSysmonRoot = true;
            }
            if (!sawSysmonRoot)
                return (false, sha, "XML is well-formed but missing root <Sysmon> element.");
            return (true, sha, $"XXE-safe Sysmon XML validated (SHA256={sha}).");
        }
        catch (Exception ex)
        {
            return (false, "", $"XML validation failed: {ex.Message}");
        }
    }
}
