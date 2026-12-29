namespace Wlm.Backend;

/// <summary>
/// Built-in hardened Enterprise Sysmon Configuration (Schema 4.90) compiled directly inside WLMM.dll.
/// Maximum high-signal DFIR, SOC, Threat Hunting, Malware, C2, Exfil, Lateral Movement &amp; Ransomware coverage with noise guards.
/// </summary>
internal static class EmbeddedSysmonConfig
{
    public const string Xml = """
<Sysmon schemaversion="4.90">
  <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
  <CheckRevocation/>
  <EventFiltering>

    <!-- Event 1: Process Creation (Log all except extreme benign OS noise) -->
    <RuleGroup name="ProcessCreate" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <Image condition="is">C:\Windows\System32\SearchFilterHost.exe</Image>
        <Image condition="is">C:\Windows\System32\SearchProtocolHost.exe</Image>
        <Image condition="is">C:\Windows\System32\audiodg.exe</Image>
        <Image condition="is">C:\Windows\System32\conhost.exe</Image>
        <Image condition="is">C:\Windows\System32\backgroundTaskHost.exe</Image>
      </ProcessCreate>
    </RuleGroup>

    <!-- Event 2: File Creation Time Changed (Timestomping Detection) -->
    <RuleGroup name="FileCreateTime" groupRelation="or">
      <FileCreateTime onmatch="include">
        <Image condition="begin with">C:\Users\</Image>
        <Image condition="begin with">C:\ProgramData\</Image>
        <Image condition="begin with">C:\Windows\Temp\</Image>
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.dll</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.sys</TargetFilename>
      </FileCreateTime>
    </RuleGroup>

    <!-- Event 3: Network Connections (C2, LOLBins, Scripting, Exfil, RMM, Tunnels & Lateral Movement) -->
    <RuleGroup name="NetworkConnect" groupRelation="or">
      <NetworkConnect onmatch="include">
        <Image condition="image">powershell.exe</Image>
        <Image condition="image">pwsh.exe</Image>
        <Image condition="image">cmd.exe</Image>
        <Image condition="image">wscript.exe</Image>
        <Image condition="image">cscript.exe</Image>
        <Image condition="image">mshta.exe</Image>
        <Image condition="image">rundll32.exe</Image>
        <Image condition="image">regsvr32.exe</Image>
        <Image condition="image">certutil.exe</Image>
        <Image condition="image">bitsadmin.exe</Image>
        <Image condition="image">curl.exe</Image>
        <Image condition="image">msiexec.exe</Image>
        <Image condition="image">wmic.exe</Image>
        <Image condition="image">forfiles.exe</Image>
        <Image condition="image">hh.exe</Image>
        <Image condition="image">cmstp.exe</Image>
        <Image condition="image">installutil.exe</Image>
        <Image condition="image">msbuild.exe</Image>
        <Image condition="image">psexec.exe</Image>
        <Image condition="image">winword.exe</Image>
        <Image condition="image">excel.exe</Image>
        <Image condition="image">outlook.exe</Image>
        <Image condition="image">powerpnt.exe</Image>
        <Image condition="image">acrord32.exe</Image>
        <Image condition="image">python.exe</Image>
        <Image condition="image">node.exe</Image>
        <Image condition="image">java.exe</Image>
        <Image condition="image">rclone.exe</Image>
        <Image condition="image">megasync.exe</Image>
        <Image condition="image">azcopy.exe</Image>
        <Image condition="image">winscp.exe</Image>
        <Image condition="image">nc.exe</Image>
        <Image condition="image">ncat.exe</Image>
        <Image condition="image">chisel.exe</Image>
        <Image condition="image">ligolo.exe</Image>
        <Image condition="image">frpc.exe</Image>
        <Image condition="image">anydesk.exe</Image>
        <Image condition="image">rustdesk.exe</Image>
        <Image condition="image">cloudflared.exe</Image>
        <Image condition="image">ngrok.exe</Image>
        <Image condition="image">tor.exe</Image>
        <Image condition="image">plink.exe</Image>
        <Image condition="image">ssh.exe</Image>
        <Image condition="begin with">C:\Users\</Image>
        <Image condition="begin with">C:\ProgramData\</Image>
        <Image condition="begin with">C:\Windows\Temp\</Image>
        <DestinationPort condition="is">445</DestinationPort>
        <DestinationPort condition="is">3389</DestinationPort>
        <DestinationPort condition="is">5985</DestinationPort>
        <DestinationPort condition="is">5986</DestinationPort>
        <DestinationPort condition="is">22</DestinationPort>
        <DestinationPort condition="is">4444</DestinationPort>
        <DestinationPort condition="is">1337</DestinationPort>
        <DestinationPort condition="is">5555</DestinationPort>
        <DestinationPort condition="is">6667</DestinationPort>
        <DestinationPort condition="is">8443</DestinationPort>
        <DestinationPort condition="is">9001</DestinationPort>
        <DestinationPort condition="is">9050</DestinationPort>
        <DestinationPort condition="is">31337</DestinationPort>
        <DestinationPort condition="is">389</DestinationPort>
        <DestinationPort condition="is">636</DestinationPort>
        <DestinationPort condition="is">88</DestinationPort>
        <DestinationPort condition="is">1433</DestinationPort>
        <DestinationPort condition="is">3306</DestinationPort>
        <DestinationPort condition="is">5432</DestinationPort>
        <DestinationPort condition="is">6379</DestinationPort>
        <DestinationPort condition="is">27017</DestinationPort>
      </NetworkConnect>
    </RuleGroup>

    <!-- Event 6: Driver Loaded (Exclude Microsoft-signed standard kernel drivers) -->
    <RuleGroup name="DriverLoad" groupRelation="or">
      <DriverLoad onmatch="exclude">
        <Signature condition="contains">Microsoft Windows</Signature>
      </DriverLoad>
    </RuleGroup>

    <!-- Event 7: Image Loaded (DLL Sideloading, PowerShell/CLR, Credential Theft) -->
    <RuleGroup name="ImageLoad" groupRelation="or">
      <ImageLoad onmatch="include">
        <ImageLoaded condition="end with">System.Management.Automation.dll</ImageLoaded>
        <ImageLoaded condition="end with">System.Management.Automation.ni.dll</ImageLoaded>
        <ImageLoaded condition="end with">amsi.dll</ImageLoaded>
        <ImageLoaded condition="end with">samlib.dll</ImageLoaded>
        <ImageLoaded condition="end with">vaultcli.dll</ImageLoaded>
        <ImageLoaded condition="end with">dbghelp.dll</ImageLoaded>
        <ImageLoaded condition="end with">dbgcore.dll</ImageLoaded>
        <ImageLoaded condition="end with">comsvcs.dll</ImageLoaded>
        <Signed condition="is">false</Signed>
      </ImageLoad>
    </RuleGroup>

    <!-- Event 8: CreateRemoteThread (Process Injection) -->
    <RuleGroup name="CreateRemoteThread" groupRelation="or">
      <CreateRemoteThread onmatch="exclude">
        <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wininit.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\services.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\lsass.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\svchost.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wbem\WmiPrvSE.exe</SourceImage>
      </CreateRemoteThread>
    </RuleGroup>

    <!-- Event 9: RawAccessRead (Volume/Disk Dumping) -->
    <RuleGroup name="RawAccessRead" groupRelation="or">
      <RawAccessRead onmatch="include">
        <Device condition="contains">Harddisk</Device>
      </RawAccessRead>
    </RuleGroup>

    <!-- Event 10: ProcessAccess (LSASS Credential Dumping & Ransomware VSS Protection) -->
    <RuleGroup name="ProcessAccess" groupRelation="or">
      <ProcessAccess onmatch="include">
        <TargetImage condition="end with">\lsass.exe</TargetImage>
        <TargetImage condition="end with">\csrss.exe</TargetImage>
        <TargetImage condition="end with">\winlogon.exe</TargetImage>
        <TargetImage condition="end with">\services.exe</TargetImage>
        <TargetImage condition="end with">\vssvc.exe</TargetImage>
      </ProcessAccess>
    </RuleGroup>

    <!-- Event 11: FileCreate (Executables, Scripts, WebShells, Persistence & Ransomware) -->
    <RuleGroup name="FileCreate" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.dll</TargetFilename>
        <TargetFilename condition="end with">.sys</TargetFilename>
        <TargetFilename condition="end with">.msi</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.psm1</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.cmd</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.js</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.lnk</TargetFilename>
        <TargetFilename condition="end with">.scf</TargetFilename>
        <TargetFilename condition="end with">.url</TargetFilename>
        <TargetFilename condition="end with">.rdp</TargetFilename>
        <TargetFilename condition="end with">.chm</TargetFilename>
        <TargetFilename condition="end with">.scr</TargetFilename>
        <TargetFilename condition="end with">.docm</TargetFilename>
        <TargetFilename condition="end with">.xlsm</TargetFilename>
        <TargetFilename condition="end with">.cab</TargetFilename>
        <TargetFilename condition="end with">.iso</TargetFilename>
        <TargetFilename condition="end with">.vhd</TargetFilename>
        <TargetFilename condition="end with">.vhdx</TargetFilename>
        <TargetFilename condition="end with">.aspx</TargetFilename>
        <TargetFilename condition="end with">.jsp</TargetFilename>
        <TargetFilename condition="end with">.php</TargetFilename>
        <TargetFilename condition="end with">.war</TargetFilename>
        <TargetFilename condition="end with">.locked</TargetFilename>
        <TargetFilename condition="end with">.encrypted</TargetFilename>
        <TargetFilename condition="end with">.lockbit</TargetFilename>
        <TargetFilename condition="end with">.akira</TargetFilename>
        <TargetFilename condition="end with">.blackcat</TargetFilename>
        <TargetFilename condition="end with">.conti</TargetFilename>
        <TargetFilename condition="end with">.ryuk</TargetFilename>
        <TargetFilename condition="end with">.clop</TargetFilename>
        <TargetFilename condition="end with">.phobos</TargetFilename>
        <TargetFilename condition="end with">.djvu</TargetFilename>
        <TargetFilename condition="end with">.wncry</TargetFilename>
        <TargetFilename condition="end with">.crypt</TargetFilename>
        <TargetFilename condition="contains">\Start Menu\Programs\Startup\</TargetFilename>
        <TargetFilename condition="contains">\Windows\System32\Tasks\</TargetFilename>
        <TargetFilename condition="contains">\Windows\System32\drivers\</TargetFilename>
        <TargetFilename condition="contains">\drivers\etc\hosts</TargetFilename>
        <TargetFilename condition="contains">\inetpub\wwwroot\</TargetFilename>
        <TargetFilename condition="contains">README</TargetFilename>
        <TargetFilename condition="contains">DECRYPT</TargetFilename>
        <TargetFilename condition="contains">RECOVER</TargetFilename>
      </FileCreate>
    </RuleGroup>

    <!-- Events 12/13/14: Registry Persistence, UAC Bypass, SafeBoot & Defense Evasion -->
    <RuleGroup name="RegistryEvent" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
        <TargetObject condition="contains">\CurrentVersion\Policies\Explorer\Run</TargetObject>
        <TargetObject condition="contains">\Winlogon\Shell</TargetObject>
        <TargetObject condition="contains">\Winlogon\Userinit</TargetObject>
        <TargetObject condition="contains">\Winlogon\Notify</TargetObject>
        <TargetObject condition="contains">\CurrentControlSet\Services\</TargetObject>
        <TargetObject condition="contains">\Control\Print\Monitors\</TargetObject>
        <TargetObject condition="contains">\Control\SafeBoot\</TargetObject>
        <TargetObject condition="contains">\Control\Session Manager\BootExecute</TargetObject>
        <TargetObject condition="contains">\Control\Lsa</TargetObject>
        <TargetObject condition="contains">\Control\SecurityProviders\</TargetObject>
        <TargetObject condition="contains">\Image File Execution Options\</TargetObject>
        <TargetObject condition="contains">\SilentProcessExit\</TargetObject>
        <TargetObject condition="contains">\Environment\UserInitMprLogonScript</TargetObject>
        <TargetObject condition="contains">\Microsoft\Windows NT\CurrentVersion\Accessibility</TargetObject>
        <TargetObject condition="contains">\Network\NetSh\</TargetObject>
        <TargetObject condition="contains">\Terminal Server\WinStations\RDP-Tcp</TargetObject>
        <TargetObject condition="contains">\AppInit_DLLs</TargetObject>
        <TargetObject condition="contains">\WDigest</TargetObject>
        <TargetObject condition="contains">\Windows Defender\</TargetObject>
        <TargetObject condition="contains">\Windows Defender\Exclusions\</TargetObject>
        <TargetObject condition="contains">\WindowsFirewall\</TargetObject>
        <TargetObject condition="contains">\Policies\System\Audit</TargetObject>
        <TargetObject condition="contains">\PowerShell\ScriptBlockLogging</TargetObject>
        <TargetObject condition="contains">\Schedule\TaskCache\Tree\</TargetObject>
        <TargetObject condition="contains">\Classes\ms-settings\shell\open\command</TargetObject>
        <TargetObject condition="contains">\Classes\mscfile\shell\open\command</TargetObject>
        <TargetObject condition="contains">\Classes\exefile\shell\open\command</TargetObject>
      </RegistryEvent>
    </RuleGroup>

    <!-- Event 15: FileCreateStreamHash (ADS / Mark of the Web) -->
    <RuleGroup name="FileCreateStreamHash" groupRelation="or">
      <FileCreateStreamHash onmatch="include">
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.dll</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.iso</TargetFilename>
        <TargetFilename condition="end with">.zip</TargetFilename>
      </FileCreateStreamHash>
    </RuleGroup>

    <!-- Events 17/18: Named Pipes (PsExec, CobaltStrike, Sliver, BruteRatel & C2) -->
    <RuleGroup name="PipeEvent" groupRelation="or">
      <PipeEvent onmatch="include">
        <PipeName condition="contains">psexesvc</PipeName>
        <PipeName condition="contains">winexesvc</PipeName>
        <PipeName condition="contains">paexec</PipeName>
        <PipeName condition="contains">remcom</PipeName>
        <PipeName condition="contains">csexec</PipeName>
        <PipeName condition="contains">atctl</PipeName>
        <PipeName condition="contains">msagent_</PipeName>
        <PipeName condition="contains">MSSE-</PipeName>
        <PipeName condition="contains">postex_</PipeName>
        <PipeName condition="contains">status_</PipeName>
        <PipeName condition="contains">gruntsvc</PipeName>
        <PipeName condition="contains">demon_</PipeName>
        <PipeName condition="contains">sliver</PipeName>
        <PipeName condition="contains">cobalt</PipeName>
        <PipeName condition="contains">meterpreter</PipeName>
        <PipeName condition="contains">bruteratel</PipeName>
      </PipeEvent>
    </RuleGroup>

    <!-- Events 19/20/21: WMI Fileless Persistence -->
    <RuleGroup name="WmiEvent" groupRelation="or">
      <WmiEvent onmatch="include">
        <Operation condition="is">Created</Operation>
      </WmiEvent>
    </RuleGroup>

    <!-- Event 22: DNS Queries (Exclude high-noise benign Microsoft telemetry) -->
    <RuleGroup name="DnsQuery" groupRelation="or">
      <DnsQuery onmatch="exclude">
        <QueryName condition="end with">.arpa</QueryName>
        <QueryName condition="end with">localhost</QueryName>
        <QueryName condition="is">wpad</QueryName>
        <QueryName condition="end with">.windowsupdate.com</QueryName>
        <QueryName condition="end with">.msftconnecttest.com</QueryName>
      </DnsQuery>
    </RuleGroup>

    <!-- Event 25: ProcessTampering (Hollowing / Herpaderping) -->
    <RuleGroup name="ProcessTampering" groupRelation="or">
      <ProcessTampering onmatch="include">
        <Type condition="is">Image is replaced</Type>
        <Type condition="is">Image is locked for access</Type>
      </ProcessTampering>
    </RuleGroup>

    <!-- Event 26: FileDeleteDetected (Anti-forensics & backup deletion; zero disk bloat) -->
    <RuleGroup name="FileDeleteDetected" groupRelation="or">
      <FileDeleteDetected onmatch="include">
        <TargetFilename condition="end with">.evtx</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.dll</TargetFilename>
        <TargetFilename condition="end with">.bak</TargetFilename>
        <TargetFilename condition="end with">.vhdx</TargetFilename>
        <TargetFilename condition="end with">.vhd</TargetFilename>
        <TargetFilename condition="end with">.vmdk</TargetFilename>
        <TargetFilename condition="end with">.wbcat</TargetFilename>
        <TargetFilename condition="contains">\PS_Transcripts\</TargetFilename>
        <TargetFilename condition="contains">\Prefetch\</TargetFilename>
        <TargetFilename condition="contains">ConsoleHost_history.txt</TargetFilename>
      </FileDeleteDetected>
    </RuleGroup>

  </EventFiltering>
</Sysmon>
""";
}
