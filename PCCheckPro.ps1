<#
    PC Check Pro v3.4.0
    Read-only cheat, DMA and macro-box trace checker for Windows 10 and 11.

    Run it in PowerShell (it asks to elevate if needed):
        irm https://raw.githubusercontent.com/ShermR6/PCCheckPro/main/PCCheckPro.ps1 | iex

    It reads program-run history, drivers, devices, Defender state, event logs and a
    few folders, then writes an HTML and a JSON report to your Desktop and uploads
    the JSON to the PC Check Pro server, which returns a check code for staff. It
    changes and deletes nothing on the PC.

    Options (when run as a file): -Days 30 -OutDir <folder> -NoOpen -Yes -Name <name> -NoUpload
    Same options for the one-liner via env vars: PCCHECK_DAYS, PCCHECK_OUTDIR,
    PCCHECK_NOOPEN=1, PCCHECK_YES=1, PCCHECK_NAME, PCCHECK_NOUPLOAD=1

    Keep this file pure ASCII: Windows PowerShell 5.1 reads BOM-less files as ANSI.
#>

$script:PCC = @{
    Version  = '3.4.0'
    Url      = 'https://raw.githubusercontent.com/ShermR6/PCCheckPro/main/PCCheckPro.ps1'
    SelfPath = $PSCommandPath
    UploadUrl = 'https://pccheck-reports.vercel.app/api/upload'
}

# ---------------------------------------------------------------------------
# Matching rules
# ---------------------------------------------------------------------------

# Legit anti-cheat and unrelated names that contain trigger words. Removed from
# the text before matching, so "faceit_cheat.exe" still matches on "cheat".
$script:AllowRx = '(?i)easy.?anti.?cheat|eaanticheat|anti.?cheat|battleye|beservice|faceit|vanguard|(?<![a-z])vg[ck](?![a-z])|(?<![a-z])esea|ricochet|punkbuster|xigncode|nprotect|gameguard|javelin|cheat.?sheet|inject-helper|voicemeeter\w*|dependency.?injection|overlayed_injector|bootloader|webview2loader|downloader|preloader|uploader|espanol|(?<![a-z])esports?'

# First matching rule wins, so the dual-use tools rule sits above the generic
# "hack" rule (Process Hacker is not a cheat).
$script:Rules = @(
    @{ Sev = 'Critical'; Label = 'DMA / fuser / input-box cheat hardware or software'
       Rx  = '(?i)pcileech|memprocfs|leechcore|kmbox|makcu|tlscan|telescan|(?<![a-z])fuser(?![a-z])|dichen|captain.?dma|leet.?dma|raptor.?dma|enigma.?x1|(?<![a-z])zdma' }
    @{ Sev = 'High'; Label = 'HWID spoofer / lag switch tool'
       Rx  = '(?i)amidewin|amideefi|dmiedit|(?<![a-z])clumsy(?![a-z])|serial.?changer|hwid|spoofer|(?<![a-z])spoof' }
    @{ Sev = 'Low'; Label = 'dual-use debugging / process tool'
       Rx  = '(?i)process.?hacker|system.?informer|x64dbg|x32dbg|ollydbg|(?<![a-z])ida(64)?\.exe|ghidra|reclass|dnspy|ilspy|ksdumper|scylla|httpdebugger|extremedumper' }
    @{ Sev = 'Medium'; Label = 'DMA firmware / monitor-identity (EDID) cloning tool'
       Rx  = '(?i)moninfo|monitor.?asset.?manager|edid.?(manager|writer|tool|inject)|vivado|openocd|(?<![a-z])ch347' }
    @{ Sev = 'Medium'; Label = 'trace cleaner / identity changer'
       Rx  = '(?i)usboblivion|privazer|bleachbit|volumeid|technitium|(?<![a-z])tmac(?![a-z])|mac.?address.?changer' }
    @{ Sev = 'Medium'; Label = 'packet manipulation driver (used by lag switches such as Clumsy)'
       Rx  = '(?i)windivert' }
    @{ Sev = 'High'; Label = 'cheat / hack tool name'
       Rx  = '(?i)aimbot|triggerbot|wallhack|silent.?aim|no.?recoil|anti.?recoil|colorbot|cheat|(?<![a-z])hacks?(?![a-z])|(?<![a-z])hax(?![a-z])|injector|(?<![a-z])inject(?![a-z])|kdmapper|(?<![a-z])kdu\.exe|drvmap|manual.?map|(?<![a-z])esp(?![a-z])|unknowncheats|bypass|unlocker|(?<![a-z])dma(?![a-z])' }
    @{ Sev = 'Medium'; Label = 'loader / trainer / macro / controller-mod name'
       Rx  = '(?i)(?<![a-z])loader(?![a-z])|trainer|wemod|macro(?!ss)|autohotkey|\.ahk$|cronus|zen.?studio|rewasd' }
)

# Signed-but-vulnerable kernel drivers that cheat driver mappers load. Most also
# ship with normal software, so these are review items, not proof.
$script:VulnDrivers = @{
    'iqvw64e.sys'        = @('Medium', 'Intel network diagnostics driver; the default driver kdmapper abuses to load unsigned cheat drivers')
    'capcom.sys'         = @('Medium', 'Capcom anti-cheat driver with a known code-execution hole; used to load cheat drivers')
    'dbutil_2_3.sys'     = @('Medium', 'Dell BIOS utility driver with a known kernel memory hole')
    'mhyprot2.sys'       = @('Medium', 'Genshin Impact anti-cheat driver, widely abused to kill or read protected processes')
    'gdrv.sys'           = @('Low', 'Gigabyte tools driver with a known kernel memory hole (also ships with Gigabyte RGB/fan software)')
    'rtcore64.sys'       = @('Low', 'MSI Afterburner driver with a known kernel memory hole (normal if Afterburner is installed)')
    'winring0x64.sys'    = @('Low', 'WinRing0 hardware access driver (common in fan/RGB tools, also abused)')
    'winring0.sys'       = @('Low', 'WinRing0 hardware access driver (common in fan/RGB tools, also abused)')
    'asio.sys'           = @('Low', 'ASUS hardware access driver with a known kernel memory hole')
    'asio2.sys'          = @('Low', 'ASUS hardware access driver with a known kernel memory hole')
    'asio3.sys'          = @('Low', 'ASUS hardware access driver with a known kernel memory hole')
    'ene.sys'            = @('Low', 'ENE RGB driver with a known kernel memory hole')
    'kprocesshacker.sys' = @('Low', 'Process Hacker kernel driver')
    'inpoutx64.sys'      = @('Low', 'Raw port I/O driver')
}

# USB vendor IDs of microcontroller / USB-serial chips that KMBox, Makcu and
# Arduino-style mouse spoofers are built on.
$script:InputBoxVids = @{
    '1A86' = 'WCH (CH340 / CH343 / CH9329 serial and USB-HID chips, used in KMBox-style boxes)'
    '10C4' = 'Silicon Labs CP210x USB-serial'
    '0403' = 'FTDI USB-serial'
    '2341' = 'Arduino'
    '2A03' = 'Arduino'
    '1B4F' = 'SparkFun (Pro Micro)'
    '303A' = 'Espressif ESP32 (Makcu-class boards)'
    '239A' = 'Adafruit'
    '16C0' = 'Teensy / V-USB'
}

$script:RunnableExtRx = '(?i)\.(exe|dll|sys|msi|bat|cmd|ps1|vbs|js|jar|ahk|lua|py|scr|com|reg|zip|rar|7z|tar|gz|iso|bin|bit|tlscan)$'
$script:InstallerRx = '(?i)setup|install|update|uninst|unins\d|redist|vc_redist|dotnet|ndp\d|patch|bootstrap|\.tmp$|chrome|firefox|discord|steam|epic|battle\.net|riot|ubisoft|nvidia|amd|driver'
$script:SevRank   = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$script:SevPoints = @{ Critical = 40; High = 20; Medium = 8; Low = 3; Info = 0 }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Test-PCCAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-PCCFinding {
    param(
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [string]$Category, [string]$Title, [string]$Evidence, [string]$Why = '', $When = $null
    )
    $key = "$Category|$Title|$Evidence"
    if ($script:FindingKeys.ContainsKey($key)) { return }
    $script:FindingKeys[$key] = $true
    $whenText = ''
    if ($When -is [datetime]) { $whenText = $When.ToString('yyyy-MM-dd HH:mm') }
    $script:Findings.Add([pscustomobject]@{
        Severity = $Severity; Category = $Category; Title = $Title
        Evidence = $Evidence; Why = $Why; When = $whenText
    })
}

function Get-PCCKeywordHit {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = $Text -replace $script:AllowRx, ' '
    foreach ($r in $script:Rules) {
        if ($clean -match $r.Rx) {
            return [pscustomobject]@{ Severity = $r.Sev; Label = $r.Label; Match = $Matches[0] }
        }
    }
    return $null
}

# Leaf name plus its parent folder, e.g. "Cheats\loader.exe", so a cheat folder
# counts but a user name like "Hacker" in C:\Users\Hacker does not.
function Get-PCCMatchText {
    param([string]$Path)
    try {
        $leaf = [IO.Path]::GetFileName($Path)
        $dir = [IO.Path]::GetDirectoryName($Path)
        $parent = ''
        if ($dir) { $parent = [IO.Path]::GetFileName($dir) }
        if ($parent -match '^(Users|Desktop|Downloads|Documents|Temp|AppData|Local|Roaming)$') { $parent = '' }
        return "$parent\$leaf"
    } catch { return $Path }
}

function Test-PCCUserPath {
    param([string]$Path)
    $Path -match '(?i)^[a-z]:\\(users|programdata|windows\\temp|\$recycle\.bin)\\'
}

function Get-PCCRegValues {
    param([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey)
    $out = New-Object System.Collections.Generic.List[object]
    $k = $null
    try { $k = $Root.OpenSubKey($SubKey) } catch { return $out }
    if (-not $k) { return $out }
    try {
        foreach ($n in $k.GetValueNames()) {
            $out.Add([pscustomobject]@{ Name = $n; Value = $k.GetValue($n) })
        }
    } finally { $k.Close() }
    return $out
}

function Get-PCCRegSubKeys {
    param([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey)
    $k = $null
    try { $k = $Root.OpenSubKey($SubKey) } catch { return @() }
    if (-not $k) { return @() }
    try { return $k.GetSubKeyNames() } finally { $k.Close() }
}

function Get-PCCRegValue {
    param([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [string]$Name)
    $k = $null
    try { $k = $Root.OpenSubKey($SubKey) } catch { return $null }
    if (-not $k) { return $null }
    try { return $k.GetValue($Name) } finally { $k.Close() }
}

function ConvertFrom-PCCFileTime {
    param([byte[]]$Bytes, [int]$Offset = 0)
    if (-not $Bytes -or $Bytes.Length -lt ($Offset + 8)) { return $null }
    $ft = [BitConverter]::ToInt64($Bytes, $Offset)
    if ($ft -le 0) { return $null }
    try {
        $t = [DateTime]::FromFileTimeUtc($ft).ToLocalTime()
        if ($t.Year -lt 2005 -or $t -gt (Get-Date).AddDays(2)) { return $null }
        return $t
    } catch { return $null }
}

function Initialize-PCCDeviceMap {
    $script:DevMap = @{}
    try {
        if (-not ('PCC.K32' -as [type])) {
            Add-Type -Namespace PCC -Name K32 -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);
'@
        }
        foreach ($d in [IO.DriveInfo]::GetDrives()) {
            $letter = $d.Name.Substring(0, 2)
            $sb = New-Object System.Text.StringBuilder 1024
            if ([PCC.K32]::QueryDosDevice($letter, $sb, 1024) -gt 0) { $script:DevMap[$sb.ToString()] = $letter }
        }
    } catch { }
}

function Convert-PCCDevicePath {
    param([string]$Path)
    if ($Path -match '^(\\Device\\[^\\]+)(\\.*)$') {
        $dev = $Matches[1]; $rest = $Matches[2]
        if ($script:DevMap.ContainsKey($dev)) { return $script:DevMap[$dev] + $rest }
    }
    return $Path
}

function Resolve-PCCSid {
    param([string]$Sid)
    try { return (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value }
    catch { return $Sid }
}

function Get-PCCSigner {
    param([string]$Path)
    if (-not $script:SigCache) { $script:SigCache = @{} }
    $key = $Path.ToLowerInvariant()
    if ($script:SigCache.ContainsKey($key)) { return $script:SigCache[$key] }
    $result = Get-PCCSignerUncached $Path
    $script:SigCache[$key] = $result
    return $result
}

function Get-PCCSignerUncached {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $name = ''
        if ($sig.SignerCertificate) {
            if ($sig.SignerCertificate.Subject -match '^CN=(?:"([^"]+)"|([^,]+))') {
                $name = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            }
        }
        return [pscustomobject]@{ Status = [string]$sig.Status; Signer = $name }
    } catch {
        return [pscustomobject]@{ Status = 'Unreadable'; Signer = '' }
    }
}

function Add-PCCExec {
    param([string]$Source, [string]$Path, $LastRun = $null, [string]$Extra = '')
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $key = $Path.ToLowerInvariant()
    $e = $script:Exec[$key]
    if (-not $e) {
        $e = [pscustomobject]@{
            Path = $Path; Sources = (New-Object System.Collections.Generic.List[string])
            LastRun = $null; Extra = ''; Exists = $null; Signer = ''
        }
        $script:Exec[$key] = $e
    }
    if (-not $e.Sources.Contains($Source)) { $e.Sources.Add($Source) }
    if ($LastRun -is [datetime] -and ($null -eq $e.LastRun -or $LastRun -gt $e.LastRun)) { $e.LastRun = $LastRun }
    if ($Extra -and -not $e.Extra) { $e.Extra = $Extra }
}

function Invoke-PCCStep {
    param([string]$Name, [scriptblock]$Block)
    Write-Host ('  [ ] ' + $Name) -ForegroundColor DarkCyan -NoNewline
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ok = $true
    try { & $Block } catch {
        $ok = $false
        $script:StepErrors.Add([pscustomobject]@{ Check = $Name; Error = $_.Exception.Message })
    }
    $sw.Stop()
    $mark = if ($ok) { 'done' } else { 'error' }
    $color = if ($ok) { 'DarkGray' } else { 'Yellow' }
    Write-Host ("  {0} ({1:N1}s)" -f $mark, $sw.Elapsed.TotalSeconds) -ForegroundColor $color
}

function Get-PCCRecentEvents {
    param([string]$Log, [int[]]$Ids, [int]$Max = 50)
    try {
        return @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids; StartTime = $script:Cutoff } -MaxEvents $Max -ErrorAction Stop)
    } catch { return @() }
}

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

function Get-PCCSystemInfo {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
    $gpu = (Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }) -join '; '
    $bb = Get-CimInstance Win32_BaseBoard
    $script:Data.System = [ordered]@{
        Computer      = $env:COMPUTERNAME
        User          = "$env:USERDOMAIN\$env:USERNAME"
        Windows       = "$($os.Caption) $($os.Version) (build $($os.BuildNumber))"
        InstallDate   = $os.InstallDate.ToString('yyyy-MM-dd HH:mm')
        LastBoot      = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
        CPU           = $cpu
        GPU           = $gpu
        Motherboard   = "$($bb.Manufacturer) $($bb.Product)"
        RAM_GB        = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        Administrator = $script:IsAdmin
        ScanWindow    = "last $($script:Days) days"
    }
    $installAge = ((Get-Date) - $os.InstallDate).TotalDays
    if ($installAge -lt 14) {
        Add-PCCFinding 'Low' 'System' 'Windows was installed recently' $os.InstallDate.ToString('yyyy-MM-dd') `
            'A fresh install wipes most traces. Fine on a new PC, worth asking about otherwise.' $os.InstallDate
    }
}

function Get-PCCBamEntries {
    if (-not $script:IsAdmin) { throw 'Needs administrator (BAM is admin-only).' }
    $hklm = [Microsoft.Win32.Registry]::LocalMachine
    foreach ($base in 'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'SYSTEM\CurrentControlSet\Services\bam\UserSettings') {
        foreach ($sid in Get-PCCRegSubKeys $hklm $base) {
            $user = Resolve-PCCSid $sid
            foreach ($v in Get-PCCRegValues $hklm "$base\$sid") {
                if ($v.Name -like '\Device\*' -and $v.Value -is [byte[]]) {
                    Add-PCCExec 'BAM' (Convert-PCCDevicePath $v.Name) (ConvertFrom-PCCFileTime $v.Value 0) $user
                }
            }
        }
    }
}

function Get-PCCUserRunHistory {
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser

    foreach ($v in Get-PCCRegValues $hkcu 'Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store') {
        if ($v.Name -match '^[A-Za-z]:\\') { Add-PCCExec 'Compatibility Assistant' $v.Name }
    }

    foreach ($v in Get-PCCRegValues $hkcu 'Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched') {
        if ($v.Name -match '^[A-Za-z]:\\') { Add-PCCExec 'AppSwitched' $v.Name }
    }

    foreach ($v in Get-PCCRegValues $hkcu 'Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache') {
        if ($v.Name -match '^([A-Za-z]:\\.+?)\.(FriendlyAppName|ApplicationCompany)$') {
            $extra = if ($Matches[2] -eq 'FriendlyAppName') { [string]$v.Value } else { '' }
            Add-PCCExec 'MuiCache' $Matches[1] $null $extra
        }
    }

    # UserAssist: ROT13-encoded program names with run count and last-run time.
    $folders = @{
        '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = "$env:SystemRoot\System32"
        '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles
        '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
        '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:SystemRoot
        '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = "$env:SystemRoot\SysWOW64"
    }
    $uaBase = 'Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
    foreach ($guid in Get-PCCRegSubKeys $hkcu $uaBase) {
        foreach ($v in Get-PCCRegValues $hkcu "$uaBase\$guid\Count") {
            $chars = $v.Name.ToCharArray() | ForEach-Object {
                $c = [int]$_
                if ($c -ge 65 -and $c -le 90) { [char](((($c - 65) + 13) % 26) + 65) }
                elseif ($c -ge 97 -and $c -le 122) { [char](((($c - 97) + 13) % 26) + 97) }
                else { [char]$c }
            }
            $name = -join $chars
            foreach ($g in $folders.Keys) { if ($name.StartsWith($g)) { $name = $folders[$g] + $name.Substring($g.Length) } }
            if ($name -notmatch '(?i)\.exe$') { continue }
            $t = $null
            if ($v.Value -is [byte[]] -and $v.Value.Length -ge 68) { $t = ConvertFrom-PCCFileTime $v.Value 60 }
            Add-PCCExec 'UserAssist' $name $t
        }
    }
}

function Initialize-PCCUtil {
    if ('PCC.Util' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace PCC
{
    public static class Util
    {
        [DllImport("ntdll.dll")]
        static extern uint RtlGetCompressionWorkSpaceSize(ushort format, out uint workSpaceSize, out uint fragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        static extern uint RtlDecompressBufferEx(ushort format, byte[] uncompressed, int uncompressedSize, byte[] compressed, int compressedSize, out int finalSize, byte[] workSpace);

        [DllImport("advapi32.dll")]
        static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr lpClass, IntPtr lpcchClass, IntPtr lpReserved, IntPtr lpcSubKeys,
            IntPtr lpcbMaxSubKeyLen, IntPtr lpcbMaxClassLen, IntPtr lpcValues, IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen,
            IntPtr lpcbSecurityDescriptor, out long lpftLastWriteTime);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegLoadAppKey(string lpFile, out IntPtr phkResult, int samDesired, int dwOptions, int reserved);

        public static byte[] DecompressPrefetch(byte[] data)
        {
            if (data == null || data.Length < 8) return null;
            if (!(data[0] == 0x4D && data[1] == 0x41 && data[2] == 0x4D)) return data;
            int size = BitConverter.ToInt32(data, 4);
            if (size <= 0 || size > 64 * 1024 * 1024) return null;
            uint ws, fws;
            if (RtlGetCompressionWorkSpaceSize(4, out ws, out fws) != 0) return null;
            byte[] work = new byte[ws];
            byte[] output = new byte[size];
            byte[] input = new byte[data.Length - 8];
            Array.Copy(data, 8, input, 0, input.Length);
            int final;
            if (RtlDecompressBufferEx(4, output, size, input, input.Length, out final, work) != 0) return null;
            return output;
        }

        public static double Entropy(byte[] b, int n)
        {
            if (b == null || n <= 0) return 0;
            if (n > b.Length) n = b.Length;
            long[] h = new long[256];
            for (int i = 0; i < n; i++) h[b[i]]++;
            double e = 0;
            for (int i = 0; i < 256; i++)
            {
                if (h[i] == 0) continue;
                double p = (double)h[i] / n;
                e -= p * Math.Log(p, 2);
            }
            return e;
        }

        public static DateTime KeyLastWrite(RegistryKey k)
        {
            long ft;
            if (RegQueryInfoKey(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft) != 0) return DateTime.MinValue;
            return DateTime.FromFileTimeUtc(ft).ToLocalTime();
        }

        public static RegistryKey LoadAppHive(string file)
        {
            IntPtr h;
            int r = RegLoadAppKey(file, out h, 0x20019, 0, 0);
            if (r != 0) throw new System.ComponentModel.Win32Exception(r);
            return RegistryKey.FromHandle(new SafeRegistryHandle(h, true));
        }
    }
}
'@
}

# Prefetch paths look like \VOLUME{<created>-<serial>}\USERS\...; map the
# volume serial back to a drive letter.
function Convert-PCCVolumePath {
    param([string]$Path)
    if (-not $script:VolSerials) {
        $script:VolSerials = @{}
        foreach ($v in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue)) {
            if ($v.VolumeSerialNumber) { $script:VolSerials[$v.VolumeSerialNumber.ToUpperInvariant()] = $v.DeviceID }
        }
    }
    if ($Path -match '^\\VOLUME\{[0-9A-Fa-f]+-([0-9A-Fa-f]{8})\}(\\.*)$') {
        $serial = $Matches[1].ToUpperInvariant(); $rest = $Matches[2]
        if ($script:VolSerials.ContainsKey($serial)) { return $script:VolSerials[$serial] + $rest }
        return '?:' + $rest
    }
    return $Path
}

function Copy-PCCLockedFile {
    param([string]$Source, [string]$Destination)
    try { [IO.File]::Copy($Source, $Destination, $true); return } catch { }
    # Locked by Windows: copy from a temporary shadow copy (removed again by esentutl).
    $null = & esentutl.exe /y $Source /vss /d $Destination 2>&1
    if (-not (Test-Path -LiteralPath $Destination)) { throw "Could not copy $Source" }
}

$script:GameExeRx = '^(RAINBOWSIX|RAINBOWSIX_BE|RAINBOWSIX_VULKAN|RAINBOWSIX_VULKAN_BE|CS2|CSGO|VALORANT-WIN64-SHIPPING|FORTNITECLIENT-WIN64-SHIPPING|R5APEX|R5APEX_DX12|COD|CODSP|MODERNWARFARE|BLACKOPSCOLDWAR|VANGUARD|RUSTCLIENT|ESCAPEFROMTARKOV|TSLGAME|OVERWATCH|GTA5|GTA5_ENHANCED|DAYZ_X64|ARMA3_X64|DESTINY2|MARVEL-WIN64-SHIPPING|DISCOVERY|PROJECT8|ROBLOXPLAYERBETA|LEAGUE OF LEGENDS|BF2042|BFV|BF1|HUNTGAME|DEADBYDAYLIGHT-WIN64-SHIPPING|XDEFIANT)\.EXE$'

function Get-PCCPrefetch {
    if (-not $script:IsAdmin) { throw 'Needs administrator (Prefetch folder is admin-only).' }
    Initialize-PCCUtil
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    $pf = @(Get-ChildItem -LiteralPath $dir -Filter '*.pf' -File -ErrorAction Stop)
    $script:Data.PrefetchCount = $pf.Count

    $userDirRx = '(?i)^[A-Z?]:\\USERS\\[^\\]+\\(DOWNLOADS|DESKTOP|DOCUMENTS|APPDATA\\LOCAL\\TEMP)\\|^[A-Z?]:\\WINDOWS\\TEMP\\|\\\$RECYCLE\.BIN\\'
    $overlayRx = '(?i)discord|overwolf|medal|obs-studio|nvidia|steam|reshade|rtss|afterburner|outplayed|insights|xbox|gamebar|nahimic|logitech|razer|corsair|wallpaper'
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($f in $pf) {
        $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
        $full = $exe; $runCount = $null; $runs = @(); $files = @()
        $d = $null
        try { $d = [PCC.Util]::DecompressPrefetch([IO.File]::ReadAllBytes($f.FullName)) } catch { }
        if ($d -and $d.Length -gt 0xD4 -and [Text.Encoding]::ASCII.GetString($d, 4, 4) -eq 'SCCA' -and [BitConverter]::ToInt32($d, 0) -ge 26) {
            for ($i = 0; $i -lt 8; $i++) {
                $ft = [BitConverter]::ToInt64($d, 0x80 + 8 * $i)
                if ($ft -gt 0) { try { $runs += [DateTime]::FromFileTimeUtc($ft).ToLocalTime() } catch { } }
            }
            $mo = [BitConverter]::ToUInt32($d, 0x54)
            $runCount = if ($mo -eq 0x130) { [BitConverter]::ToInt32($d, 0xD0) } else { [BitConverter]::ToInt32($d, 0xC8) }
            $so = [BitConverter]::ToUInt32($d, 0x64); $ss = [BitConverter]::ToUInt32($d, 0x68)
            if ($so -gt 0 -and $ss -gt 0 -and ($so + $ss) -le $d.Length) {
                $files = @([Text.Encoding]::Unicode.GetString($d, $so, $ss) -split "`0" | Where-Object { $_ } | ForEach-Object { Convert-PCCVolumePath $_ })
                $self = $files | Where-Object { $_ -like "*\$exe" } | Select-Object -First 1
                if ($self) { $full = $self }
            }
        }
        $last = if ($runs.Count) { $runs[0] } else { $f.LastWriteTime }
        $extra = if ($null -ne $runCount) { "run $runCount times" } else { 'first run ' + $f.CreationTime.ToString('yyyy-MM-dd') }
        Add-PCCExec 'Prefetch' $full $last $extra
        $earlier = (@($runs | Select-Object -Skip 1 | ForEach-Object { $_.ToString('MM-dd HH:mm') }) -join ', ')
        $row = [pscustomobject]@{ LastRun = $last; Program = $full; RunCount = $runCount; EarlierRuns = $earlier; FirstSeen = $f.CreationTime; Flag = ''; Reason = '' }

        # A game loading a DLL from Downloads / Desktop / Documents / Temp is
        # what an injected cheat looks like.
        $isGame = $exe -match $script:GameExeRx
        foreach ($lf in $files) {
            if ($lf -notmatch '(?i)\.(dll|sys)$') { continue }
            $leaf = [IO.Path]::GetFileName($lf)
            if ($isGame -and $lf -match $userDirRx -and $lf -notmatch $overlayRx) {
                $sev = if ($lf -match '(?i)\\TEMP\\') { 'Medium' } else { 'High' }
                Set-PCCRowFlag $row $sev "Game loaded $leaf from a user folder."
                Add-PCCFinding $sev 'Prefetch' "$exe loaded a DLL from a user folder" $lf `
                    'Games load their own files from the game folder. A DLL from Downloads, Desktop, Documents or Temp is how an injected cheat shows up.' $last
            }
            if (-not (Test-PCCUserPath $lf)) { continue }
            $hit = Get-PCCKeywordHit (Get-PCCMatchText $lf)
            if ($hit) {
                Set-PCCRowFlag $row $hit.Severity "Loaded $leaf."
                Add-PCCFinding $hit.Severity 'Prefetch' "$exe loaded a file matching '$($hit.Match)'" $lf $hit.Label $last
            }
        }
        $rows.Add($row)
    }
    $script:Data.Prefetch = @(Sort-PCCFlagged $rows @{ E = 'LastRun'; Descending = $true } | Select-Object -First 1000)

    if ($pf.Count -gt 0) {
        $oldest = ($pf | Sort-Object CreationTime | Select-Object -First 1).CreationTime
        $script:Data.PrefetchOldest = $oldest.ToString('yyyy-MM-dd HH:mm')
        $installed = (Get-CimInstance Win32_OperatingSystem).InstallDate
        if (((Get-Date) - $oldest).TotalDays -lt 3 -and ((Get-Date) - $installed).TotalDays -gt 14) {
            Add-PCCFinding 'Medium' 'Trace tampering' 'Prefetch history only goes back a few days' "Oldest entry: $($oldest.ToString('yyyy-MM-dd HH:mm'))" `
                'Windows keeps months of Prefetch. A short history on an older install usually means the folder was cleared.' $oldest
        }
    }
    if ($pf.Count -lt 15) {
        Add-PCCFinding 'Medium' 'Trace tampering' 'Prefetch folder is nearly empty' "$($pf.Count) files in $dir" `
            'A normal PC has 100+ Prefetch files. Very few means it was cleared or Prefetch is off.'
    }
}

# Amcache: Windows' inventory of programs that have run, with each file's
# SHA1. Entries stay after the program is deleted, and a renamed cheat keeps
# its SHA1, which the staff site matches against known cheat hashes.
function Get-PCCAmcache {
    if (-not $script:IsAdmin) { throw 'Needs administrator (Amcache is admin-only).' }
    Initialize-PCCUtil
    $src = Join-Path $env:SystemRoot 'appcompat\Programs\Amcache.hve'
    if (-not (Test-Path -LiteralPath $src)) { throw 'Amcache.hve not found.' }
    $tmp = Join-Path $env:TEMP ('pcc_' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        $dst = Join-Path $tmp 'Amcache.hve'
        Copy-PCCLockedFile $src $dst
        foreach ($lg in 'LOG1', 'LOG2') {
            if (Test-Path -LiteralPath "$src.$lg") { try { Copy-PCCLockedFile "$src.$lg" "$dst.$lg" } catch { } }
        }
        $root = [PCC.Util]::LoadAppHive($dst)
        try {
            $inv = $root.OpenSubKey('Root\InventoryApplicationFile')
            if (-not $inv) { throw 'This Windows version stores Amcache differently.' }
            try {
                foreach ($s in $inv.GetSubKeyNames()) {
                    $k = $inv.OpenSubKey($s)
                    if (-not $k) { continue }
                    try {
                        $path = [string]$k.GetValue('LowerCaseLongPath')
                        if (-not $path -or $path -like 'c:\windows\*') { continue }
                        $rows.Add([pscustomobject]@{
                            FirstSeen = [PCC.Util]::KeyLastWrite($k); Path = $path
                            Publisher = ([string]$k.GetValue('Publisher')).Trim()
                            SHA1 = (([string]$k.GetValue('FileId')) -replace '^0000', '').ToLowerInvariant()
                            OnDisk = ''; Flag = ''; Reason = ''
                        })
                    } finally { $k.Close() }
                }
            } finally { $inv.Close() }
        } finally { $root.Close() }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    foreach ($r in $rows) {
        $r.OnDisk = if (Test-Path -LiteralPath $r.Path) { 'yes' } else { 'DELETED' }
        $hit = Get-PCCKeywordHit (Get-PCCMatchText $r.Path)
        if ($hit) {
            Set-PCCRowFlag $r $hit.Severity $hit.Label
            $state = if ($r.OnDisk -eq 'DELETED') { ' File has since been deleted.' } else { '' }
            Add-PCCFinding $hit.Severity 'Amcache' "Windows recorded a program matching '$($hit.Match)'" $r.Path "$($hit.Label). SHA1 $($r.SHA1).$state" $r.FirstSeen
        }
    }
    $script:Data.Amcache = @(Sort-PCCFlagged $rows @{ E = 'FirstSeen'; Descending = $true } | Select-Object -First 2500)
}

# PE header check: protector section names (VMProtect, Themida, ...) and the
# randomness of the code section (encrypted code is close to 8 bits/byte).
function Get-PCCPeInfo {
    param([string]$Path)
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        $hdr = New-Object byte[] 4096
        $n = $fs.Read($hdr, 0, 4096)
        if ($n -lt 64 -or $hdr[0] -ne 0x4D -or $hdr[1] -ne 0x5A) { return $null }
        $pe = [BitConverter]::ToInt32($hdr, 0x3C)
        if ($pe -le 0 -or $pe + 24 -gt $n -or [BitConverter]::ToUInt32($hdr, $pe) -ne 0x4550) { return $null }
        $nsec = [BitConverter]::ToUInt16($hdr, $pe + 6)
        $tbl = $pe + 24 + [BitConverter]::ToUInt16($hdr, $pe + 20)
        $names = New-Object System.Collections.Generic.List[string]
        $blank = 0; $codePtr = 0; $codeSize = 0
        for ($i = 0; $i -lt $nsec -and $tbl + ($i + 1) * 40 -le $n; $i++) {
            $o = $tbl + $i * 40
            $nm = [Text.Encoding]::ASCII.GetString($hdr, $o, 8).TrimEnd([char]0).Trim()
            if (-not $nm) { $blank++ }
            $names.Add($nm)
            $rawSize = [BitConverter]::ToUInt32($hdr, $o + 16)
            $rawPtr = [BitConverter]::ToUInt32($hdr, $o + 20)
            $chars = [BitConverter]::ToUInt32($hdr, $o + 36)
            if (($chars -band 0x20000000) -and $rawSize -gt $codeSize) { $codeSize = $rawSize; $codePtr = $rawPtr }
        }
        $all = $names -join ' '
        $packer = ''; $strong = $false
        if ($all -match '(?i)\.vmp\d') { $packer = 'VMProtect'; $strong = $true }
        elseif ($all -match '(?i)\.themida|\.winlice') { $packer = 'Themida / WinLicense'; $strong = $true }
        elseif ($all -match '(?i)\.enigma\d') { $packer = 'Enigma Protector'; $strong = $true }
        elseif ($all -match '(?i)\.obsid') { $packer = 'Obsidium'; $strong = $true }
        elseif ($blank -ge 2) { $packer = 'Themida-style (unnamed sections)'; $strong = $true }
        elseif ($all -match '(?i)(^|\s)UPX\d') { $packer = 'UPX' }
        elseif ($all -match '(?i)\.mpress\d') { $packer = 'MPRESS' }
        elseif ($all -match '(?i)\.aspack|\.adata') { $packer = 'ASPack' }
        elseif ($all -match '(?i)\.nsp\d') { $packer = 'NsPack' }
        $entropy = 0
        if ($codeSize -gt 4096) {
            $len = [int][Math]::Min([long]$codeSize, 512KB)
            $buf = New-Object byte[] $len
            $fs.Position = $codePtr
            $read = $fs.Read($buf, 0, $len)
            $entropy = [Math]::Round([PCC.Util]::Entropy($buf, $read), 2)
            if (-not $packer -and $entropy -ge 7.5) { $packer = 'encrypted code (unknown protector)' }
        }
        return [pscustomobject]@{ Packer = $packer; Strong = $strong; Entropy = $entropy }
    } catch { return $null } finally { if ($fs) { $fs.Close() } }
}

function Get-PCCExecutables {
    Initialize-PCCUtil
    $cands = [ordered]@{}
    foreach ($t in @($script:Data.Timeline)) {
        if ($t.OnDisk -eq 'yes' -and $t.Program -match '(?i)\.exe$' -and (Test-PCCUserPath $t.Program) -and -not $cands.Contains($t.Program)) { $cands[$t.Program] = $t.LastRun }
    }
    foreach ($fl in @($script:Data.Files)) {
        if ($fl.Path -match '(?i)\.(exe|dll|sys)$' -and -not $cands.Contains($fl.Path)) { $cands[$fl.Path] = $null }
    }
    foreach ($dl in @($script:Data.Downloads)) {
        if ($dl.OnDisk -eq 'yes' -and $dl.File -match '(?i)\.(exe|dll|sys)$' -and -not $cands.Contains($dl.File)) { $cands[$dl.File] = $null }
    }
    foreach ($r in @(
        @{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 2 }
        @{ P = [Environment]::GetFolderPath('Desktop'); D = 2 }
        @{ P = $env:TEMP; D = 1 }
    )) {
        if (-not $r.P -or -not (Test-Path -LiteralPath $r.P)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $r.P -File -Recurse -Depth $r.D -Force -ErrorAction SilentlyContinue) {
            if ($f.Extension -match '(?i)^\.(exe|dll|sys)$' -and -not $cands.Contains($f.FullName)) { $cands[$f.FullName] = $null }
        }
    }

    $rows = New-Object System.Collections.Generic.List[object]
    $n = 0
    foreach ($p in @($cands.Keys)) {
        if ($n -ge 250) { break }
        $item = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
        if (-not $item -or $item.PSIsContainer -or $item.Length -gt 60MB) { continue }
        $pe = Get-PCCPeInfo $p
        if (-not $pe) { continue }
        $n++
        $sig = Get-PCCSigner $p
        $signed = $sig.Status -eq 'Valid'
        $sha = ''
        if (-not $signed -or $pe.Packer) {
            try { $sha = (Get-FileHash -LiteralPath $p -Algorithm SHA1 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { }
        }
        $signer = if ($signed) { $sig.Signer } else { $sig.Status }
        $row = [pscustomobject]@{ LastRun = $cands[$p]; Path = $p; Protection = $pe.Packer; Entropy = $pe.Entropy; Signer = $signer; SHA1 = $sha; Flag = ''; Reason = '' }
        if ($pe.Packer -and -not $signed) {
            if ($pe.Strong) {
                Set-PCCRowFlag $row 'High' "Protected with $($pe.Packer) and not signed."
                Add-PCCFinding 'High' 'Protected programs' "Unsigned program protected with $($pe.Packer)" $p `
                    'Paid cheat loaders are almost always wrapped in VMProtect, Themida or a similar protector and are never signed. Legit software that uses these protectors is normally signed.' $cands[$p]
            } elseif ($pe.Packer -like 'encrypted*') {
                Set-PCCRowFlag $row 'Medium' 'Code section is encrypted and the file is not signed.'
                Add-PCCFinding 'Medium' 'Protected programs' 'Unsigned program with encrypted code' $p `
                    "Code randomness $($pe.Entropy) of 8. Normal programs are around 6. Encrypted code means a protector or packer hides what it does." $cands[$p]
            } else {
                Set-PCCRowFlag $row 'Low' "Compressed with $($pe.Packer), not signed."
            }
        } elseif ($pe.Packer -and $pe.Strong) {
            Set-PCCRowFlag $row 'Low' "Protected with $($pe.Packer), but signed by $($sig.Signer)."
        }
        $rows.Add($row)
    }
    $script:Data.Executables = Sort-PCCFlagged $rows @{ E = { if ($_.LastRun) { $_.LastRun } else { [datetime]::MinValue } }; Descending = $true }
}

function Test-PCCRandomName {
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9]{6,32}$') { return $false }
    $letters = $Name -replace '[^A-Za-z]', ''
    $digits = ($Name -replace '[^0-9]', '').Length
    $vowels = ($letters -replace '[^aeiouAEIOU]', '').Length
    $upper = ($Name -creplace '[^A-Z]', '').Length
    $lower = ($Name -creplace '[^a-z]', '').Length
    if ($letters.Length -ge 6 -and ($vowels / [double]$letters.Length) -lt 0.15) { return $true }
    if ($digits -ge 2 -and $upper -ge 2 -and $lower -ge 2) { return $true }
    return $false
}

# Every service / driver install is logged as System event 7045, even when
# the service is deleted afterwards (what kdmapper-style loaders do).
function Get-PCCServiceInstalls {
    $hklm = [Microsoft.Win32.Registry]::LocalMachine
    $events = @()
    try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = (Get-Date).AddDays(-180) } -MaxEvents 1000 -ErrorAction Stop) } catch { }
    $rows = New-Object System.Collections.Generic.List[object]
    $byKey = @{}
    foreach ($ev in $events) {
        $pr = @($ev.Properties | ForEach-Object { [string]$_.Value })
        if ($pr.Count -lt 2) { continue }
        $name = $pr[0]
        $type = if ($pr.Count -gt 2) { $pr[2] } else { '' }
        $path = $pr[1].Trim()
        if ($path -match '(?i)^"?([^"]+?\.(sys|exe|dll))') { $path = $Matches[1] }
        $path = $path.Replace('"', '')
        $path = $path -replace '^\\\?\?\\', '' -replace '(?i)^\\SystemRoot\\', ($env:SystemRoot + '\')
        if ($path -match '(?i)^system32\\') { $path = Join-Path $env:SystemRoot $path }
        $isDriver = $path -match '(?i)\.sys$' -or $type -match '(?i)kernel|driver'
        $k = $null
        try { $k = $hklm.OpenSubKey("SYSTEM\CurrentControlSet\Services\$name") } catch { }
        $exists = [bool]$k
        if ($k) { $k.Close() }
        # Events come newest first; repeats of the same driver collapse into one row.
        $key = "$name|$path".ToLowerInvariant()
        if ($byKey.ContainsKey($key)) { $byKey[$key].Installs++; continue }
        $row = [pscustomobject]@{ When = $ev.TimeCreated; Name = $name; Type = $type; Installs = 1; StillInstalled = $(if ($exists) { 'yes' } else { 'REMOVED' }); Flag = ''; Reason = ''; Path = $path }
        $byKey[$key] = $row
        $evText = "$name -> $path"
        if ($isDriver) {
            $userPath = Test-PCCUserPath $path
            if ($userPath) {
                Set-PCCRowFlag $row 'High' 'Kernel driver installed from a user folder.'
                Add-PCCFinding 'High' 'Driver installs' 'Kernel driver was installed from a user folder' $evText `
                    'Real drivers install from Windows or Program Files. Cheat driver loaders drop their driver in Temp, Downloads or similar.' $ev.TimeCreated
            }
            $file = ($path -split '\\')[-1].ToLowerInvariant()
            if ($script:VulnDrivers.ContainsKey($file)) {
                $vd = $script:VulnDrivers[$file]
                Set-PCCRowFlag $row $vd[0] $vd[1]
                Add-PCCFinding $vd[0] 'Driver installs' "Known abusable driver was installed: $file" $evText $vd[1] $ev.TimeCreated
            }
            if (-not $exists -and ($userPath -or ((Test-PCCRandomName $name) -and $path -notmatch '(?i)\\Program Files'))) {
                Set-PCCRowFlag $row 'High' 'Installed, then removed.'
                Add-PCCFinding 'High' 'Driver installs' 'A kernel driver was installed and later removed' $evText `
                    'Cheat driver loaders install a driver for a moment, then delete the service to hide it.' $ev.TimeCreated
            }
        }
        $hit = Get-PCCKeywordHit ("$name " + (Get-PCCMatchText $path))
        if ($hit) {
            Set-PCCRowFlag $row $hit.Severity $hit.Label
            Add-PCCFinding $hit.Severity 'Driver installs' "Installed service matches '$($hit.Match)'" $evText $hit.Label $ev.TimeCreated
        }
        if ($isDriver -or $row.Flag) { $rows.Add($row) }
    }
    $script:Data.ServiceInstalls = Sort-PCCFlagged $rows @{ E = 'When'; Descending = $true }
}

function Test-PCCRecentRestart {
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $mins = [int]((Get-Date) - $boot).TotalMinutes
    if ($script:Data.System) { $script:Data.System.MinutesSinceRestart = $mins }
    if ($mins -ge 30) { return }
    $serious = @($script:Findings | Where-Object { $_.Severity -in 'Critical', 'High' })
    $ev = "Restarted $mins minutes before the scan ($($boot.ToString('yyyy-MM-dd HH:mm')))"
    if ($serious.Count) {
        $why = 'Restarting unloads a running cheat and its driver, so nothing shows as running during the check. The other findings show what was there before.'
        Set-PCCKvFlag 'System' 'MinutesSinceRestart' 'Medium' $why
        Add-PCCFinding 'Medium' 'Timing' 'PC was restarted right before the check, and cheat traces were found' $ev $why $boot
    } else {
        $why = 'Restarting unloads any running cheat before a check.'
        Set-PCCKvFlag 'System' 'MinutesSinceRestart' 'Low' $why
        Add-PCCFinding 'Low' 'Timing' 'PC was restarted right before the check' $ev $why $boot
    }
}

function Get-PCCRecentFiles {
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $rd = 'Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs'
    $subs = Get-PCCRegSubKeys $hkcu $rd
    if ($subs -contains '.tlscan') {
        Add-PCCFinding 'Critical' 'Recent files' 'A .tlscan file was opened on this PC' "HKCU\$rd\.tlscan" `
            '.tlscan files come from TeleScan, the tool used to copy a real PCIe device''s identity into DMA cheat card firmware.'
    }
    foreach ($v in Get-PCCRegValues $hkcu $rd) {
        if ($v.Value -isnot [byte[]]) { continue }
        $name = ([Text.Encoding]::Unicode.GetString($v.Value) -split "`0")[0]
        $hit = Get-PCCKeywordHit $name
        if ($hit) {
            Add-PCCFinding $hit.Severity 'Recent files' "Recently opened file matches '$($hit.Match)'" $name $hit.Label
        }
    }
    $recent = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    foreach ($lnk in Get-ChildItem -LiteralPath $recent -Filter '*.lnk' -File -ErrorAction SilentlyContinue) {
        $base = $lnk.BaseName
        if ($base -match '(?i)\.tlscan$') {
            Add-PCCFinding 'Critical' 'Recent files' 'A .tlscan file was opened on this PC' $base `
                '.tlscan files come from TeleScan, used to build DMA cheat card firmware.' $lnk.LastWriteTime
            continue
        }
        $hit = Get-PCCKeywordHit $base
        if ($hit) {
            Add-PCCFinding $hit.Severity 'Recent files' "Recently opened file matches '$($hit.Match)'" $base $hit.Label $lnk.LastWriteTime
        }
    }
}

function Test-PCCExecHistory {
    $timeline = New-Object System.Collections.Generic.List[object]
    $sigBudget = 150
    foreach ($e in $script:Exec.Values) {
        $isFull = $e.Path -match '^[A-Za-z]:\\'
        if ($isFull) { $e.Exists = Test-Path -LiteralPath $e.Path -PathType Leaf }
        $text = (Get-PCCMatchText $e.Path) + ' ' + $e.Extra
        $hit = Get-PCCKeywordHit $text
        $src = $e.Sources -join ', '
        if ($hit) {
            $state = if ($e.Exists -eq $false) { ' File has since been deleted.' } else { '' }
            Add-PCCFinding $hit.Severity 'Program run history' "Ran a program matching '$($hit.Match)'" $e.Path `
                "$($hit.Label). Seen in: $src.$state" $e.LastRun
        } elseif ($isFull -and $e.Exists -eq $false -and $e.LastRun -and $e.LastRun -gt $script:Cutoff -and
                  (Test-PCCUserPath $e.Path) -and $e.Path -match '(?i)\.exe$' -and
                  ([IO.Path]::GetFileName($e.Path)) -notmatch $script:InstallerRx) {
            Add-PCCFinding 'Low' 'Program run history' 'Program ran from a user folder and was then deleted' $e.Path `
                "Seen in: $src. Ask what it was." $e.LastRun
        }
        if ($e.LastRun -and $e.LastRun -gt $script:Cutoff) {
            if ($isFull -and $e.Exists -and (Test-PCCUserPath $e.Path) -and $sigBudget -gt 0) {
                $sigBudget--
                $s = Get-PCCSigner $e.Path
                $e.Signer = if ($s.Status -eq 'Valid') { $s.Signer } else { $s.Status }
            }
            $exists = if ($null -eq $e.Exists) { '' } elseif ($e.Exists) { 'yes' } else { 'DELETED' }
            $flag = if ($hit) { $hit.Severity } else { '' }
            $timeline.Add([pscustomobject]@{
                LastRun = $e.LastRun; Program = $e.Path; Sources = $src
                OnDisk = $exists; Signer = $e.Signer; Flag = $flag
            })
        }
    }
    $script:Data.Timeline = @(Sort-PCCFlagged $timeline @{ E = 'LastRun'; Descending = $true } | Select-Object -First 500)
}

function Find-PCCFiles {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    $roots = New-Object System.Collections.Generic.List[object]
    foreach ($r in @(
        @{ P = [Environment]::GetFolderPath('Desktop'); D = 3 }
        @{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 3 }
        @{ P = $docs; D = 2 }
        @{ P = $env:TEMP; D = 2 }
        @{ P = $env:APPDATA; D = 2 }
        @{ P = $env:ProgramData; D = 1 }
    )) { if ($r.P -and (Test-Path -LiteralPath $r.P)) { $roots.Add($r) } }
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        if ($d.DriveType -in 'Fixed', 'Removable' -and $d.IsReady -and $d.Name -notmatch '^C') {
            $roots.Add(@{ P = $d.Name; D = 2 })
        }
    }

    $exts = '(?i)\.(exe|dll|sys|ahk|lua|tlscan|zip|rar|7z|bin|bit)$'
    $files = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($r in $roots) {
        Get-ChildItem -LiteralPath $r.P -Recurse -Depth $r.D -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $exts } |
            ForEach-Object {
                if ($seen.ContainsKey($_.FullName)) { return }
                $seen[$_.FullName] = $true
                $f = $_
                $ext = $f.Extension.ToLowerInvariant()
                if ($ext -eq '.tlscan') {
                    Add-PCCFinding 'Critical' 'Files' 'TeleScan (.tlscan) file on disk' $f.FullName `
                        'Used to clone a real PCIe device into DMA cheat card firmware.' $f.LastWriteTime
                    $files.Add($f); return
                }
                $hit = Get-PCCKeywordHit (Get-PCCMatchText $f.FullName)
                if ($hit) {
                    Add-PCCFinding $hit.Severity 'Files' "File name matches '$($hit.Match)'" $f.FullName $hit.Label $f.LastWriteTime
                    $files.Add($f); return
                }
                if ($ext -eq '.sys' -and (Test-PCCUserPath $f.FullName)) {
                    # Signed driver packs (audio, RGB, etc.) are normal; unsigned ones are what mappers load.
                    $sig = Get-PCCSigner $f.FullName
                    if ($sig.Status -ne 'Valid') {
                        Add-PCCFinding 'Medium' 'Files' 'Unsigned kernel driver file in a user folder' $f.FullName `
                            "Signature: $($sig.Status). Cheat drivers are unsigned and get loaded by a mapper sitting next to them." $f.LastWriteTime
                        $files.Add($f)
                    }
                    return
                }
                if (($ext -eq '.bin' -or $ext -eq '.bit') -and $f.Name -match '(?i)firmware|fpga|pcie|35t|75t|100t|captain|screamer|squirrel') {
                    Add-PCCFinding 'High' 'Files' 'FPGA firmware-style file' $f.FullName `
                        'DMA cheat cards are FPGA boards (Artix-7 35T/75T/100T) flashed with .bin/.bit firmware.' $f.LastWriteTime
                    $files.Add($f); return
                }
            }
    }
    $script:Data.Files = @($files | Sort-Object LastWriteTime -Descending | ForEach-Object {
        [pscustomobject]@{ Modified = $_.LastWriteTime; Path = $_.FullName; SizeKB = [math]::Round($_.Length / 1KB, 1) }
    })
}

function Get-PCCProcesses {
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
        $path = $null; $desc = ''
        try { $path = $p.Path } catch { }
        try { $desc = "$($p.Description) $($p.Company)" } catch { }
        $text = if ($path) { (Get-PCCMatchText $path) + " $desc" } else { "$($p.ProcessName) $desc" }
        $hit = Get-PCCKeywordHit $text
        if ($hit) {
            $ev = if ($path) { $path } else { $p.ProcessName }
            Add-PCCFinding $hit.Severity 'Running now' "Running process matches '$($hit.Match)'" $ev "$($hit.Label). PID $($p.Id)."
        }
    }
}

function Get-PCCInstalledSoftware {
    $paths = @(
        @{ R = [Microsoft.Win32.Registry]::LocalMachine; K = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' }
        @{ R = [Microsoft.Win32.Registry]::LocalMachine; K = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' }
        @{ R = [Microsoft.Win32.Registry]::CurrentUser;  K = 'Software\Microsoft\Windows\CurrentVersion\Uninstall' }
    )
    foreach ($p in $paths) {
        foreach ($sub in Get-PCCRegSubKeys $p.R $p.K) {
            $name = Get-PCCRegValue $p.R "$($p.K)\$sub" 'DisplayName'
            if (-not $name) { continue }
            $hit = Get-PCCKeywordHit $name
            if ($hit) {
                $loc = Get-PCCRegValue $p.R "$($p.K)\$sub" 'InstallLocation'
                Add-PCCFinding $hit.Severity 'Installed software' "Installed program matches '$($hit.Match)'" "$name $loc".Trim() $hit.Label
            }
        }
    }
}

function Get-PCCBootSecurity {
    $sec = [ordered]@{}
    $hklm = [Microsoft.Win32.Registry]::LocalMachine

    if ($script:IsAdmin) {
        $bcd = (& bcdedit.exe /enum '{current}' 2>$null) -join "`n"
        if ($bcd) {
            $sec.TestSigning = if ($bcd -match '(?im)^testsigning\s+(Yes|On)') { 'ON' } else { 'off' }
            $sec.NoIntegrityChecks = if ($bcd -match '(?im)^nointegritychecks\s+(Yes|On)') { 'ON' } else { 'off' }
            $sec.KernelDebug = if ($bcd -match '(?im)^debug\s+(Yes|On)') { 'ON' } else { 'off' }
            if ($sec.TestSigning -eq 'ON') {
                Add-PCCFinding 'High' 'Boot security' 'Test-signing mode is on' 'bcdedit: testsigning Yes' `
                    'Lets Windows load unsigned kernel drivers, which is how many kernel cheats load.'
            }
            if ($sec.NoIntegrityChecks -eq 'ON') {
                Add-PCCFinding 'High' 'Boot security' 'Driver signature checks are disabled' 'bcdedit: nointegritychecks Yes' 'Lets unsigned kernel drivers load.'
            }
            if ($sec.KernelDebug -eq 'ON') {
                Add-PCCFinding 'Medium' 'Boot security' 'Kernel debugging is enabled' 'bcdedit: debug Yes' 'Used to patch the kernel or hide drivers. Rare on a gaming PC.'
            }
        }
        try { $sec.SecureBoot = if (Confirm-SecureBootUEFI -ErrorAction Stop) { 'on' } else { 'OFF' } } catch { $sec.SecureBoot = 'not supported (legacy BIOS)' }
    }

    $hvci = Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
    $sec.MemoryIntegrity = if ($hvci -eq 1) { 'on' } else { 'off' }

    $bamStart = Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Services\bam' 'Start'
    $sec.BamService = if ($bamStart -eq 4) { 'DISABLED' } else { 'normal' }
    if ($bamStart -eq 4) {
        Add-PCCFinding 'High' 'Trace tampering' 'The BAM service is disabled' 'HKLM\SYSTEM\CurrentControlSet\Services\bam Start = 4' `
            'BAM records which programs ran. Disabling it is a known way to hide cheat use.'
    }
    $pre = Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher'
    $sec.Prefetch = if ($pre -eq 0) { 'DISABLED' } else { 'on' }
    if ($pre -eq 0) {
        Add-PCCFinding 'Medium' 'Trace tampering' 'Prefetch is turned off' 'EnablePrefetcher = 0' 'Stops Windows from recording programs that run. Some tuning guides do this too.'
    }
    $sysMain = Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Services\SysMain' 'Start'
    $sec.SysMain = if ($sysMain -eq 4) { 'disabled' } else { 'normal' }
    if ($sysMain -eq 4) {
        Add-PCCFinding 'Low' 'Trace tampering' 'SysMain service is disabled' 'SysMain Start = 4' 'Prefetch stops updating. Many "debloat" tools do this, so ask.'
    }

    if ($script:IsAdmin) {
        $null = & fsutil.exe usn queryjournal C: 2>$null
        $sec.UsnJournal = if ($LASTEXITCODE -eq 0) { 'active' } else { 'NOT ACTIVE' }
        if ($LASTEXITCODE -ne 0) {
            Add-PCCFinding 'Medium' 'Trace tampering' 'The C: drive change journal is off' 'fsutil usn queryjournal C: failed' `
                'Windows keeps this on by default. Deleting it removes the record of file creation and deletion.'
        }
    }
    if ($sec.TestSigning -eq 'ON') { Set-PCCKvFlag 'BootSecurity' 'TestSigning' 'High' 'Suspicious when ON. When on, Windows loads drivers that are not signed, which is how many kernel cheats get in. Normal PCs have it off.' }
    if ($sec.NoIntegrityChecks -eq 'ON') { Set-PCCKvFlag 'BootSecurity' 'NoIntegrityChecks' 'High' 'Suspicious when ON. When on, Windows skips driver signature checks, so unsigned cheat drivers can load. Normal PCs have it off.' }
    if ($sec.KernelDebug -eq 'ON') { Set-PCCKvFlag 'BootSecurity' 'KernelDebug' 'Medium' 'Suspicious when ON. Kernel debugging lets someone patch Windows while it runs. Normal PCs have it off.' }
    if ($sec.SecureBoot -eq 'OFF') {
        $why = 'Suspicious when OFF. When on, Secure Boot stops anything unsigned from loading before Windows, which blocks boot-level (EFI) cheats. FACEIT and Vanguard require it on.'
        Set-PCCKvFlag 'BootSecurity' 'SecureBoot' 'Medium' $why
        Add-PCCFinding 'Medium' 'Boot security' 'Secure Boot is off' 'Confirm-SecureBootUEFI = False' $why
    }
    if ($sec.MemoryIntegrity -eq 'off') { Set-PCCKvFlag 'BootSecurity' 'MemoryIntegrity' 'Low' 'Mildly suspicious when OFF. When on, Memory Integrity stops most kernel cheats from loading, so cheaters turn it off.' }
    if ($sec.BamService -eq 'DISABLED') { Set-PCCKvFlag 'BootSecurity' 'BamService' 'High' 'Suspicious when DISABLED. When running, BAM records which programs ran; turning it off hides that.' }
    if ($sec.Prefetch -eq 'DISABLED') { Set-PCCKvFlag 'BootSecurity' 'Prefetch' 'Medium' 'Suspicious when DISABLED. When on, Prefetch records which programs ran; turning it off hides that.' }
    if ($sec.SysMain -eq 'disabled') { Set-PCCKvFlag 'BootSecurity' 'SysMain' 'Low' 'Stops Prefetch from updating. Debloat tools do this too.' }
    if ($sec.UsnJournal -eq 'NOT ACTIVE') { Set-PCCKvFlag 'BootSecurity' 'UsnJournal' 'Medium' 'Suspicious when OFF. When on, the journal records every file created and deleted; turning it off hides that.' }
    $script:Data.BootSecurity = $sec
}

function Get-PCCDefender {
    $def = [ordered]@{}
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        $def.RealTimeProtection = $st.RealTimeProtectionEnabled
        $def.TamperProtection = $st.IsTamperProtected
        $def.AntivirusEnabled = $st.AntivirusEnabled
    } catch { $def.Status = 'Defender not available' }

    try {
        $others = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
            Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' } | ForEach-Object { $_.displayName })
        $def.OtherAntivirus = ($others -join ', ')
    } catch { $others = @() }

    if ($def.Contains('RealTimeProtection') -and -not $def.RealTimeProtection -and $others.Count -eq 0) {
        Add-PCCFinding 'Medium' 'Defender' 'Real-time protection is off with no other antivirus' 'Get-MpComputerStatus' `
            'Cheat loaders usually ask you to turn Defender off because it detects them.'
    }

    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $excl = @()
        foreach ($p in @($pref.ExclusionPath)) { if ($p) { $excl += [pscustomobject]@{ Type = 'Path'; Value = $p } } }
        foreach ($p in @($pref.ExclusionProcess)) { if ($p) { $excl += [pscustomobject]@{ Type = 'Process'; Value = $p } } }
        foreach ($p in @($pref.ExclusionExtension)) { if ($p) { $excl += [pscustomobject]@{ Type = 'Extension'; Value = $p } } }
        $excl = @($excl | Where-Object { $_.Value -notmatch '^N/A' })
        $script:Data.DefenderExclusions = $excl
        foreach ($x in $excl) {
            $broad = ($x.Type -eq 'Extension' -and $x.Value -match '(?i)^\.?(exe|dll|sys)$') -or
                     ($x.Type -eq 'Path' -and ($x.Value -match '(?i)^[a-z]:\\?$' -or $x.Value -match '(?i)\\(desktop|downloads|temp|appdata)(\\|$)' -or $x.Value -match '(?i)^[a-z]:\\users\\[^\\]+\\?$'))
            $hit = Get-PCCKeywordHit (Get-PCCMatchText $x.Value)
            if ($hit) {
                Add-PCCFinding 'High' 'Defender' "Defender exclusion matches '$($hit.Match)'" "$($x.Type): $($x.Value)" 'Cheat loaders tell you to exclude their folder so Defender stops deleting them.'
            } elseif ($broad) {
                Add-PCCFinding 'High' 'Defender' 'Very broad Defender exclusion' "$($x.Type): $($x.Value)" 'Excluding a whole drive, a download folder or every .exe hides anything placed there.'
            } else {
                Add-PCCFinding 'Low' 'Defender' 'Defender exclusion set' "$($x.Type): $($x.Value)" 'Often legit (game folders, dev tools). Ask what it is for.'
            }
        }
    } catch { }

    $log = 'Microsoft-Windows-Windows Defender/Operational'
    $det = New-Object System.Collections.Generic.List[object]
    foreach ($ev in Get-PCCRecentEvents $log @(1116, 1117) 100) {
        $name = ''; $path = ''
        if ($ev.Message -match '(?m)^\s*Name:\s*(.+)$') { $name = $Matches[1].Trim() }
        if ($ev.Message -match '(?m)^\s*Path:\s*(.+)$') { $path = $Matches[1].Trim() }
        $det.Add([pscustomobject]@{ When = $ev.TimeCreated; Event = $ev.Id; Threat = $name; Path = $path })
        $sev = if ($name -match '(?i)hacktool|gamehack|cheat|keygen|injector') { 'High' } else { 'Medium' }
        Add-PCCFinding $sev 'Defender' "Defender detected: $name" $path 'Defender flagged this file. Hack tools and cheat loaders show up as HackTool/GameHack.' $ev.TimeCreated
    }
    $script:Data.DefenderDetections = $det.ToArray()

    foreach ($ev in Get-PCCRecentEvents $log @(5001) 10) {
        Add-PCCFinding 'Medium' 'Defender' 'Real-time protection was turned off' 'Defender event 5001' '' $ev.TimeCreated
    }
    foreach ($ev in Get-PCCRecentEvents $log @(5007) 200) {
        if ($ev.Message -match '(?m)New value:\s*(.*Exclusions.*)$') {
            Add-PCCFinding 'Medium' 'Defender' 'A Defender exclusion was added or changed' $Matches[1].Trim() '' $ev.TimeCreated
        }
    }
    $script:Data.Defender = $def
}

function Get-PCCEventLogTampering {
    foreach ($ev in Get-PCCRecentEvents 'System' @(104) 20) {
        $logName = ''
        if ($ev.Message -match '(?i)the (.+?) log file was cleared') { $logName = $Matches[1] }
        Add-PCCFinding 'High' 'Trace tampering' 'A Windows event log was cleared' "System event 104 $logName".Trim() `
            'Clearing logs removes evidence of what ran and what was plugged in.' $ev.TimeCreated
    }
    if ($script:IsAdmin) {
        foreach ($ev in Get-PCCRecentEvents 'Security' @(1102) 20) {
            Add-PCCFinding 'High' 'Trace tampering' 'The Security event log was cleared' 'Security event 1102' '' $ev.TimeCreated
        }
    }
}

function Set-PCCRowFlag {
    param($Row, [string]$Severity, [string]$Reason)
    if (-not $Row.Flag -or $script:SevRank[$Severity] -lt $script:SevRank[$Row.Flag]) { $Row.Flag = $Severity }
    if ($Reason -and $Row.Reason -notlike "*$Reason*") { $Row.Reason = (@($Row.Reason, $Reason) | Where-Object { $_ }) -join ' ' }
}

function Set-PCCKvFlag {
    param([string]$Section, [string]$Key, [string]$Severity, [string]$Why)
    if (-not $script:Data.KvFlags) { $script:Data.KvFlags = @{} }
    if (-not $script:Data.KvFlags[$Section]) { $script:Data.KvFlags[$Section] = @{} }
    $script:Data.KvFlags[$Section][$Key] = [pscustomobject]@{ Severity = $Severity; Why = $Why }
}

function Sort-PCCFlagged {
    param($Rows, $By = 'Name')
    return @($Rows | Sort-Object @{ E = { if ($_.Flag) { $script:SevRank[$_.Flag] } else { 9 } } }, $By)
}

function Get-PCCHardware {
    $pnp = @(Get-CimInstance Win32_PnPEntity)
    $classNames = @{
        '01' = 'storage'; '02' = 'network'; '03' = 'display'; '04' = 'multimedia'; '05' = 'memory'; '06' = 'bridge'
        '07' = 'communication'; '08' = 'system'; '0C' = 'serial bus'; '0D' = 'wireless'; '11' = 'signal processing'
        '12' = 'accelerator'; '10' = 'encryption'; 'FF' = 'unassigned'
    }

    # ---- PCIe ----
    $pciDevs = @($pnp | Where-Object { $_.PNPDeviceID -like 'PCI\*' })
    $props = @{}
    if ($pciDevs.Count) {
        $ids = @($pciDevs | ForEach-Object { $_.PNPDeviceID })
        foreach ($p in Get-PnpDeviceProperty -InstanceId $ids -KeyName 'DEVPKEY_Device_Children', 'DEVPKEY_PciDevice_CurrentLinkSpeed', 'DEVPKEY_PciDevice_CurrentLinkWidth' -ErrorAction SilentlyContinue) {
            $props["$($p.InstanceId.ToUpperInvariant())|$($p.KeyName)"] = $p.Data
        }
    }
    $netIds = @{}
    foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)) {
        if ($a.PnPDeviceID) { $netIds[$a.PnPDeviceID.ToUpperInvariant()] = $true }
    }

    $pci = New-Object System.Collections.Generic.List[object]
    foreach ($d in $pciDevs) {
        $id = [string]$d.PNPDeviceID
        $uid = $id.ToUpperInvariant()
        $ven = ''; $sub = ''; $cc = ''
        if ($id -match 'VEN_([0-9A-F]{4})') { $ven = $Matches[1] }
        if ($id -match 'SUBSYS_([0-9A-F]{8})') { $sub = $Matches[1] }
        foreach ($c in @($d.CompatibleID)) { if ($c -match '^PCI\\CC_([0-9A-F]{6})$') { $cc = $Matches[1]; break } }
        $base = if ($cc) { $cc.Substring(0, 2) } else { '' }
        $speed = $props["$uid|DEVPKEY_PciDevice_CurrentLinkSpeed"]
        $width = $props["$uid|DEVPKEY_PciDevice_CurrentLinkWidth"]
        $link = if ($speed -and $width) { "Gen$speed x$width" } else { '' }
        $children = @($props["$uid|DEVPKEY_Device_Children"] | Where-Object { $_ })
        $problem = [int]$d.ConfigManagerErrorCode
        $className = if ($classNames.ContainsKey($base)) { "$($classNames[$base]) ($cc)" } else { $cc }
        $row = [pscustomobject]@{ Name = $d.Name; Class = $className; Link = $link; Driver = $d.Service; Flag = ''; Reason = ''; ID = $id }
        $ev = "$($d.Name) [$id]"

        if ($ven -eq '10EE') {
            Set-PCCRowFlag $row 'Critical' 'Xilinx FPGA, the chip nearly every DMA cheat card is built on.'
            Add-PCCFinding 'Critical' 'Hardware' 'Xilinx FPGA on the PCIe bus' $ev `
                'Nearly every DMA cheat card is a Xilinx Artix-7 FPGA board. Legit Xilinx cards in a gaming PC are very rare.'
        } elseif ($ven -in '1172', '1204', '1D0F') {
            Set-PCCRowFlag $row 'High' 'FPGA vendor device. FPGA boards can be used as DMA cards.'
            Add-PCCFinding 'High' 'Hardware' 'FPGA vendor device on the PCIe bus' $ev 'FPGA boards can be used as DMA cheat cards.'
        }
        $hit = Get-PCCKeywordHit $d.Name
        if ($hit) {
            Set-PCCRowFlag $row 'Critical' $hit.Label
            Add-PCCFinding 'Critical' 'Hardware' "PCIe device name matches '$($hit.Match)'" $ev $hit.Label
        }
        if ($problem -ne 0) {
            Set-PCCRowFlag $row 'Low' "Windows cannot run this device (code $problem)."
            Add-PCCFinding 'Low' 'Hardware' 'PCIe device with no working driver' "$ev code $problem" `
                'DMA cards with borrowed IDs often show up as a device Windows cannot drive. Missing chipset drivers cause this too.'
        } else {
            # A device that claims a job but does not do it is the usual sign of a
            # DMA card wearing another device's identity.
            if ($base -eq '02' -and -not $netIds.ContainsKey($uid)) {
                Set-PCCRowFlag $row 'Medium' 'Claims to be a network controller, but Windows has no working network adapter for it.'
                Add-PCCFinding 'Medium' 'Hardware' 'Network controller that is not a working network adapter' $ev `
                    'DMA cards are most often disguised as a network card. A real one shows up as a network adapter; this one does not.'
            }
            if ($cc -eq '010802' -and $children.Count -eq 0) {
                Set-PCCRowFlag $row 'Medium' 'NVMe controller with no drive behind it.'
                Add-PCCFinding 'Medium' 'Hardware' 'NVMe controller with no drive' $ev 'A real NVMe controller always has a drive. DMA cards are sometimes disguised as one.'
            }
        }
        if ($sub -eq '00000000' -and $base -in '01', '02', '04', '0D', 'FF') {
            Set-PCCRowFlag $row 'Low' 'Blank subsystem ID, unusual for a real add-in card.'
        }
        $pci.Add($row)
    }
    $script:Data.Pci = Sort-PCCFlagged $pci

    # ---- USB ----
    $usbDevs = @($pnp | Where-Object { $_.PNPDeviceID -match '^USB\\VID_' })
    $mouseIds = @($pnp | Where-Object { $_.PNPClass -eq 'Mouse' -and $_.Status -eq 'OK' } | ForEach-Object { $_.PNPDeviceID })
    $containers = @{}
    $allIds = @(@($usbDevs | ForEach-Object { $_.PNPDeviceID }) + $mouseIds)
    if ($allIds.Count) {
        foreach ($p in Get-PnpDeviceProperty -InstanceId $allIds -KeyName 'DEVPKEY_Device_ContainerId' -ErrorAction SilentlyContinue) {
            $containers[$p.InstanceId.ToUpperInvariant()] = [string]$p.Data
        }
    }
    $machine = '{00000000-0000-0000-ffff-ffffffffffff}'
    $mouseContainers = @{}
    foreach ($m in $mouseIds) {
        $c = $containers[$m.ToUpperInvariant()]
        if ($c -and $c -ne $machine) { $mouseContainers[$c] = $m }
    }

    $usb = New-Object System.Collections.Generic.List[object]
    foreach ($d in $usbDevs) {
        $id = [string]$d.PNPDeviceID
        $vid = ''; $pidv = ''
        if ($id -match 'VID_([0-9A-F]{4})') { $vid = $Matches[1] }
        if ($id -match 'PID_([0-9A-F]{4})') { $pidv = $Matches[1] }
        $row = [pscustomobject]@{ Name = $d.Name; VID = $vid; PID = $pidv; Flag = ''; Reason = ''; ID = $id }
        $ev = "$($d.Name) [$id]"
        $boxChip = $false
        $hit = Get-PCCKeywordHit $d.Name
        if ($hit) {
            Set-PCCRowFlag $row 'Critical' $hit.Label
            Add-PCCFinding 'Critical' 'Hardware' "USB device name matches '$($hit.Match)'" $ev $hit.Label
        }
        if ($vid -eq '0403' -and $pidv -eq '601F') {
            Set-PCCRowFlag $row 'High' 'FTDI FT601, the USB 3.0 data link on most DMA cards.'
            Add-PCCFinding 'High' 'Hardware' 'FTDI FT601 USB 3.0 bridge connected' $ev 'The FT601 is the USB data link on most DMA cheat cards.'
        } elseif ($vid -eq '1A86' -and $pidv -eq '55D3') {
            $boxChip = $true
            Set-PCCRowFlag $row 'Medium' 'Same ID as the MAKCU control port (WCH CH343 serial chip, 1A86:55D3).'
            Add-PCCFinding 'Medium' 'Hardware' 'USB device with the same ID as a MAKCU control port' $ev `
                'MAKCU boxes show up as "USB-Enhanced-SERIAL CH343" with this ID. The same chip is used in some hobby boards.'
        } elseif ($script:InputBoxVids.ContainsKey($vid)) {
            $boxChip = $true
            Set-PCCRowFlag $row 'Low' "$($script:InputBoxVids[$vid])."
            Add-PCCFinding 'Low' 'Hardware' 'Microcontroller / USB-serial device connected' $ev `
                "$($script:InputBoxVids[$vid]). These chips are what KMBox, Makcu and Arduino mouse spoofers are built from. Also used by hobby boards."
        }
        $cont = $containers[$id.ToUpperInvariant()]
        if ($boxChip -and $cont -and $mouseContainers.ContainsKey($cont)) {
            Set-PCCRowFlag $row 'High' 'Same physical device as a mouse.'
            Add-PCCFinding 'High' 'Hardware' 'A mouse and a serial control port are the same physical device' "$ev + $($mouseContainers[$cont])" `
                'That is how KMBox / Makcu-style boxes work: the box pretends to be your mouse and takes aim commands over the serial port.'
        }
        $usb.Add($row)
    }
    $script:Data.Usb = Sort-PCCFlagged @($usb | Sort-Object ID -Unique)
    $script:Data.MouseCount = $mouseIds.Count

    # ---- Monitors ----
    $techNames = @{ 0 = 'VGA'; 4 = 'DVI'; 5 = 'HDMI'; 10 = 'DisplayPort'; 11 = 'DisplayPort (internal)' }
    $conn = @{}
    try {
        foreach ($c in Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams -ErrorAction Stop) {
            $t = [long]$c.VideoOutputTechnology
            $conn[$c.InstanceName] = if ($t -ge 2147483648) { 'internal' } elseif ($techNames.ContainsKey([int]$t)) { $techNames[[int]$t] } else { "type $t" }
        }
    } catch { }
    $mons = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    try {
        foreach ($m in Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop) {
            if ($m.Active -eq $false) { continue }
            $name = -join ($m.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
            $mfr = -join ($m.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
            $serial = -join ($m.SerialNumberID | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
            $row = [pscustomobject]@{ Name = $name; Maker = $mfr; Serial = $serial; Connection = $conn[$m.InstanceName]; Flag = ''; Reason = ''; ID = $m.InstanceName }
            $hit = Get-PCCKeywordHit "$name $mfr"
            if ($hit) {
                Set-PCCRowFlag $row 'Critical' 'Display reports a fuser name.'
                Add-PCCFinding 'Critical' 'Hardware' "Display device matches '$($hit.Match)'" "$name ($mfr)" `
                    'A fuser sits between the PC and the monitor to overlay ESP drawn by a second PC.'
            }
            if (-not $name.Trim()) {
                Set-PCCRowFlag $row 'Low' 'No model name. Real monitors report one; a fuser without a copied monitor identity often does not.'
                Add-PCCFinding 'Low' 'Hardware' 'Display with no model name' "$mfr [$($m.InstanceName)]" `
                    'Fusers that have not been given the real monitor''s identity (EDID) show up blank or generic.'
            }
            $key = "$mfr|$name|$serial"
            if ($seen.ContainsKey($key)) {
                Set-PCCRowFlag $row 'Low' 'Same identity as another active display (copied EDID).'
                Set-PCCRowFlag $seen[$key] 'Low' 'Same identity as another active display (copied EDID).'
                Add-PCCFinding 'Low' 'Hardware' 'Two active displays report the same identity' "$name ($mfr) serial $serial" `
                    'Fuser setups copy the monitor''s identity (EDID) onto the fuser. Two identical monitors bought together can also look like this if they report no serial.'
            } else { $seen[$key] = $row }
            $mons.Add($row)
        }
    } catch { }
    $script:Data.Monitors = Sort-PCCFlagged $mons
}

function Get-PCCDrivers {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($d in Get-CimInstance Win32_SystemDriver) {
        $path = [string]$d.PathName
        $path = $path.Trim('"') -replace '^\\\?\?\\', ''
        $path = $path -replace '(?i)^\\SystemRoot\\', ($env:SystemRoot + '\')
        if ($path -match '(?i)^system32\\') { $path = Join-Path $env:SystemRoot $path }
        $file = [IO.Path]::GetFileName($path).ToLowerInvariant()
        $running = $d.State -eq 'Running'
        $row = [pscustomobject]@{ Name = $d.Name; DisplayName = $d.DisplayName; State = $d.State; Signer = ''; Signature = ''; Flag = ''; Reason = ''; Path = $path }
        $ev = "$($d.Name) -> $path"

        $hit = Get-PCCKeywordHit ("$($d.Name) $($d.DisplayName) " + (Get-PCCMatchText $path))
        if ($hit) {
            Set-PCCRowFlag $row $hit.Severity $hit.Label
            Add-PCCFinding $hit.Severity 'Drivers' "Kernel driver name matches '$($hit.Match)'" $ev "$($hit.Label). State: $($d.State)."
        }
        if (Test-PCCUserPath $path) {
            $sev = if ($running) { 'High' } else { 'Medium' }
            Set-PCCRowFlag $row $sev 'Registered from a user folder.'
            Add-PCCFinding $sev 'Drivers' 'Kernel driver registered from a user folder' $ev "Real drivers load from Windows\System32\drivers. State: $($d.State)."
        }
        if ($script:VulnDrivers.ContainsKey($file) -and ($running -or (Test-PCCUserPath $path))) {
            $vd = $script:VulnDrivers[$file]
            Set-PCCRowFlag $row $vd[0] $vd[1]
            Add-PCCFinding $vd[0] 'Drivers' "Known abusable driver loaded: $file" $ev $vd[1]
        }
        if ($d.Name -in 'mouse', 'keyboard' -and $file -in 'mouse.sys', 'keyboard.sys') {
            Set-PCCRowFlag $row 'Medium' 'Interception input driver: lets programs inject mouse/keyboard input.'
        }
        if ($running) {
            $sig = Get-PCCSigner $path
            $row.Signer = $sig.Signer
            $row.Signature = $sig.Status
            if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'Unreadable' -and (Test-Path -LiteralPath $path)) {
                Set-PCCRowFlag $row 'Medium' "Not validly signed ($($sig.Status))."
                Add-PCCFinding 'Medium' 'Drivers' 'Running kernel driver is not validly signed' $ev "Signature status: $($sig.Status)."
            }
        }
        if ($row.Flag -or ($running -and $row.Signer -notmatch '^Microsoft')) { $rows.Add($row) }
    }
    $script:Data.Drivers = Sort-PCCFlagged $rows
}

function Get-PCCRecycleBin {
    $items = New-Object System.Collections.Generic.List[object]
    $shell = New-Object -ComObject Shell.Application
    $bin = $shell.Namespace(0xA)
    foreach ($i in $bin.Items()) {
        $from = ''; $deleted = $null
        try { $from = [string]$i.ExtendedProperty('System.Recycle.DeletedFrom') } catch { }
        try { $deleted = [datetime]$i.ExtendedProperty('System.Recycle.DateDeleted') } catch { }
        $full = if ($from) { Join-Path $from $i.Name } else { $i.Name }
        $row = [pscustomobject]@{ Deleted = $deleted; Name = $i.Name; From = $from; Flag = '' }
        if ($i.Name -match '(?i)\.tlscan$') {
            $row.Flag = 'Critical'
            Add-PCCFinding 'Critical' 'Recycle Bin' 'Deleted TeleScan (.tlscan) file' $full 'Used to build DMA cheat card firmware.' $deleted
        } else {
            $hit = Get-PCCKeywordHit (Get-PCCMatchText $full)
            if ($hit) {
                $row.Flag = $hit.Severity
                Add-PCCFinding $hit.Severity 'Recycle Bin' "Deleted file matches '$($hit.Match)'" $full $hit.Label $deleted
            }
        }
        $items.Add($row)
    }
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    $script:Data.RecycleBin = @($items | Sort-Object @{ E = { if ($_.Flag) { $script:SevRank[$_.Flag] } else { 9 } } }, @{ E = 'Deleted'; Descending = $true })
}

# AI aimbots and colorbots: screen capture + object detection + input injection.
function Get-PCCInputAndAimTools {
    $hklm = [Microsoft.Win32.Registry]::LocalMachine
    $info = [ordered]@{}

    $mouseFilters = @(Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}' 'UpperFilters')
    $kbdFilters = @(Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}' 'UpperFilters')
    $info.MouseDriverFilters = ($mouseFilters | Where-Object { $_ }) -join ', '
    $info.KeyboardDriverFilters = ($kbdFilters | Where-Object { $_ }) -join ', '
    if ($mouseFilters -contains 'mouse' -or $kbdFilters -contains 'keyboard') {
        $info.InterceptionDriver = 'INSTALLED'
        $why = 'Lets programs inject mouse and keyboard input at driver level. Used by AI aimbots, colorbots and macro tools (and some remapping tools).'
        Set-PCCKvFlag 'InputTools' 'InterceptionDriver' 'Medium' $why
        Add-PCCFinding 'Medium' 'Input injection' 'Interception input driver installed' "mouse filters: $($info.MouseDriverFilters); keyboard filters: $($info.KeyboardDriverFilters)" $why
    } else { $info.InterceptionDriver = 'not installed' }

    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $acRx = '(?i)battleye|easyanticheat|eac-cdn|vanguard|riotgames|riotcdn|faceit|esea|ubisoft|ubi\.com|uplay|activision|battle\.net|blizzard|epicgames|xigncode|nprotect|gameguard|ricochet|steampowered|valvesoftware|hoyoverse|mihoyo'
    $blocked = @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue | Where-Object {
        $_ -notmatch '^\s*#' -and $_ -match '^\s*(0\.0\.0\.0|127\.\d+\.\d+\.\d+|::1?)\s+(\S+)' -and $Matches[2] -match $acRx
    })
    $info.HostsFileGameBlocks = if ($blocked.Count) { "$($blocked.Count) entries" } else { 'none' }
    if ($blocked.Count) {
        $why = 'Blocking anti-cheat or game servers stops anti-cheat updates and reports, or lets cracked games run.'
        Set-PCCKvFlag 'InputTools' 'HostsFileGameBlocks' 'Medium' $why
        Add-PCCFinding 'Medium' 'Network tampering' 'Hosts file blocks anti-cheat or game servers' ((($blocked | Select-Object -First 3) | ForEach-Object { $_.Trim() }) -join ' | ') $why
    }
    $script:Data.InputTools = $info

    $capRx = '^(bettercam|dxcam|d3dshot|mss|dxshot|windows_capture|zcam)$'
    $infRx = '^(ultralytics|onnxruntime|onnxruntime_gpu|onnxruntime_directml|tensorrt|openvino|supervision|yolov5|torch)$'
    $inpRx = '^(interception_python|interception|pydirectinput|pydirectinput_rgx|pynput|pyserial|makcu|kmnet|kmboxnet|pyarduino|hidapi|hid|pyautogui|mouse|keyboard)$'
    $boxRx = '^(makcu|kmnet|kmboxnet|kmbox)$'

    $sites = New-Object System.Collections.Generic.List[string]
    foreach ($pattern in @(
        "$env:LOCALAPPDATA\Programs\Python\Python*\Lib\site-packages"
        "$env:APPDATA\Python\Python*\site-packages"
        "$env:SystemDrive\Python*\Lib\site-packages"
        "$env:ProgramFiles\Python*\Lib\site-packages"
        "$env:USERPROFILE\anaconda3\Lib\site-packages"
        "$env:USERPROFILE\miniconda3\Lib\site-packages"
        "$env:USERPROFILE\anaconda3\envs\*\Lib\site-packages"
        "$env:USERPROFILE\miniconda3\envs\*\Lib\site-packages"
        "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.*\LocalCache\local-packages\Python*\site-packages"
    )) {
        foreach ($d in @(Get-Item -Path $pattern -ErrorAction SilentlyContinue)) { $sites.Add($d.FullName) }
    }
    foreach ($r in @(
        @{ P = [Environment]::GetFolderPath('Desktop'); D = 3 }
        @{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 3 }
        @{ P = [Environment]::GetFolderPath('MyDocuments'); D = 3 }
        @{ P = $env:USERPROFILE; D = 1 }
    )) {
        if (-not $r.P -or -not (Test-Path -LiteralPath $r.P)) { continue }
        foreach ($cfg in @(Get-ChildItem -LiteralPath $r.P -Filter 'pyvenv.cfg' -File -Recurse -Depth $r.D -ErrorAction SilentlyContinue)) {
            $sp = Join-Path $cfg.DirectoryName 'Lib\site-packages'
            if (Test-Path -LiteralPath $sp) { $sites.Add($sp) }
        }
    }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($sp in @($sites | Select-Object -Unique)) {
        $pkgs = @(Get-ChildItem -LiteralPath $sp -Directory -Filter '*.dist-info' -ErrorAction SilentlyContinue |
            ForEach-Object { ($_.Name -replace '-[^-]+\.dist-info$', '').ToLowerInvariant() -replace '-', '_' })
        $cap = @($pkgs | Where-Object { $_ -match $capRx })
        $inf = @($pkgs | Where-Object { $_ -match $infRx })
        $inp = @($pkgs | Where-Object { $_ -match $inpRx })
        $box = @($pkgs | Where-Object { $_ -match $boxRx })
        $row = [pscustomobject]@{ Environment = $sp; Capture = $cap -join ', '; Detection = $inf -join ', '; Input = $inp -join ', '; Flag = ''; Reason = '' }
        if ($box.Count) {
            Set-PCCRowFlag $row 'High' "Library for driving a KMBox / MAKCU ($($box -join ', '))."
            Add-PCCFinding 'High' 'AI aimbot / input box' 'Python library for controlling a KMBox / MAKCU is installed' "$sp : $($box -join ', ')" `
                'These libraries exist to send mouse movement to a cheat input box.'
        }
        if ($cap.Count -and $inf.Count -and $inp.Count) {
            Set-PCCRowFlag $row 'High' 'Screen capture + object detection + input injection: the AI aimbot recipe.'
            Add-PCCFinding 'High' 'AI aimbot / input box' 'AI aimbot toolchain installed in one Python environment' "$sp : capture $($cap -join ', '); detection $($inf -join ', '); input $($inp -join ', ')" `
                'Screen capture, object detection and mouse input in one environment is the recipe for an AI aimbot or colorbot. Each part alone is common.'
        } elseif ($cap.Count -and $inf.Count) {
            Set-PCCRowFlag $row 'Medium' 'Screen capture + object detection together.'
            Add-PCCFinding 'Medium' 'AI aimbot / input box' 'Screen capture and object detection libraries installed together' "$sp : capture $($cap -join ', '); detection $($inf -join ', ')" `
                'Half of an AI aimbot. Also used for legit computer-vision projects.'
        }
        if ($cap.Count -or $inf.Count -or $inp.Count) { $rows.Add($row) }
    }
    $script:Data.PythonTools = Sort-PCCFlagged $rows 'Environment'

    # Detection models. YOLO saves its trained weights as best.pt; TensorRT
    # .engine files are built for real-time inference.
    $models = New-Object System.Collections.Generic.List[object]
    $gameRx = '(?i)aim|yolo|(?<![a-z])best\.|r6|siege|valorant|cs2|csgo|fortnite|apex|warzone|overwatch|enemy|(?<![a-z])head|player'
    foreach ($r in @(
        @{ P = [Environment]::GetFolderPath('Desktop'); D = 4 }
        @{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 4 }
        @{ P = [Environment]::GetFolderPath('MyDocuments'); D = 4 }
    )) {
        if (-not $r.P -or -not (Test-Path -LiteralPath $r.P)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $r.P -File -Recurse -Depth $r.D -Force -ErrorAction SilentlyContinue) {
            if ($f.Extension -notin '.engine', '.onnx', '.pt', '.trt' -or $f.FullName -match '\\(site-packages|node_modules)\\') { continue }
            $row = [pscustomobject]@{ Modified = $f.LastWriteTime; Path = $f.FullName; SizeMB = [math]::Round($f.Length / 1MB, 1); Flag = '' }
            if ($f.Name -match $gameRx -or $f.DirectoryName -match $gameRx) {
                $row.Flag = 'Medium'
                Add-PCCFinding 'Medium' 'AI aimbot / input box' 'Object-detection model file that looks game-related' $f.FullName `
                    'AI aimbots run a YOLO-style model (often named best.pt, or a .engine / .onnx export) trained to find players.' $f.LastWriteTime
            } elseif ($f.Extension -in '.engine', '.trt') {
                $row.Flag = 'Low'
            }
            $models.Add($row)
        }
    }
    $script:Data.ModelFiles = Sort-PCCFlagged $models @{ E = 'Modified'; Descending = $true }
}

# HWID spoofers change the IDs anti-cheats ban by: SMBIOS UUID, MAC address,
# disk serials, MachineGuid.
function Get-PCCHwidTraces {
    $hklm = [Microsoft.Win32.Registry]::LocalMachine
    $h = [ordered]@{}
    $uuid = [string](Get-CimInstance Win32_ComputerSystemProduct).UUID
    $h.SmbiosUUID = $uuid
    if ($uuid -match '^(0{8}-0{4}-0{4}-0{4}-0{12}|F{8}-F{4}-F{4}-F{4}-F{12})$') {
        Set-PCCKvFlag 'Hwid' 'SmbiosUUID' 'Low' 'Blank UUID. HWID spoofers blank or randomize it; some cheap boards ship like this.'
        Add-PCCFinding 'Low' 'HWID spoofing' 'Blank SMBIOS UUID' $uuid 'HWID spoofers blank or randomize it. Some cheap boards ship like this.'
    }
    $bb = Get-CimInstance Win32_BaseBoard
    $h.BoardSerial = [string]$bb.SerialNumber
    $h.MachineGuid = [string](Get-PCCRegValue $hklm 'SOFTWARE\Microsoft\Cryptography' 'MachineGuid')
    $h.DiskSerials = (@(Get-CimInstance Win32_DiskDrive | ForEach-Object { "$($_.Model): $(([string]$_.SerialNumber).Trim())" }) -join '; ')

    $netClass = 'SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    $over = New-Object System.Collections.Generic.List[string]
    foreach ($sub in Get-PCCRegSubKeys $hklm $netClass) {
        if ($sub -notmatch '^\d{4}$') { continue }
        $na = Get-PCCRegValue $hklm "$netClass\$sub" 'NetworkAddress'
        if ($na) { $over.Add("$(Get-PCCRegValue $hklm "$netClass\$sub" 'DriverDesc') = $na") }
    }
    $h.MacOverrides = if ($over.Count) { $over -join '; ' } else { 'none' }
    if ($over.Count) {
        $why = 'HWID spoofers change the MAC so a banned PC looks new. Some people also set it for network reasons.'
        Set-PCCKvFlag 'Hwid' 'MacOverrides' 'Medium' $why
        Add-PCCFinding 'Medium' 'HWID spoofing' 'Network adapter MAC address is manually overridden' ($over -join '; ') $why
    }
    $script:Data.Hwid = $h
}

function Get-PCCAccounts {
    $acc = New-Object System.Collections.Generic.List[object]

    $docDirs = @([Environment]::GetFolderPath('MyDocuments'), (Join-Path $env:USERPROFILE 'Documents'))
    $oneDrive = Get-PCCRegValue ([Microsoft.Win32.Registry]::CurrentUser) 'Software\Microsoft\OneDrive' 'UserFolder'
    if ($oneDrive) { $docDirs += (Join-Path $oneDrive 'Documents') }
    $ids = @{}
    foreach ($dd in $docDirs | Select-Object -Unique) {
        $siege = Join-Path $dd 'My Games\Rainbow Six - Siege'
        foreach ($d in Get-ChildItem -LiteralPath $siege -Directory -ErrorAction SilentlyContinue) {
            if ($d.Name -match '^[0-9a-fA-F-]{36}$' -and -not $ids.ContainsKey($d.Name)) {
                $ids[$d.Name] = $true
                $acc.Add([pscustomobject]@{ Game = 'Rainbow Six Siege'; Account = $d.Name; Detail = "last used $($d.LastWriteTime.ToString('yyyy-MM-dd'))"; Link = "https://stats.cc/siege/$($d.Name)" })
            }
        }
    }

    $steam = Get-PCCRegValue ([Microsoft.Win32.Registry]::CurrentUser) 'Software\Valve\Steam' 'SteamPath'
    if ($steam) {
        $vdf = Join-Path ($steam -replace '/', '\') 'config\loginusers.vdf'
        if (Test-Path -LiteralPath $vdf) {
            $txt = Get-Content -LiteralPath $vdf -Raw -ErrorAction SilentlyContinue
            foreach ($m in [regex]::Matches($txt, '"(7656\d{13})"\s*\{([^}]*)\}')) {
                $body = $m.Groups[2].Value
                $an = ''; $pn = ''
                if ($body -match '"AccountName"\s+"([^"]*)"') { $an = $Matches[1] }
                if ($body -match '"PersonaName"\s+"([^"]*)"') { $pn = $Matches[1] }
                $acc.Add([pscustomobject]@{ Game = 'Steam'; Account = $pn; Detail = "login $an"; Link = "https://steamcommunity.com/profiles/$($m.Groups[1].Value)" })
            }
        }
    }
    $script:Data.Accounts = $acc.ToArray()
}

# ---------------------------------------------------------------------------
# Hardware history, DMA protection (BIOS / firmware), downloads
# ---------------------------------------------------------------------------

function Initialize-PCCFirmwareApi {
    if ('PCC.Fw' -as [type]) { return }
    Add-Type -Namespace PCC -Name Fw -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern uint EnumSystemFirmwareTables(uint FirmwareTableProviderSignature, byte[] pFirmwareTableEnumBuffer, uint BufferSize);
[DllImport("kernel32.dll")]
public static extern bool GetFirmwareType(out int FirmwareType);
[DllImport("ntdll.dll")]
public static extern int NtQuerySystemInformation(int SystemInformationClass, byte[] SystemInformation, int SystemInformationLength, out int ReturnLength);
'@
}

# Windows keeps every device it has ever seen. A DMA card or KMBox that was
# unplugged before the check is still listed, with arrival / removal dates.
function Get-PCCDeviceHistory {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($d in @(Get-PnpDevice -ErrorAction Stop)) {
        if ($d.Present) { continue }
        $id = [string]$d.InstanceId
        $isPci = $id -like 'PCI\*'
        $vid = ''; $ven = ''
        if ($id -match 'VID_([0-9A-F]{4})') { $vid = $Matches[1] }
        if ($id -match 'VEN_([0-9A-F]{4})') { $ven = $Matches[1] }
        $name = [string]$d.FriendlyName
        $hit = Get-PCCKeywordHit $name
        if (-not ($isPci -or $hit -or ($id -like 'USB\*' -and $script:InputBoxVids.ContainsKey($vid)))) { continue }

        $props = @{}
        foreach ($p in Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_LastRemovalDate' -ErrorAction SilentlyContinue) {
            if ($p.Data -is [datetime]) { $props[$p.KeyName] = $p.Data }
        }
        $first = $props['DEVPKEY_Device_FirstInstallDate']
        $last = $props['DEVPKEY_Device_LastArrivalDate']
        $removed = $props['DEVPKEY_Device_LastRemovalDate']
        $when = if ($removed) { $removed } elseif ($last) { $last } else { $first }
        $ev = "$name [$id]"
        $note = ''
        if ($isPci -and $ven -eq '10EE') {
            $note = 'Xilinx FPGA'
            Add-PCCFinding 'Critical' 'Hardware history' 'A Xilinx FPGA was plugged into PCIe (not connected now)' $ev `
                'Nearly every DMA cheat card is a Xilinx FPGA board. Pulling it out before a check is common.' $when
        } elseif ($isPci -and ($ven -eq '1172' -or $ven -eq '1204' -or $ven -eq '1D0F')) {
            $note = 'FPGA vendor'
            Add-PCCFinding 'High' 'Hardware history' 'An FPGA-vendor PCIe device was plugged in (not connected now)' $ev 'FPGA boards can be used as DMA cheat cards.' $when
        } elseif ($hit) {
            $note = $hit.Label
            Add-PCCFinding 'Critical' 'Hardware history' "A device matching '$($hit.Match)' was connected before" $ev $hit.Label $when
        } elseif ($vid -eq '0403' -and $id -match 'PID_601F') {
            $note = 'FT601 (DMA card data link)'
            Add-PCCFinding 'High' 'Hardware history' 'An FTDI FT601 USB 3.0 bridge was connected before' $ev 'The FT601 is the USB data link on most DMA cheat cards.' $when
        } elseif ($script:InputBoxVids.ContainsKey($vid)) {
            $note = $script:InputBoxVids[$vid]
            Add-PCCFinding 'Low' 'Hardware history' 'A microcontroller / USB-serial device was connected before' $ev `
                "$note. Used to build KMBox / Makcu / Arduino spoofers, and by hobby boards." $when
        } elseif ($isPci -and $removed -and $removed -gt $script:Cutoff) {
            $note = 'removed recently'
            Add-PCCFinding 'Low' 'Hardware history' 'A PCIe device was removed recently' $ev `
                'Normal after a hardware swap. A DMA card pulled before a check also shows up here.' $removed
        }
        $type = if ($isPci) { 'PCIe' } else { 'USB' }
        $flag = if (-not $note) { '' } elseif ($note -eq 'Xilinx FPGA' -or $hit) { 'Critical' } elseif ($note -eq 'FPGA vendor' -or $note -like 'FT601*') { 'High' } else { 'Low' }
        $rows.Add([pscustomobject]@{ Name = $name; Type = $type; FirstSeen = $first; LastConnected = $last; Removed = $removed; Flag = $flag; Reason = $note; ID = $id })
    }
    $script:Data.DeviceHistory = Sort-PCCFlagged $rows @{ E = { if ($_.LastConnected) { $_.LastConnected } else { [datetime]::MinValue } }; Descending = $true }
}

# Cross-references the BIOS / Windows settings a DMA cheat needs (IOMMU off,
# VBS off, protections relaxed) with DMA traces found by the other checks.
function Get-PCCDmaProtection {
    Initialize-PCCFirmwareApi
    $p = [ordered]@{}
    $hklm = [Microsoft.Win32.Registry]::LocalMachine

    # The BIOS only publishes an IOMMU ACPI table (Intel DMAR / AMD IVRS) when
    # VT-d / AMD-Vi is enabled, so this reads the BIOS setting directly.
    $tables = @()
    try {
        $size = [PCC.Fw]::EnumSystemFirmwareTables(0x41435049, $null, 0)
        if ($size -gt 0) {
            $buf = New-Object byte[] $size
            [void][PCC.Fw]::EnumSystemFirmwareTables(0x41435049, $buf, $size)
            for ($i = 0; $i + 4 -le $buf.Length; $i += 4) { $tables += [Text.Encoding]::ASCII.GetString($buf, $i, 4) }
        }
    } catch { }
    $dmar = $tables -contains 'DMAR'
    $ivrs = $tables -contains 'IVRS'

    $dg = $null
    try { $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop } catch { }
    $dgDma = $dg -and (@($dg.AvailableSecurityProperties) -contains 3)

    $iommu = if ($dmar -or $ivrs -or $dgDma) { 'on' } elseif ($tables.Count -gt 0) { 'OFF' } else { 'unknown' }
    $iommuName = if ($ivrs) { 'AMD-Vi (IVRS table present)' } elseif ($dmar) { 'Intel VT-d (DMAR table present)' } elseif ($dgDma) { 'reported by Windows' } else { 'BIOS publishes no IOMMU table' }
    $p.IOMMU = "$iommu - $iommuName"

    $kdma = 'unknown'
    try {
        $b = New-Object byte[] 1; $rl = 0
        if ([PCC.Fw]::NtQuerySystemInformation(202, $b, 1, [ref]$rl) -eq 0) { $kdma = if ($b[0] -ne 0) { 'on' } else { 'off (normal on most desktops)' } }
    } catch { }
    $p.KernelDmaProtection = $kdma
    $p.VirtualizationBasedSecurity = if (-not $dg) { 'unknown' } elseif ($dg.VirtualizationBasedSecurityStatus -eq 2) { 'running' } else { 'off' }
    $p.MemoryIntegrity = if (-not $dg) { 'unknown' } elseif (@($dg.SecurityServicesRunning) -contains 2) { 'running' } else { 'off' }

    $ft = 0
    try { [void][PCC.Fw]::GetFirmwareType([ref]$ft) } catch { }
    $p.BootMode = switch ($ft) { 1 { 'Legacy BIOS / CSM' } 2 { 'UEFI' } default { 'unknown' } }
    try { $p.SecureBoot = if (Confirm-SecureBootUEFI -ErrorAction Stop) { 'on' } else { 'OFF' } }
    catch { $p.SecureBoot = if ($ft -eq 1) { 'not available (legacy BIOS)' } else { 'unknown (needs admin)' } }
    try {
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $cs = Get-CimInstance Win32_ComputerSystem
        $p.CpuVirtualization = if ($cs.HypervisorPresent) { 'on (hypervisor running)' } elseif ($cpu.VirtualizationFirmwareEnabled) { 'on' } else { 'OFF in BIOS' }
    } catch { }
    try {
        $bios = Get-CimInstance Win32_BIOS
        $p.BIOS = "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion) ($($bios.ReleaseDate.ToString('yyyy-MM-dd')))"
    } catch { }
    if ($script:IsAdmin) {
        try {
            $tpm = Get-Tpm -ErrorAction Stop
            $p.TPM = if ($tpm.TpmPresent -and $tpm.TpmReady) { 'ready' } elseif ($tpm.TpmPresent) { 'present, not ready' } else { 'OFF / missing' }
        } catch { }
    }

    $policy = Get-PCCRegValue $hklm 'SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' 'DeviceEnumerationPolicy'
    $p.DmaDevicePolicy = switch ($policy) { 0 { 'block all (strict)' } 2 { 'ALLOW ALL' } default { 'default' } }
    $blocklist = Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
    $p.VulnerableDriverBlocklist = if ($blocklist -eq 0) { 'OFF' } else { 'on' }
    $vbsPolicy = Get-PCCRegValue $hklm 'SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVirtualizationBasedSecurity'
    if ($vbsPolicy -eq 0 -and $p.VirtualizationBasedSecurity -eq 'off') { $p.VbsPolicy = 'disabled in registry' }
    if ($script:IsAdmin) {
        $bcd = (& bcdedit.exe /enum '{current}' 2>$null) -join "`n"
        if ($bcd -match '(?im)^hypervisorlaunchtype\s+(\S+)') { $p.HypervisorLaunch = $Matches[1] }
        if ($bcd -match '(?im)^nx\s+(\S+)') { $p.DEP = $Matches[1] }
    }

    if ($policy -eq 2) {
        Add-PCCFinding 'Medium' 'DMA protection' 'Kernel DMA Protection policy set to allow all devices' 'DeviceEnumerationPolicy = 2' `
            'Someone changed this on purpose. It lets DMA-capable devices work even where Windows would block them.'
    }
    if ($blocklist -eq 0) {
        Add-PCCFinding 'Medium' 'DMA protection' "Microsoft's vulnerable driver blocklist is turned off" 'VulnerableDriverBlocklistEnable = 0' `
            'The blocklist stops drivers like iqvw64e.sys that cheat loaders (kdmapper) abuse. Turning it off is a common cheat setup step.'
    }
    if ($p.DEP -match '(?i)AlwaysOff') {
        Add-PCCFinding 'Medium' 'DMA protection' 'Data Execution Prevention is forced off' "bcdedit nx $($p.DEP)" 'Rare on a normal PC. Some loaders need it.'
    }
    if ($vbsPolicy -eq 0 -and $p.VirtualizationBasedSecurity -eq 'off') {
        Add-PCCFinding 'Low' 'DMA protection' 'Virtualization-based security is disabled in the registry' 'DeviceGuard EnableVirtualizationBasedSecurity = 0' `
            'It removes the protection that stops kernel cheats.'
    }

    $off = New-Object System.Collections.Generic.List[string]
    if ($iommu -eq 'OFF') { $off.Add('IOMMU / VT-d off in BIOS') }
    if ($p.VirtualizationBasedSecurity -eq 'off') { $off.Add('VBS off') }
    if ($p.MemoryIntegrity -eq 'off') { $off.Add('Memory Integrity off') }
    if ($policy -eq 2) { $off.Add('DMA device policy allow-all') }
    if ($blocklist -eq 0) { $off.Add('driver blocklist off') }
    $p.ProtectionsOff = if ($off.Count) { $off -join ', ' } else { 'none' }

    $dmaRx = '(?i)fpga|xilinx|ft601|pcileech|memprocfs|leechcore|tlscan|telescan|(?<![a-z])dma(?![a-z])'
    $signals = @($script:Findings | Where-Object {
        $_.Category -ne 'DMA protection' -and $_.Severity -ne 'Info' -and
        ("$($_.Title) $($_.Evidence)" -match $dmaRx -or ($_.Category -like 'Hardware*' -and $_.Title -match 'PCIe'))
    })
    $strong = @($signals | Where-Object { $_.Severity -in 'Critical', 'High', 'Medium' })
    $p.DmaTracesFound = $signals.Count
    $traceText = (@($signals | Select-Object -First 3 | ForEach-Object { $_.Title }) -join '; ')

    if ($iommu -eq 'OFF') {
        if ($strong.Count -gt 0) {
            Add-PCCFinding 'High' 'DMA protection' 'IOMMU is off in BIOS and DMA traces were found' "$($off -join ', '). Traces: $traceText" `
                'A DMA card can only read game memory freely when the IOMMU (Intel VT-d / AMD-Vi) is off. Together with the traces, this is the classic DMA setup.'
        } elseif ($signals.Count -gt 0) {
            Add-PCCFinding 'Medium' 'DMA protection' 'IOMMU is off in BIOS and there are minor PCIe oddities' "$($off -join ', '). Seen: $traceText" `
                'Each item alone is common. Together they are worth asking about.'
        } elseif ($off.Count -ge 3) {
            Add-PCCFinding 'Medium' 'DMA protection' 'Every DMA protection on this PC is off' ($off -join ', ') `
                'This is how DMA cheat setups are configured. Many gaming PCs ship with some of these off, so ask before assuming anything.'
        } else {
            Add-PCCFinding 'Low' 'DMA protection' 'IOMMU (Intel VT-d / AMD-Vi) is off in BIOS' $iommuName `
                'With the IOMMU off, any PCIe card can read all memory, which DMA cheats rely on. Many boards ship with it off.'
        }
    }
    if ($iommu -eq 'OFF') { Set-PCCKvFlag 'DmaProtection' 'IOMMU' 'Medium' 'Suspicious when OFF. When on, the IOMMU stops PCIe cards from reading memory they were not given, which blocks DMA cards. DMA setups need it off. FACEIT and Vanguard require it on.' }
    if ($p.VirtualizationBasedSecurity -eq 'off') { Set-PCCKvFlag 'DmaProtection' 'VirtualizationBasedSecurity' 'Low' 'Mildly suspicious when OFF. When on, VBS walls off parts of Windows that kernel cheats tamper with.' }
    if ($p.MemoryIntegrity -eq 'off') { Set-PCCKvFlag 'DmaProtection' 'MemoryIntegrity' 'Low' 'Mildly suspicious when OFF. When on, Memory Integrity stops most kernel cheats from loading, so cheaters turn it off.' }
    if ($p.SecureBoot -eq 'OFF') { Set-PCCKvFlag 'DmaProtection' 'SecureBoot' 'Medium' 'Suspicious when OFF. When on, Secure Boot stops anything unsigned from loading before Windows, which blocks boot-level (EFI) cheats. FACEIT and Vanguard require it on.' }
    if ($ft -eq 1) {
        $why = 'Legacy / CSM boot rules out Secure Boot. Unusual on a modern PC.'
        Set-PCCKvFlag 'DmaProtection' 'BootMode' 'Medium' $why
        Add-PCCFinding 'Medium' 'Boot security' 'PC boots in legacy BIOS (CSM) mode' 'GetFirmwareType = BIOS' $why
    }
    if ($p.TPM -eq 'OFF / missing') {
        $why = 'Suspicious when OFF. FACEIT and Vanguard require TPM 2.0, and its built-in hardware ID is what HWID spoofers try to hide by turning it off.'
        Set-PCCKvFlag 'DmaProtection' 'TPM' 'Low' $why
        Add-PCCFinding 'Low' 'Boot security' 'TPM is off or missing' 'Get-Tpm' $why
    }
    if ($policy -eq 2) { Set-PCCKvFlag 'DmaProtection' 'DmaDevicePolicy' 'Medium' 'Suspicious when ALLOW ALL. The default makes Windows block untrusted DMA devices; someone changed it on purpose to let them run.' }
    if ($blocklist -eq 0) { Set-PCCKvFlag 'DmaProtection' 'VulnerableDriverBlocklist' 'Medium' 'Suspicious when OFF. When on, Windows refuses the known-vulnerable drivers that cheat loaders (kdmapper) abuse.' }
    if ($p.DEP -match '(?i)AlwaysOff') { Set-PCCKvFlag 'DmaProtection' 'DEP' 'Medium' 'Suspicious when AlwaysOff. DEP stops code running from data memory; some old loaders need it off.' }
    $p.ReadingGuide = 'IOMMU, Secure Boot, TPM, VBS and Memory Integrity protect against cheats when ON, so OFF is the suspicious state. CPU virtualization is neutral either way. Kernel DMA Protection off is normal on desktops.'
    $script:Data.DmaProtection = $p
}

$script:KnownFolderGuids = @{
    '20d04fe0-3aea-1069-a2d8-08002b30309d' = ''
    '374de290-123f-4565-9164-39c4925e467b' = (Join-Path $env:USERPROFILE 'Downloads')
    '088e3905-0323-4b02-9826-5d99428e115f' = (Join-Path $env:USERPROFILE 'Downloads')
    'b4bfcc3a-db2c-424c-b029-7fe99a87c641' = [Environment]::GetFolderPath('Desktop')
    'd3162b92-9365-467a-956b-92703aca08af' = [Environment]::GetFolderPath('MyDocuments')
    'f42ee2d3-909f-4907-8871-4c22fc0bf756' = [Environment]::GetFolderPath('MyDocuments')
    '59031a47-3f72-44a7-89c5-5595fe6b30ee' = $env:USERPROFILE
    '018d5c66-4533-4307-9b53-224de2ed1fe6' = $env:OneDrive
}

function Get-PCCUtf16At {
    param([byte[]]$B, [int]$Start, [int]$End)
    $sb = New-Object System.Text.StringBuilder
    for ($i = $Start; $i + 1 -lt $End; $i += 2) {
        $c = [int]$B[$i] -bor ([int]$B[$i + 1] -shl 8)
        if ($c -eq 0) { break }
        if ($c -lt 32) { return '' }
        [void]$sb.Append([char]$c)
    }
    return $sb.ToString()
}

# Shell item ID list (how the registry stores paths) -> path text. Handles
# known-folder roots, drive letters and file/folder entries, taking the long
# name from each entry's BEEF0004 extension block.
function Convert-PCCPidl {
    param([byte[]]$B, [int]$Offset = 0)
    $parts = New-Object System.Collections.Generic.List[string]
    $pos = $Offset
    while ($pos + 2 -le $B.Length) {
        $cb = [BitConverter]::ToUInt16($B, $pos)
        if ($cb -eq 0 -or $pos + $cb -gt $B.Length) { break }
        $end = $pos + $cb
        $type = $B[$pos + 2]
        if (($type -eq 0x1F -or $type -eq 0x2E) -and $cb -ge 20) {
            $g = (New-Object Guid (, [byte[]]$B[($pos + 4)..($pos + 19)])).ToString()
            if ($script:KnownFolderGuids.ContainsKey($g)) {
                $kf = $script:KnownFolderGuids[$g]
                if ($kf) { $parts.Clear(); $parts.Add($kf) }
            }
        } elseif (($type -band 0x70) -eq 0x20) {
            $s = [Text.Encoding]::ASCII.GetString($B, $pos + 3, [Math]::Min(3, $cb - 3))
            if ($s -match '^[A-Za-z]:') { $parts.Clear(); $parts.Add($s.Substring(0, 2)) }
        } elseif (($type -band 0x70) -eq 0x30) {
            $name = ''
            for ($i = $pos + 4; $i + 8 -le $end; $i += 2) {
                if ($B[$i + 4] -eq 0x04 -and $B[$i + 5] -eq 0x00 -and $B[$i + 6] -eq 0xEF -and $B[$i + 7] -eq 0xBE) {
                    $ver = [BitConverter]::ToUInt16($B, $i + 2)
                    $off = if ($ver -ge 9) { 46 } elseif ($ver -eq 8) { 42 } elseif ($ver -eq 7) { 38 } else { 20 }
                    $name = Get-PCCUtf16At $B ($i + $off) $end
                    break
                }
            }
            if (-not $name -and $cb -gt 14) {
                $name = ([Text.Encoding]::ASCII.GetString($B, $pos + 14, [Math]::Min(64, $cb - 14)) -split "`0")[0]
            }
            if ($name) { $parts.Add($name) }
        }
        $pos = $end
    }
    if ($parts.Count -eq 0) { return '' }
    $out = $parts[0]
    for ($i = 1; $i -lt $parts.Count; $i++) { $out = $out.TrimEnd('\') + '\' + $parts[$i] }
    return $out
}

function Read-PCCSharedFile {
    param([string]$Path, [long]$Max = 200MB)
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try {
            if ($fs.Length -eq 0 -or $fs.Length -gt $Max) { return $null }
            $buf = New-Object byte[] $fs.Length
            $read = 0
            while ($read -lt $buf.Length) {
                $n = $fs.Read($buf, $read, $buf.Length - $read)
                if ($n -le 0) { break }
                $read += $n
            }
            return , $buf
        } finally { $fs.Close() }
    } catch { return $null }
}

# Downloads, present and past: browser download history (including rows left
# behind after history was cleared), the "downloaded from the internet" mark on
# files still on disk, and the registry's Open/Save dialog history.
function Get-PCCDownloads {
    $rows = New-Object System.Collections.Generic.List[object]
    $byPath = @{}
    $add = {
        param($When, [string]$File, [string]$Source, [string]$Origin)
        if (-not $File) { return }
        $key = $File.ToLowerInvariant()
        $r = $byPath[$key]
        if (-not $r) {
            $r = [pscustomobject]@{ When = $null; File = $File; Source = ''; Origin = ''; OnDisk = ''; Flag = '' }
            $byPath[$key] = $r
            $rows.Add($r)
        }
        if ($When -is [datetime] -and ($null -eq $r.When -or $When -gt $r.When)) { $r.When = $When }
        if ($Source -and -not $r.Source) { $r.Source = $Source }
        if ($r.Origin -notlike "*$Origin*") { $r.Origin = (@($r.Origin, $Origin) | Where-Object { $_ }) -join ', ' }
    }

    # Chromium browsers. Each download row stores current_path then target_path
    # (normally identical, side by side), then start_time as an 8-byte
    # big-endian WebKit timestamp, then the referrer / site / tab URLs.
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $rowRx = [regex]'([A-Za-z]:\\[^\x00-\x1f"<>|*?]{2,259}?)\1'
    $urlRx = [regex]'https?://[\x21-\x7e]{4,400}?(?=[\x00-\x1f\x7f-\xff]|$)'
    $browsers = @(
        @{ N = 'Chrome'; P = "$env:LOCALAPPDATA\Google\Chrome\User Data" }
        @{ N = 'Edge'; P = "$env:LOCALAPPDATA\Microsoft\Edge\User Data" }
        @{ N = 'Brave'; P = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" }
        @{ N = 'Vivaldi'; P = "$env:LOCALAPPDATA\Vivaldi\User Data" }
        @{ N = 'Opera'; P = "$env:APPDATA\Opera Software\Opera Stable" }
        @{ N = 'Opera GX'; P = "$env:APPDATA\Opera Software\Opera GX Stable" }
    )
    foreach ($br in $browsers) {
        if (-not (Test-Path -LiteralPath $br.P)) { continue }
        foreach ($h in @(Get-ChildItem -LiteralPath $br.P -Filter 'History' -File -Recurse -Depth 1 -ErrorAction SilentlyContinue)) {
            $bytes = Read-PCCSharedFile $h.FullName
            if (-not $bytes) { continue }
            $text = $latin1.GetString($bytes)
            foreach ($m in $rowRx.Matches($text)) {
                $end = $m.Index + $m.Length
                if ($end + 8 -gt $bytes.Length) { continue }
                $v = [long]0
                for ($i = 0; $i -lt 8; $i++) { $v = ($v -shl 8) -bor $bytes[$end + $i] }
                if ($v -lt 12900000000000000 -or $v -gt 13600000000000000) { continue }
                $t = [DateTime]::FromFileTimeUtc($v * 10).ToLocalTime()
                $path = [Text.Encoding]::UTF8.GetString($latin1.GetBytes($m.Groups[1].Value))
                $um = $urlRx.Match($text, $end, [Math]::Min(1500, $text.Length - $end))
                $url = if ($um.Success -and $um.Index - $end -lt 200) { $um.Value -replace '(?<=.)https?://.*$', '' -replace '(application|text|image|audio|video|font|binary)/[\w.+-]+.*$', '' } else { '' }
                & $add $t $path $url $br.N
            }
        }
    }

    # Firefox keeps download targets as file:/// URIs in places.sqlite.
    foreach ($pl in @(Get-ChildItem -Path "$env:APPDATA\Mozilla\Firefox\Profiles\*\places.sqlite" -File -ErrorAction SilentlyContinue)) {
        $bytes = Read-PCCSharedFile $pl.FullName
        if (-not $bytes) { continue }
        $text = $latin1.GetString($bytes)
        foreach ($m in [regex]::Matches($text, 'file:///([A-Za-z]:/[\x21-\x7e]{2,400}?)(?=[\x00-\x1f\x7f-\xff]|$)')) {
            try { $path = [Uri]::UnescapeDataString($m.Groups[1].Value) -replace '/', '\' } catch { continue }
            & $add $null $path '' 'Firefox'
        }
    }

    # Files still on disk with the "downloaded from the internet" mark.
    $checked = 0
    foreach ($r in @(
        @{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 3 }
        @{ P = [Environment]::GetFolderPath('Desktop'); D = 2 }
        @{ P = [Environment]::GetFolderPath('MyDocuments'); D = 1 }
    )) {
        if (-not $r.P -or -not (Test-Path -LiteralPath $r.P)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $r.P -File -Recurse -Depth $r.D -Force -ErrorAction SilentlyContinue) {
            $checked++
            if ($checked -gt 5000) { break }
            $z = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
            if (-not $z) { continue }
            $z = $z -join "`n"
            $src = ''
            if ($z -match '(?m)^HostUrl=(.+)$') { $src = $Matches[1].Trim() }
            elseif ($z -match '(?m)^ReferrerUrl=(.+)$') { $src = $Matches[1].Trim() }
            if ($src -eq 'about:internet') { $src = '' }
            & $add $f.CreationTime $f.FullName $src 'Downloaded-file mark'
        }
    }

    # Registry: files picked in Open / Save dialogs, per extension.
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $osBase = 'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU'
    foreach ($ext in Get-PCCRegSubKeys $hkcu $osBase) {
        foreach ($v in Get-PCCRegValues $hkcu "$osBase\$ext") {
            if ($v.Name -eq 'MRUListEx' -or $v.Value -isnot [byte[]]) { continue }
            $path = Convert-PCCPidl $v.Value
            if ($path -match '^[A-Za-z]:\\.+\\') { & $add $null $path '' 'Open/Save dialog (registry)' }
        }
    }

    foreach ($r in $rows) {
        if ($r.File -match '^[A-Za-z]:\\') { $r.OnDisk = if (Test-Path -LiteralPath $r.File) { 'yes' } else { 'DELETED' } }
        $host_ = ''
        if ($r.Source) { try { $host_ = ([Uri]$r.Source).Host } catch { } }
        if ($r.File -notmatch $script:RunnableExtRx) { continue }
        $hit = Get-PCCKeywordHit ((Get-PCCMatchText $r.File) + " $host_")
        if ($hit) {
            $r.Flag = $hit.Severity
            $from = if ($r.Source) { " (from $($r.Source))" } else { '' }
            $state = if ($r.OnDisk -eq 'DELETED') { ' File has since been deleted.' } else { '' }
            Add-PCCFinding $hit.Severity 'Downloads' "Downloaded or opened file matches '$($hit.Match)'" "$($r.File)$from" "$($hit.Label). Seen in: $($r.Origin).$state" $r.When
        }
    }
    $script:Data.Downloads = @(Sort-PCCFlagged $rows @{ E = { if ($_.When) { $_.When } else { [datetime]::MinValue } }; Descending = $true } | Select-Object -First 1500)

    # Other registry history: Run box, Explorer address bar, and which program
    # last used an Open/Save dialog in which folder.
    $hist = New-Object System.Collections.Generic.List[object]
    foreach ($v in Get-PCCRegValues $hkcu 'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU') {
        if ($v.Name -eq 'MRUList') { continue }
        $hist.Add([pscustomobject]@{ Source = 'Run box (Win+R)'; Entry = ([string]$v.Value -replace '\\1$', ''); Detail = ''; Flag = '' })
    }
    foreach ($v in Get-PCCRegValues $hkcu 'Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths') {
        $hist.Add([pscustomobject]@{ Source = 'Explorer address bar'; Entry = [string]$v.Value; Detail = ''; Flag = '' })
    }
    foreach ($v in Get-PCCRegValues $hkcu 'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU') {
        if ($v.Name -eq 'MRUListEx' -or $v.Value -isnot [byte[]]) { continue }
        $exe = Get-PCCUtf16At $v.Value 0 $v.Value.Length
        $folder = Convert-PCCPidl $v.Value (($exe.Length + 1) * 2)
        $hist.Add([pscustomobject]@{ Source = 'Open/Save dialog'; Entry = $folder; Detail = "used by $exe"; Flag = '' })
    }
    foreach ($h in $hist) {
        $text = if ($h.Entry -match '^[A-Za-z]:\\') { Get-PCCMatchText $h.Entry } else { $h.Entry }
        $hit = Get-PCCKeywordHit "$text $($h.Detail)"
        if ($hit) {
            $h.Flag = $hit.Severity
            Add-PCCFinding $hit.Severity 'Registry history' "$($h.Source) entry matches '$($hit.Match)'" "$($h.Entry) $($h.Detail)".Trim() $hit.Label
        }
    }
    $script:Data.RegistryHistory = Sort-PCCFlagged $hist 'Source'
}

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

function Send-PCCReport {
    param($Report, [string]$Name, [string]$Url)
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $ev = @{}
    foreach ($k in @($Report.Evidence.Keys)) { $ev[$k] = $Report.Evidence[$k] }
    $sum = [ordered]@{}
    foreach ($k in @($Report.Summary.Keys)) { $sum[$k] = $Report.Summary[$k] }
    $up = [ordered]@{ Summary = $sum; Findings = $Report.Findings; Evidence = $ev; SkippedChecks = $Report.SkippedChecks }
    $payload = @{ name = $Name; report = $up } | ConvertTo-Json -Depth 8 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($payload)
    $keep = 1500
    while ($bytes.Length -gt 4200000 -and $keep -ge 25) {
        foreach ($t in 'Amcache', 'Downloads', 'Prefetch', 'Timeline', 'Executables', 'RegistryHistory', 'ServiceInstalls') {
            $rows = @($ev[$t])
            if ($rows.Count -gt $keep) { $ev[$t] = @(@($rows | Where-Object { $_.Flag }) + @($rows | Where-Object { -not $_.Flag } | Select-Object -First $keep)) }
        }
        $sum.Trimmed = 'Long lists were shortened to fit the upload limit. Flagged rows were all kept.'
        $payload = @{ name = $Name; report = $up } | ConvertTo-Json -Depth 8 -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($payload)
        $keep = [int]($keep / 2)
    }
    try {
        $resp = Invoke-RestMethod -Uri $Url -Method Post -ContentType 'application/json; charset=utf-8' -Body $bytes -TimeoutSec 90 -ErrorAction Stop
    } catch {
        $msg = $_.Exception.Message
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            try { $msg = ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch { $msg = $_.ErrorDetails.Message }
        }
        throw $msg
    }
    if (-not $resp.code) { throw 'The server did not return a check code.' }
    return [string]$resp.code
}

function ConvertTo-PCCHtmlEncoded { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }

function ConvertTo-PCCTable {
    param($Rows, [string[]]$Columns, [string]$Empty = 'Nothing found.')
    $Rows = @(foreach ($r in $Rows) { $r })
    if ($Rows.Count -eq 0) { return '<p class="empty">' + (ConvertTo-PCCHtmlEncoded $Empty) + '</p>' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="tw"><table><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append('<th>' + (ConvertTo-PCCHtmlEncoded $c) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        if ($r.Flag) { [void]$sb.Append("<tr class=""row-$($r.Flag)"">") } else { [void]$sb.Append('<tr>') }
        foreach ($c in $Columns) {
            $v = $r.$c
            if ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-dd HH:mm') }
            if ($v -is [string] -and $v -match '^\d{4}-\d\d-\d\d \d\d:\d\d$') {
                [void]$sb.Append('<td class="nw">' + $v + '</td>')
            } elseif (($c -eq 'Severity' -or $c -eq 'Flag') -and $v) {
                [void]$sb.Append("<td><span class=""sev s-$v"">$v</span></td>")
            } elseif ($c -eq 'Link' -and $v) {
                $e = ConvertTo-PCCHtmlEncoded $v
                [void]$sb.Append("<td><a href=""$e"" target=""_blank"" rel=""noopener"">$e</a></td>")
            } elseif ($c -eq 'OnDisk' -and $v -eq 'DELETED') {
                [void]$sb.Append('<td class="warn">DELETED</td>')
            } else {
                [void]$sb.Append('<td>' + (ConvertTo-PCCHtmlEncoded $v) + '</td>')
            }
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    return $sb.ToString()
}

function ConvertTo-PCCKeyValue {
    param($Map, $Flags = $null)
    if (-not $Map) { return '<p class="empty">Not collected.</p>' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<dl class="kv">')
    foreach ($k in $Map.Keys) {
        $extra = ''
        if ($Flags -and $Flags[$k]) {
            $fl = $Flags[$k]
            $extra = " <span class=""sev s-$($fl.Severity)"">$($fl.Severity)</span><div class=""why"">" + (ConvertTo-PCCHtmlEncoded $fl.Why) + '</div>'
        }
        [void]$sb.Append('<dt>' + (ConvertTo-PCCHtmlEncoded $k) + '</dt><dd>' + (ConvertTo-PCCHtmlEncoded $Map[$k]) + $extra + '</dd>')
    }
    [void]$sb.Append('</dl>')
    return $sb.ToString()
}

function New-PCCHtml {
    param($Summary, $Findings)
    $verdictClass = $Summary.Verdict.ToLowerInvariant()
    $counts = ''
    foreach ($s in 'Critical', 'High', 'Medium', 'Low') {
        $counts += "<div class=""cnt""><span class=""sev s-$s"">$s</span><b>$($Summary.Counts[$s])</b></div>"
    }
    $d = $script:Data
    $kvf = if ($d.KvFlags) { $d.KvFlags } else { @{} }
    # Sections with flagged rows or settings say how many and start open.
    $section = {
        param($title, $body, $rows = $null, [string]$kv = '', [bool]$open = $false)
        $n = @($rows | Where-Object { $_.Flag }).Count
        if ($kv -and $kvf[$kv]) { $n += @($kvf[$kv].Keys).Count }
        $badge = ''
        if ($n -gt 0) { $badge = " <span class=""fl"">$n flagged</span>"; $open = $true }
        $o = if ($open) { ' open' } else { '' }
        "<details$o><summary>$(ConvertTo-PCCHtmlEncoded $title)$badge</summary>$body</details>"
    }
    $notes = ''
    if (-not $script:IsAdmin) {
        $notes += '<p class="note">Ran without administrator rights. BAM, Prefetch, boot settings, Security log and Defender exclusions were skipped, so this report is incomplete.</p>'
    }
    if ($Summary.UploadCode) {
        $notes += '<p class="muted">Uploaded to staff. Check code: <b>' + (ConvertTo-PCCHtmlEncoded $Summary.UploadCode) + '</b></p>'
    }
    $prefetchInfo = ''
    if ($d.PrefetchCount) { $prefetchInfo = "<p class=""muted"">Prefetch: $($d.PrefetchCount) files, oldest $($d.PrefetchOldest).</p>" }

    $body = @(
        (& $section "Findings ($($Findings.Count))" (ConvertTo-PCCTable $Findings @('Severity', 'Category', 'Title', 'Evidence', 'When', 'Why') 'No findings.') $null '' $true)
        (& $section "Programs run in the last $($script:Days) days ($(@($d.Timeline).Count))" ($prefetchInfo + (ConvertTo-PCCTable $d.Timeline @('LastRun', 'Program', 'Sources', 'OnDisk', 'Signer', 'Flag'))) $d.Timeline)
        (& $section "Prefetch: run counts and last 8 run times ($(@($d.Prefetch).Count))" (ConvertTo-PCCTable $d.Prefetch @('LastRun', 'Program', 'RunCount', 'EarlierRuns', 'FirstSeen', 'Flag', 'Reason')) $d.Prefetch)
        (& $section "Amcache: programs Windows recorded, with SHA1 ($(@($d.Amcache).Count))" (ConvertTo-PCCTable $d.Amcache @('FirstSeen', 'Path', 'Publisher', 'SHA1', 'OnDisk', 'Flag', 'Reason')) $d.Amcache)
        (& $section "Executables in user folders: protection, signer, SHA1 ($(@($d.Executables).Count))" (ConvertTo-PCCTable $d.Executables @('LastRun', 'Path', 'Protection', 'Entropy', 'Signer', 'SHA1', 'Flag', 'Reason')) $d.Executables)
        (& $section "Driver and service installs, last 180 days ($(@($d.ServiceInstalls).Count))" (ConvertTo-PCCTable $d.ServiceInstalls @('When', 'Name', 'Type', 'Installs', 'StillInstalled', 'Flag', 'Reason', 'Path')) $d.ServiceInstalls)
        (& $section 'Flagged files on disk' (ConvertTo-PCCTable $d.Files @('Modified', 'Path', 'SizeKB')))
        (& $section "Recycle Bin ($(@($d.RecycleBin).Count))" (ConvertTo-PCCTable $d.RecycleBin @('Deleted', 'Name', 'From', 'Flag') 'Empty.') $d.RecycleBin)
        (& $section "Downloads and opened files ($(@($d.Downloads).Count))" (ConvertTo-PCCTable $d.Downloads @('When', 'File', 'Source', 'Origin', 'OnDisk', 'Flag')) $d.Downloads)
        (& $section "Registry history: Run box, Explorer paths, dialogs ($(@($d.RegistryHistory).Count))" (ConvertTo-PCCTable $d.RegistryHistory @('Source', 'Entry', 'Detail', 'Flag')) $d.RegistryHistory)
        (& $section 'DMA protection (BIOS / firmware)' (ConvertTo-PCCKeyValue $d.DmaProtection $kvf['DmaProtection']) $null 'DmaProtection')
        (& $section "Hardware connected before, unplugged now ($(@($d.DeviceHistory).Count))" (ConvertTo-PCCTable $d.DeviceHistory @('Name', 'Type', 'FirstSeen', 'LastConnected', 'Removed', 'Flag', 'Reason', 'ID')) $d.DeviceHistory)
        (& $section 'Input injection, AI aimbot tools, hosts file' ((ConvertTo-PCCKeyValue $d.InputTools $kvf['InputTools']) + '<h4>Python environments with capture / detection / input packages</h4>' + (ConvertTo-PCCTable $d.PythonTools @('Environment', 'Capture', 'Detection', 'Input', 'Flag', 'Reason') 'None.') + '<h4>Object-detection model files</h4>' + (ConvertTo-PCCTable $d.ModelFiles @('Modified', 'Path', 'SizeMB', 'Flag') 'None.')) @(@($d.PythonTools) + @($d.ModelFiles)) 'InputTools')
        (& $section 'Hardware IDs (spoofer traces)' (ConvertTo-PCCKeyValue $d.Hwid $kvf['Hwid']) $null 'Hwid')
        (& $section 'Boot and trace settings' (ConvertTo-PCCKeyValue $d.BootSecurity $kvf['BootSecurity']) $null 'BootSecurity')
        (& $section 'Defender' ((ConvertTo-PCCKeyValue $d.Defender) + '<h4>Exclusions</h4>' + (ConvertTo-PCCTable $d.DefenderExclusions @('Type', 'Value') 'None.') + '<h4>Detections</h4>' + (ConvertTo-PCCTable $d.DefenderDetections @('When', 'Threat', 'Path') 'None.')))
        (& $section "Kernel drivers: non-Microsoft running, plus anything flagged ($(@($d.Drivers).Count))" (ConvertTo-PCCTable $d.Drivers @('Name', 'DisplayName', 'State', 'Signer', 'Signature', 'Flag', 'Reason', 'Path')) $d.Drivers)
        (& $section "PCIe devices ($(@($d.Pci).Count))" (ConvertTo-PCCTable $d.Pci @('Name', 'Class', 'Link', 'Driver', 'Flag', 'Reason', 'ID')) $d.Pci)
        (& $section "USB devices ($(@($d.Usb).Count), $($d.MouseCount) mice)" (ConvertTo-PCCTable $d.Usb @('Name', 'VID', 'PID', 'Flag', 'Reason', 'ID')) $d.Usb)
        (& $section "Monitors ($(@($d.Monitors).Count))" (ConvertTo-PCCTable $d.Monitors @('Name', 'Maker', 'Serial', 'Connection', 'Flag', 'Reason', 'ID')) $d.Monitors)
        (& $section 'Game accounts on this PC' (ConvertTo-PCCTable $d.Accounts @('Game', 'Account', 'Detail', 'Link') 'None found.'))
        (& $section 'System' (ConvertTo-PCCKeyValue $d.System $kvf['System']) $null 'System')
        (& $section 'Checks that could not run' (ConvertTo-PCCTable $script:StepErrors.ToArray() @('Check', 'Error') 'All checks ran.'))
    ) -join "`n"

    $title = "PC Check - $env:COMPUTERNAME - $($Summary.Generated)"
    return @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(ConvertTo-PCCHtmlEncoded $title)</title>
<style>
:root{--bg:#0d0f12;--panel:#15181d;--line:#262b33;--text:#e6e8eb;--muted:#8b929c;--crit:#ff4d5e;--high:#ff8a3d;--med:#f2c94c;--low:#7aa2f7;--ok:#4cd480}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}h4{margin:16px 0 6px;color:var(--muted);font-weight:600}
.muted,.empty{color:var(--muted)}.note{background:#2a2410;border:1px solid #5a4a14;color:#f2d27a;padding:10px 12px;border-radius:8px}
.top{display:flex;flex-wrap:wrap;gap:16px;align-items:stretch;margin:20px 0}
.verdict{flex:1 1 280px;padding:18px 20px;border-radius:12px;border:1px solid var(--line);background:var(--panel)}
.verdict b{display:block;font-size:30px;letter-spacing:.04em}.verdict.clean b{color:var(--ok)}.verdict.review b{color:var(--low)}
.verdict.suspicious b{color:var(--high)}.verdict.flagged b{color:var(--crit)}
.counts{display:flex;gap:10px;flex-wrap:wrap}.cnt{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;min-width:110px}
.cnt b{display:block;font-size:26px;margin-top:6px}
details{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:12px 0;padding:0 16px}
summary{cursor:pointer;padding:14px 0;font-weight:600;font-size:15px}details[open]>summary{border-bottom:1px solid var(--line);margin-bottom:12px}
details>*:last-child{margin-bottom:16px}.tw{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;white-space:nowrap}td{word-break:break-word}.nw{white-space:nowrap}
.sev{display:inline-block;white-space:nowrap;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.s-Critical{background:var(--crit);color:#fff}.s-High{background:var(--high);color:#1a0d00}.s-Medium{background:var(--med);color:#1d1600}
.s-Low{background:#22304d;color:var(--low)}.s-Info{background:#2a2e35;color:var(--muted)}.warn{color:var(--high);font-weight:600}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:0}.kv dt{color:var(--muted)}.kv dd{margin:0}
.why{color:var(--muted);font-size:12px;margin-top:2px}.fl{display:inline-block;margin-left:8px;padding:1px 8px;border-radius:999px;background:#3a1d0f;color:var(--high);font-size:12px}
tr.row-Critical td{background:rgba(255,77,94,.12)}tr.row-High td{background:rgba(255,138,61,.10)}tr.row-Medium td{background:rgba(242,201,76,.07)}tr.row-Low td{background:rgba(122,162,247,.06)}
a{color:var(--low)}footer{margin-top:28px;color:var(--muted);font-size:12px}
</style></head><body><main>
<h1>PC Check Pro report</h1>
<div class="muted">$(ConvertTo-PCCHtmlEncoded $env:COMPUTERNAME) &middot; $(ConvertTo-PCCHtmlEncoded "$env:USERDOMAIN\$env:USERNAME") &middot; $($Summary.Generated) &middot; v$($script:PCC.Version) &middot; scan took $($Summary.Seconds)s</div>
$notes
<div class="top"><div class="verdict $verdictClass"><span class="muted">Verdict</span><b>$($Summary.Verdict)</b><span class="muted">$(ConvertTo-PCCHtmlEncoded $Summary.VerdictText)</span></div><div class="counts">$counts</div></div>
$body
<footer>Findings are leads, not proof: names can be renamed and hardware can be spoofed, and some flags have innocent explanations. Read the evidence and ask about it before deciding anything. This tool only reads; it changed nothing on this PC.</footer>
</main></body></html>
"@
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

function Invoke-PCCheckPro {
    [CmdletBinding()]
    param(
        [int]$Days = 30,
        [string]$OutDir = '',
        [switch]$NoOpen,
        [switch]$Yes,
        [string]$Name = '',
        [switch]$NoUpload
    )
    if ($env:PCCHECK_DAYS -match '^\d+$') { $Days = [int]$env:PCCHECK_DAYS }
    if ($env:PCCHECK_OUTDIR) { $OutDir = $env:PCCHECK_OUTDIR }
    if ($env:PCCHECK_NOOPEN -eq '1') { $NoOpen = $true }
    if ($env:PCCHECK_YES -eq '1') { $Yes = $true }
    if ($env:PCCHECK_NAME) { $Name = $env:PCCHECK_NAME }
    if ($env:PCCHECK_NOUPLOAD -eq '1') { $NoUpload = $true }
    $uploadUrl = if ($env:PCCHECK_UPLOAD_URL) { $env:PCCHECK_UPLOAD_URL } else { $script:PCC.UploadUrl }
    if (-not $OutDir) { $OutDir = [Environment]::GetFolderPath('Desktop') }

    $Host.UI.RawUI.WindowTitle = "PC Check Pro v$($script:PCC.Version)"
    Write-Host ''
    Write-Host '  ==============================================' -ForegroundColor DarkCyan
    Write-Host "   PC CHECK PRO v$($script:PCC.Version)  -  cheat / DMA trace check" -ForegroundColor White
    Write-Host '  ==============================================' -ForegroundColor DarkCyan
    Write-Host ''

    $script:IsAdmin = Test-PCCAdmin
    if (-not $script:IsAdmin) {
        Write-Host '  This check needs administrator rights to read program-run history.' -ForegroundColor Yellow
        $ans = if ($Yes) { 'n' } else { Read-Host '  Relaunch as administrator? [Y/n]' }
        if ($ans -notmatch '^(n|no)$') {
            if ($script:PCC.SelfPath) {
                $cmd = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$($script:PCC.SelfPath)`" -Days $Days"
                if ($NoUpload) { $cmd += ' -NoUpload' }
            } else {
                $cmd = "-NoProfile -ExecutionPolicy Bypass -NoExit -Command `"irm '$($script:PCC.Url)' | iex`""
            }
            try {
                Start-Process powershell.exe -Verb RunAs -ArgumentList $cmd -ErrorAction Stop
                Write-Host '  Opened an administrator window. Continue there.' -ForegroundColor Green
                return
            } catch {
                Write-Host '  Elevation was declined. Running a limited check instead.' -ForegroundColor Yellow
            }
        } else {
            Write-Host '  Running a limited check. The report will say what was skipped.' -ForegroundColor Yellow
        }
        Write-Host ''
    }

    Write-Host '  What this reads (nothing on this PC is changed or deleted):' -ForegroundColor Gray
    Write-Host '   - Windows program-run history (BAM, Prefetch, UserAssist, MuiCache, AppCompat)' -ForegroundColor Gray
    Write-Host '   - File names in Desktop, Downloads, Documents, Temp, AppData, other drives' -ForegroundColor Gray
    Write-Host '   - Recycle Bin names, running programs, installed programs' -ForegroundColor Gray
    Write-Host '   - Kernel drivers, PCIe/USB devices, monitors, boot and Defender settings' -ForegroundColor Gray
    Write-Host '   - Hardware plugged in before, BIOS security settings (IOMMU / VT-d, VBS, Secure Boot)' -ForegroundColor Gray
    Write-Host '   - Download history from browsers and Windows (file names and the sites they came from)' -ForegroundColor Gray
    Write-Host '   - Run box and Explorer address bar history' -ForegroundColor Gray
    Write-Host '   - Input drivers, Python packages and model files used by AI aimbots, hosts file' -ForegroundColor Gray
    Write-Host '   - Hardware IDs (SMBIOS UUID, MAC overrides, disk serials)' -ForegroundColor Gray
    Write-Host '   - Amcache program inventory and file hashes, Prefetch details, driver install history' -ForegroundColor Gray
    Write-Host '   - Event logs (Defender detections, log clearing), Steam / R6 account IDs' -ForegroundColor Gray
    Write-Host "  The report is saved to: $OutDir" -ForegroundColor Gray
    if (-not $NoUpload) {
        Write-Host '  A copy is uploaded to the PC Check Pro server so staff can review it.' -ForegroundColor Yellow
        Write-Host '  You get a check code at the end to give them.' -ForegroundColor Yellow
    }
    Write-Host ''
    if (-not $Yes) {
        $go = Read-Host '  Press Enter to start (or type N to cancel)'
        if ($go -match '^(n|no)$') { Write-Host '  Cancelled.'; return }
        if (-not $NoUpload -and -not $Name) {
            $Name = Read-Host '  Your Discord or in-game name, so staff know whose report it is'
        }
    }

    $script:Days = $Days
    $script:Cutoff = (Get-Date).AddDays(-$Days)
    $script:Findings = New-Object System.Collections.Generic.List[object]
    $script:FindingKeys = @{}
    $script:Exec = @{}
    $script:StepErrors = New-Object System.Collections.Generic.List[object]
    $script:Data = @{}
    $started = Get-Date
    Initialize-PCCDeviceMap

    Write-Host ''
    Invoke-PCCStep 'System info' { Get-PCCSystemInfo }
    Invoke-PCCStep 'BAM run history' { Get-PCCBamEntries }
    Invoke-PCCStep 'User run history (UserAssist, MuiCache, AppCompat)' { Get-PCCUserRunHistory }
    Invoke-PCCStep 'Prefetch (run counts, run times, loaded files)' { Get-PCCPrefetch }
    Invoke-PCCStep 'Amcache (program inventory with hashes)' { Get-PCCAmcache }
    Invoke-PCCStep 'Recent files' { Get-PCCRecentFiles }
    Invoke-PCCStep 'Analysing run history' { Test-PCCExecHistory }
    Invoke-PCCStep 'Scanning folders for cheat files' { Find-PCCFiles }
    Invoke-PCCStep 'Recycle Bin' { Get-PCCRecycleBin }
    Invoke-PCCStep 'Running programs' { Get-PCCProcesses }
    Invoke-PCCStep 'Installed programs' { Get-PCCInstalledSoftware }
    Invoke-PCCStep 'Kernel drivers' { Get-PCCDrivers }
    Invoke-PCCStep 'Driver and service installs' { Get-PCCServiceInstalls }
    Invoke-PCCStep 'Boot and trace settings' { Get-PCCBootSecurity }
    Invoke-PCCStep 'Defender' { Get-PCCDefender }
    Invoke-PCCStep 'Event log clearing' { Get-PCCEventLogTampering }
    Invoke-PCCStep 'PCIe / USB / monitors' { Get-PCCHardware }
    Invoke-PCCStep 'Hardware connected before (unplugged now)' { Get-PCCDeviceHistory }
    Invoke-PCCStep 'Downloads and registry history' { Get-PCCDownloads }
    Invoke-PCCStep 'Input injection / AI aimbot tools' { Get-PCCInputAndAimTools }
    Invoke-PCCStep 'Hardware IDs (spoofer traces)' { Get-PCCHwidTraces }
    Invoke-PCCStep 'Executables: protection and hashes' { Get-PCCExecutables }
    Invoke-PCCStep 'DMA protection (BIOS / firmware cross-check)' { Get-PCCDmaProtection }
    Invoke-PCCStep 'Restart timing' { Test-PCCRecentRestart }
    Invoke-PCCStep 'Game accounts' { Get-PCCAccounts }

    $findings = @($script:Findings | Sort-Object @{ E = { $script:SevRank[$_.Severity] } }, Category, Title)
    $counts = @{}
    foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($findings | Where-Object Severity -eq $s).Count }
    $score = 0; foreach ($f in $findings) { $score += $script:SevPoints[$f.Severity] }

    if ($counts.Critical -gt 0) { $verdict = 'FLAGGED'; $vt = 'Strong cheat indicators found. Review the critical findings.' }
    elseif ($counts.High -gt 0) { $verdict = 'SUSPICIOUS'; $vt = 'Cheat-related traces found. Review the high findings.' }
    elseif ($counts.Medium -gt 0) { $verdict = 'REVIEW'; $vt = 'Nothing conclusive, but some items deserve a question.' }
    else { $verdict = 'CLEAN'; $vt = 'No cheat indicators found by this check.' }
    if (-not $script:IsAdmin) { $vt += ' (Limited check: not run as administrator.)' }

    $summary = [ordered]@{
        Tool        = "PC Check Pro $($script:PCC.Version)"
        Generated   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Seconds     = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
        Verdict     = $verdict
        VerdictText = $vt
        Score       = $score
        Counts      = $counts
        Admin       = $script:IsAdmin
    }

    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
    $baseName = "PCCheck_$($env:COMPUTERNAME)_$stamp"
    $htmlPath = Join-Path $OutDir "$baseName.html"
    $jsonPath = Join-Path $OutDir "$baseName.json"

    $json = [ordered]@{ Summary = $summary; Findings = $findings; Evidence = $script:Data; SkippedChecks = $script:StepErrors.ToArray() }

    $uploadCode = ''; $uploadError = ''
    if (-not $NoUpload) {
        Write-Host ''
        Write-Host '  Uploading report...' -ForegroundColor DarkCyan
        try { $uploadCode = Send-PCCReport $json $Name $uploadUrl } catch { $uploadError = $_.Exception.Message }
        $summary.UploadCode = $uploadCode
    }

    [IO.File]::WriteAllText($jsonPath, ($json | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
    [IO.File]::WriteAllText($htmlPath, (New-PCCHtml $summary $findings), (New-Object Text.UTF8Encoding $false))

    $vColor = @{ FLAGGED = 'Red'; SUSPICIOUS = 'DarkYellow'; REVIEW = 'Yellow'; CLEAN = 'Green' }[$verdict]
    $sColor = @{ Critical = 'Red'; High = 'DarkYellow'; Medium = 'Yellow'; Low = 'Cyan'; Info = 'Gray' }
    Write-Host ''
    Write-Host "  VERDICT: $verdict" -ForegroundColor $vColor
    Write-Host "  $vt" -ForegroundColor Gray
    Write-Host ("  Critical {0}   High {1}   Medium {2}   Low {3}" -f $counts.Critical, $counts.High, $counts.Medium, $counts.Low) -ForegroundColor Gray
    Write-Host ''
    foreach ($f in $findings | Select-Object -First 15) {
        Write-Host ("  [{0,-8}] {1}" -f $f.Severity.ToUpper(), $f.Title) -ForegroundColor $sColor[$f.Severity]
        Write-Host ("             {0}" -f $f.Evidence) -ForegroundColor DarkGray
    }
    if ($findings.Count -gt 15) { Write-Host "  ... and $($findings.Count - 15) more in the report." -ForegroundColor Gray }
    Write-Host ''
    Write-Host "  Report: $htmlPath" -ForegroundColor Green
    Write-Host "  Data:   $jsonPath" -ForegroundColor DarkGray
    Write-Host ''
    if ($uploadCode) {
        Write-Host '  ==============================================' -ForegroundColor Green
        Write-Host "   Uploaded. Your check code:  $uploadCode" -ForegroundColor White
        Write-Host '   Give this code to the staff member who asked.' -ForegroundColor Green
        Write-Host '  ==============================================' -ForegroundColor Green
        Write-Host ''
    } elseif (-not $NoUpload) {
        Write-Host "  Upload failed: $uploadError" -ForegroundColor Red
        Write-Host '  Send the report file above to staff instead, or run the check again.' -ForegroundColor Yellow
        Write-Host ''
    }
    if (-not $NoOpen) { try { Start-Process $htmlPath } catch { } }
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($script:PCC.SelfPath -and $args.Count -gt 0) { Invoke-PCCheckPro @args } else { Invoke-PCCheckPro }
}
