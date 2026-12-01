<#
    PC Check Pro v3.1.0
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
    Version  = '3.1.0'
    Url      = 'https://raw.githubusercontent.com/ShermR6/PCCheckPro/main/PCCheckPro.ps1'
    SelfPath = $PSCommandPath
    UploadUrl = 'https://pccheck-reports.vercel.app/api/upload'
}

# ---------------------------------------------------------------------------
# Matching rules
# ---------------------------------------------------------------------------

# Legit anti-cheat and unrelated names that contain trigger words. Removed from
# the text before matching, so "faceit_cheat.exe" still matches on "cheat".
$script:AllowRx = '(?i)easy.?anti.?cheat|eaanticheat|anti.?cheat|battleye|beservice|faceit|vanguard|(?<![a-z])vg[ck](?![a-z])|(?<![a-z])esea|ricochet|punkbuster|xigncode|nprotect|gameguard|javelin|cheat.?sheet|dependency.?injection|overlayed_injector|bootloader|webview2loader|downloader|preloader|uploader|espanol|(?<![a-z])esports?'

# First matching rule wins, so the dual-use tools rule sits above the generic
# "hack" rule (Process Hacker is not a cheat).
$script:Rules = @(
    @{ Sev = 'Critical'; Label = 'DMA / input-box cheat software'
       Rx  = '(?i)pcileech|memprocfs|leechcore|kmbox|makcu|tlscan|telescan|(?<![a-z])fuser(?![a-z])' }
    @{ Sev = 'Low'; Label = 'dual-use debugging / process tool'
       Rx  = '(?i)process.?hacker|system.?informer|x64dbg|x32dbg|ollydbg|(?<![a-z])ida(64)?\.exe|ghidra|reclass|dnspy|ilspy|ksdumper|scylla|httpdebugger|extremedumper' }
    @{ Sev = 'High'; Label = 'cheat / hack tool name'
       Rx  = '(?i)aimbot|triggerbot|wallhack|silent.?aim|no.?recoil|anti.?recoil|cheat|(?<![a-z])hacks?(?![a-z])|(?<![a-z])hax(?![a-z])|injector|(?<![a-z])inject(?![a-z])|spoofer|(?<![a-z])spoof|hwid|kdmapper|(?<![a-z])kdu\.exe|drvmap|manual.?map|(?<![a-z])esp(?![a-z])|unknowncheats|bypass|unlocker|(?<![a-z])dma(?![a-z])' }
    @{ Sev = 'Medium'; Label = 'loader / trainer / macro name'
       Rx  = '(?i)(?<![a-z])loader(?![a-z])|trainer|wemod|macro(?!ss)|autohotkey|\.ahk$' }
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

function Get-PCCPrefetch {
    if (-not $script:IsAdmin) { throw 'Needs administrator (Prefetch folder is admin-only).' }
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    $pf = @(Get-ChildItem -LiteralPath $dir -Filter '*.pf' -File -ErrorAction Stop)
    $script:Data.PrefetchCount = $pf.Count
    foreach ($f in $pf) {
        $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
        Add-PCCExec 'Prefetch' "$exe" $f.LastWriteTime ("first run " + $f.CreationTime.ToString('yyyy-MM-dd'))
    }
    if ($pf.Count -gt 0) {
        $oldest = ($pf | Measure-Object -Property CreationTime -Minimum).Minimum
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
    $script:Data.Timeline = @($timeline | Sort-Object LastRun -Descending | Select-Object -First 500)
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

function Get-PCCRecycleBin {
    $items = New-Object System.Collections.Generic.List[object]
    $shell = New-Object -ComObject Shell.Application
    $bin = $shell.Namespace(0xA)
    foreach ($i in $bin.Items()) {
        $from = ''; $deleted = $null
        try { $from = [string]$i.ExtendedProperty('System.Recycle.DeletedFrom') } catch { }
        try { $deleted = [datetime]$i.ExtendedProperty('System.Recycle.DateDeleted') } catch { }
        $full = if ($from) { Join-Path $from $i.Name } else { $i.Name }
        $items.Add([pscustomobject]@{ Deleted = $deleted; Name = $i.Name; From = $from })
        $hit = Get-PCCKeywordHit (Get-PCCMatchText $full)
        if ($hit) {
            Add-PCCFinding $hit.Severity 'Recycle Bin' "Deleted file matches '$($hit.Match)'" $full $hit.Label $deleted
        } elseif ($i.Name -match '(?i)\.tlscan$') {
            Add-PCCFinding 'Critical' 'Recycle Bin' 'Deleted TeleScan (.tlscan) file' $full 'Used to build DMA cheat card firmware.' $deleted
        }
    }
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    $script:Data.RecycleBin = @($items | Sort-Object Deleted -Descending)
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

function Get-PCCDrivers {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($d in Get-CimInstance Win32_SystemDriver) {
        $path = [string]$d.PathName
        $path = $path.Trim('"') -replace '^\\\?\?\\', ''
        $path = $path -replace '(?i)^\\SystemRoot\\', ($env:SystemRoot + '\')
        if ($path -match '(?i)^system32\\') { $path = Join-Path $env:SystemRoot $path }
        $file = [IO.Path]::GetFileName($path).ToLowerInvariant()
        $running = $d.State -eq 'Running'

        $hit = Get-PCCKeywordHit ("$($d.Name) $($d.DisplayName) " + (Get-PCCMatchText $path))
        if ($hit) {
            Add-PCCFinding $hit.Severity 'Drivers' "Kernel driver name matches '$($hit.Match)'" "$($d.Name) -> $path" "$($hit.Label). State: $($d.State)."
        }
        if (Test-PCCUserPath $path) {
            $sev = if ($running) { 'High' } else { 'Medium' }
            Add-PCCFinding $sev 'Drivers' 'Kernel driver registered from a user folder' "$($d.Name) -> $path" `
                "Real drivers load from Windows\System32\drivers. State: $($d.State)."
        }
        if ($script:VulnDrivers.ContainsKey($file) -and ($running -or (Test-PCCUserPath $path))) {
            $vd = $script:VulnDrivers[$file]
            Add-PCCFinding $vd[0] 'Drivers' "Known abusable driver loaded: $file" "$($d.Name) -> $path" $vd[1]
        }
        if (-not $running) { continue }
        $sig = Get-PCCSigner $path
        if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'Unreadable' -and (Test-Path -LiteralPath $path)) {
            Add-PCCFinding 'Medium' 'Drivers' 'Running kernel driver is not validly signed' "$($d.Name) -> $path" "Signature status: $($sig.Status)."
        }
        if ($sig.Signer -notmatch '^Microsoft') {
            $rows.Add([pscustomobject]@{ Name = $d.Name; DisplayName = $d.DisplayName; Path = $path; Signer = $sig.Signer; Signature = $sig.Status })
        }
    }
    $script:Data.Drivers = @($rows | Sort-Object Signer, Name)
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

function Get-PCCHardware {
    $pnp = @(Get-CimInstance Win32_PnPEntity)

    $pci = New-Object System.Collections.Generic.List[object]
    foreach ($d in $pnp | Where-Object { $_.PNPDeviceID -like 'PCI\*' }) {
        $ven = ''; $dev = ''
        if ($d.PNPDeviceID -match 'VEN_([0-9A-F]{4})') { $ven = $Matches[1] }
        if ($d.PNPDeviceID -match 'DEV_([0-9A-F]{4})') { $dev = $Matches[1] }
        $problem = [int]$d.ConfigManagerErrorCode
        $pci.Add([pscustomobject]@{ Name = $d.Name; Vendor = $ven; Device = $dev; Driver = $d.Service; Problem = $problem; ID = $d.PNPDeviceID })

        if ($ven -eq '10EE') {
            Add-PCCFinding 'Critical' 'Hardware' 'Xilinx FPGA on the PCIe bus' "$($d.Name) [$($d.PNPDeviceID)]" `
                'Nearly every DMA cheat card is a Xilinx Artix-7 FPGA board. Legit Xilinx cards in a gaming PC are very rare.'
        } elseif ($ven -eq '1172' -or $ven -eq '1204' -or $ven -eq '1D0F') {
            Add-PCCFinding 'High' 'Hardware' 'FPGA vendor device on the PCIe bus' "$($d.Name) [$($d.PNPDeviceID)]" `
                'FPGA boards can be used as DMA cheat cards.'
        }
        $hit = Get-PCCKeywordHit $d.Name
        if ($hit) {
            Add-PCCFinding 'Critical' 'Hardware' "PCIe device name matches '$($hit.Match)'" "$($d.Name) [$($d.PNPDeviceID)]" $hit.Label
        }
        if ($problem -ne 0) {
            Add-PCCFinding 'Low' 'Hardware' 'PCIe device with no working driver' "$($d.Name) [$($d.PNPDeviceID)] code $problem" `
                'DMA cards with spoofed IDs often show up as a device Windows cannot drive. Missing chipset drivers cause this too.'
        }
    }
    $script:Data.Pci = @($pci | Sort-Object Name)

    $usb = New-Object System.Collections.Generic.List[object]
    foreach ($d in $pnp | Where-Object { $_.PNPDeviceID -match '^(USB|HID)\\VID_' }) {
        $vid = ''; $pidv = ''
        if ($d.PNPDeviceID -match 'VID_([0-9A-F]{4})') { $vid = $Matches[1] }
        if ($d.PNPDeviceID -match 'PID_([0-9A-F]{4})') { $pidv = $Matches[1] }
        $note = ''
        $hit = Get-PCCKeywordHit $d.Name
        if ($hit) {
            Add-PCCFinding 'Critical' 'Hardware' "USB device name matches '$($hit.Match)'" "$($d.Name) [$($d.PNPDeviceID)]" $hit.Label
            $note = $hit.Label
        } elseif ($vid -eq '0403' -and $pidv -eq '601F') {
            Add-PCCFinding 'High' 'Hardware' 'FTDI FT601 USB 3.0 bridge connected' "$($d.Name) [$($d.PNPDeviceID)]" `
                'The FT601 is the USB data link on most DMA cheat cards.'
            $note = 'DMA card data link'
        } elseif ($script:InputBoxVids.ContainsKey($vid) -and $d.PNPDeviceID -like 'USB\*') {
            $note = $script:InputBoxVids[$vid]
            Add-PCCFinding 'Medium' 'Hardware' 'Microcontroller / USB-serial device connected' "$($d.Name) [$($d.PNPDeviceID)]" `
                "$note. These chips are what KMBox, Makcu and Arduino mouse spoofers are built from. Also used by hobby boards and some peripherals."
        }
        if ($d.PNPDeviceID -like 'USB\*' -or $note) {
            $usb.Add([pscustomobject]@{ Name = $d.Name; VID = $vid; PID = $pidv; Note = $note; ID = $d.PNPDeviceID })
        }
    }
    $script:Data.Usb = @($usb | Sort-Object Name -Unique)

    $mice = @($pnp | Where-Object { $_.PNPClass -eq 'Mouse' -and $_.Status -eq 'OK' })
    $script:Data.MouseCount = $mice.Count

    $mons = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($m in Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop) {
            $name = -join ($m.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
            $mfr = -join ($m.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
            $mons.Add([pscustomobject]@{ Name = $name; Maker = $mfr; ID = $m.InstanceName })
            $hit = Get-PCCKeywordHit "$name $mfr"
            if ($hit) {
                Add-PCCFinding 'Critical' 'Hardware' "Display device matches '$($hit.Match)'" "$name ($mfr)" `
                    'A fuser sits between the PC and the monitor to overlay ESP from a second PC.'
            }
        }
    } catch { }
    $script:Data.Monitors = $mons.ToArray()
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
# Report
# ---------------------------------------------------------------------------

function Send-PCCReport {
    param($Report, [string]$Name, [string]$Url)
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $payload = @{ name = $Name; report = $Report } | ConvertTo-Json -Depth 8 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($payload)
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
        [void]$sb.Append('<tr>')
        foreach ($c in $Columns) {
            $v = $r.$c
            if ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-dd HH:mm') }
            if (($c -eq 'Severity' -or $c -eq 'Flag') -and $v) {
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
    param($Map)
    if (-not $Map) { return '<p class="empty">Not collected.</p>' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<dl class="kv">')
    foreach ($k in $Map.Keys) {
        [void]$sb.Append('<dt>' + (ConvertTo-PCCHtmlEncoded $k) + '</dt><dd>' + (ConvertTo-PCCHtmlEncoded $Map[$k]) + '</dd>')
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
    $section = {
        param($title, $body, [bool]$open = $true)
        $o = if ($open) { ' open' } else { '' }
        "<details$o><summary>$(ConvertTo-PCCHtmlEncoded $title)</summary>$body</details>"
    }
    $d = $script:Data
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
        (& $section "Findings ($($Findings.Count))" (ConvertTo-PCCTable $Findings @('Severity', 'Category', 'Title', 'Evidence', 'When', 'Why') 'No findings.'))
        (& $section "Programs run in the last $($script:Days) days ($(@($d.Timeline).Count))" ($prefetchInfo + (ConvertTo-PCCTable $d.Timeline @('LastRun', 'Program', 'Sources', 'OnDisk', 'Signer', 'Flag'))) $false)
        (& $section 'Flagged files on disk' (ConvertTo-PCCTable $d.Files @('Modified', 'Path', 'SizeKB')) $false)
        (& $section "Recycle Bin ($(@($d.RecycleBin).Count))" (ConvertTo-PCCTable $d.RecycleBin @('Deleted', 'Name', 'From') 'Empty.') $false)
        (& $section 'Boot and trace settings' (ConvertTo-PCCKeyValue $d.BootSecurity) $false)
        (& $section 'Defender' ((ConvertTo-PCCKeyValue $d.Defender) + '<h4>Exclusions</h4>' + (ConvertTo-PCCTable $d.DefenderExclusions @('Type', 'Value') 'None.') + '<h4>Detections</h4>' + (ConvertTo-PCCTable $d.DefenderDetections @('When', 'Threat', 'Path') 'None.')) $false)
        (& $section "Non-Microsoft kernel drivers running ($(@($d.Drivers).Count))" (ConvertTo-PCCTable $d.Drivers @('Name', 'DisplayName', 'Signer', 'Signature', 'Path')) $false)
        (& $section "PCIe devices ($(@($d.Pci).Count))" (ConvertTo-PCCTable $d.Pci @('Name', 'Vendor', 'Device', 'Driver', 'Problem', 'ID')) $false)
        (& $section "USB devices ($(@($d.Usb).Count), $($d.MouseCount) mice)" (ConvertTo-PCCTable $d.Usb @('Name', 'VID', 'PID', 'Note', 'ID')) $false)
        (& $section 'Monitors' (ConvertTo-PCCTable $d.Monitors @('Name', 'Maker', 'ID')) $false)
        (& $section 'Game accounts on this PC' (ConvertTo-PCCTable $d.Accounts @('Game', 'Account', 'Detail', 'Link') 'None found.') $false)
        (& $section 'System' (ConvertTo-PCCKeyValue $d.System) $false)
        (& $section 'Checks that could not run' (ConvertTo-PCCTable $script:StepErrors.ToArray() @('Check', 'Error') 'All checks ran.') $false)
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
th{color:var(--muted);font-weight:600;white-space:nowrap}td{word-break:break-word}
.sev{display:inline-block;white-space:nowrap;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.s-Critical{background:var(--crit);color:#fff}.s-High{background:var(--high);color:#1a0d00}.s-Medium{background:var(--med);color:#1d1600}
.s-Low{background:#22304d;color:var(--low)}.s-Info{background:#2a2e35;color:var(--muted)}.warn{color:var(--high);font-weight:600}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:0}.kv dt{color:var(--muted)}.kv dd{margin:0}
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
    Invoke-PCCStep 'Prefetch' { Get-PCCPrefetch }
    Invoke-PCCStep 'Recent files' { Get-PCCRecentFiles }
    Invoke-PCCStep 'Analysing run history' { Test-PCCExecHistory }
    Invoke-PCCStep 'Scanning folders for cheat files' { Find-PCCFiles }
    Invoke-PCCStep 'Recycle Bin' { Get-PCCRecycleBin }
    Invoke-PCCStep 'Running programs' { Get-PCCProcesses }
    Invoke-PCCStep 'Installed programs' { Get-PCCInstalledSoftware }
    Invoke-PCCStep 'Kernel drivers' { Get-PCCDrivers }
    Invoke-PCCStep 'Boot and trace settings' { Get-PCCBootSecurity }
    Invoke-PCCStep 'Defender' { Get-PCCDefender }
    Invoke-PCCStep 'Event log clearing' { Get-PCCEventLogTampering }
    Invoke-PCCStep 'PCIe / USB / monitors' { Get-PCCHardware }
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
