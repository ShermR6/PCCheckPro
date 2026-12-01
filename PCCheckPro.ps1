# ============================================
# PC CHECK PRO v2.0 - Enhanced Anti-Cheat Diagnostic Tool
# With Token-Based Access Control (Option 3)
# ============================================

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [switch]$EmailReport,
    
    [Parameter(Mandatory=$false)]
    [string]$FromAddress = "",
    
    [Parameter(Mandatory=$false)]
    [string]$ToAddress = "",
    
    [Parameter(Mandatory=$false)]
    [string]$SMTPServer = "smtp.gmail.com",
    
    [Parameter(Mandatory=$false)]
    [int]$SMTPPort = 587,
    
    [Parameter(Mandatory=$false)]
    [switch]$JSONOutputOnly
)

# Color codes for console output
$Colors = @{
    Green   = "[✓]"
    Yellow  = "[!]"
    Red     = "[✗]"
    Cyan    = "[*]"
    Magenta = "[~]"
    Blue    = "[i]"
}

function Write-Status {
    param($Color, $Message)
    if ($JSONOutputOnly) { return }
    Write-Host "$($Colors[$Color]) $Message" -ForegroundColor $Color
}

# ============================================
# TOKEN VALIDATION (Option 3 - Rotating Tokens)
# ============================================

function Validate-Token {
    param($Token)
    
    if (-not $Token -or [string]::IsNullOrWhiteSpace($Token)) {
        Write-Host "ERROR: Invalid or missing token." -ForegroundColor Red
        exit 1
    }
    
    try {
        $tokenFile = "https://raw.githubusercontent.com/YOUR_USERNAME/PCCheckPro/main/tokens.txt"
        $validTokens = Invoke-RestMethod -Uri $tokenFile
        
        foreach ($line in $validTokens) {
            if ($line -match "^([^|]+)\|($Token)\|expires:(\d{4}-\d{2}-\d{2})$") {
                $username = $matches[1]
                $expiry = [DateTime]::ParseExact($matches[3], "yyyy-MM-dd", $null)
                
                if ($expiry -lt (Get-Date)) {
                    Write-Host "ERROR: Token expired on $($expiry)" -ForegroundColor Red
                    exit 1
                }
                
                Write-Host "Token validated for user: $username" -ForegroundColor Green
                return $true
            }
        }
        
        Write-Host "ERROR: Invalid token. Access denied." -ForegroundColor Red
        exit 1
    } catch {
        Write-Host "ERROR: Failed to validate token ($_)" -ForegroundColor Red
        exit 1
    }
}

# ============================================
# PERMISSIONS & INITIALIZATION
# ============================================

function Initialize-Check {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Status "Yellow" "WARNING: Not running as Administrator. Some checks may be limited."
    }

    $ScratchDir = Join-Path ([System.IO.Path]::GetTempPath()) "PCCheck_$(Get-Random)"
    New-Item -ItemType Directory -Force -Path $ScratchDir | Out-Null
    
    $ReportFile = Join-Path $ScratchDir "report.json"
    $SummaryFile = Join-Path $ScratchDir "summary.txt"
    
    $Report = @{
        Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        Hostname  = $env:COMPUTERNAME
        UserName  = $env:USERNAME
        Checks    = @()
        DMA_Detection = @{ Found = $false; Details = @(); Score = 0 }
        Cheat_Traces = @{ Found = $false; Details = @(); Score = 0 }
        Hardware = @{ GPU = ""; PCIe_Slots = @(); Devices = @() }
    }

    return @{ ReportFile = $ReportFile; ScratchDir = $ScratchDir; SummaryFile = $SummaryFile }
}

# ============================================
# DMA DETECTION - FUSER, MAKCU & RELATED
# ============================================

function Detect-DMAHardware {
    Write-Status "Cyan" "Scanning for DMA hardware (Fuser/Makcu/PCIe devices)..."
    
    $DMA_Found = @{ Found = $false; Details = @(); Score = 0 }
    
    Write-Status "Blue" "Checking registry for DMA device signatures..."
    $DMA_Registries = @(
        "HKLM:\SYSTEM\CurrentControlSet\Services",
        "HKCU:\SOFTWARE\Fuser",
        "HKCU:\SOFTWARE\Makcu",
        "HKLM:\SOFTWARE\Fuser",
        "HKLM:\SOFTWARE\Makcu"
    )
    
    foreach ($regPath in $DMA_Registries) {
        try {
            if (Test-Path $regPath) {
                $keys = Get-ChildItem -Path $regPath -ErrorAction SilentlyContinue | 
                    Where-Object { $_.Name -match "fuser|makcu|dma|blaze" }
                
                foreach ($key in $keys) {
                    $DMA_Found.Found = $true
                    $DMA_Found.Score += 10
                    $details = @{ Path = $regPath; Key = $key.Name; Type = "Registry"; Severity = "HIGH" }
                    $DMA_Found.Details += $details
                    Write-Status "Red" "DMA Registry Entry: $($key.FullName)"
                }
            }
        } catch { continue }
    }

    Write-Status "Blue" "Scanning PCIe devices for DMA indicators..."
    
    try {
        $PCIe_Slots = Get-WmiObject -Class Win32_SystemSlot | Where-Object { $_.SlotDesignation -like "*PCI*" }
        
        foreach ($slot in $PCIe_Slots) {
            $DMA_Found.Details += @{ Slot = "$($slot.SlotDesignation)"; Status = "$($slot.Status)"; Type = "PCIe Slot"; Severity = "INFO" }
        }

        $DMA_Devices = Get-WmiObject Win32_PnPEntity | Where-Object { 
            $_.PNPDeviceID -match "PCI" -and (
                $_.Name -match "Fuser|Makcu|Blaze|DMA|Direct Memory Access" -or
                $_.Manufacturer -match "Fuser|Makcu|Blaze"
            )
        } | Select-Object Name, Manufacturer, PNPDeviceID, Status
        
        foreach ($dev in $DMA_Devices) {
            $DMA_Found.Found = $true
            $DMA_Found.Score += 15
            $DMA_Found.Details += @{ Device = "$($dev.Name)"; Manufacturer = "$($dev.Manufacturer)"; ID = "$($dev.PNPDeviceID)"; Status = "$($dev.Status)"; Type = "PCIe Device"; Severity = "HIGH" }
            Write-Status "Red" "SUSPICIOUS PCIe DEVICE: $($dev.Name) - $($dev.Manufacturer)"
        }

        Write-Status "Blue" "Checking for known DMA kernel drivers..."
        
        $DMA_Drivers = @("fuser", "makcu", "blaze", "dma", "directmemoryaccess", "hyperion", "sapphire", "quantum", "phoenix")

        foreach ($driver in $DMA_Drivers) {
            try {
                $drivers = Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services\" | Where-Object { $_.Name -match "^$driver" }
                
                if ($drivers.Count -gt 0) {
                    foreach ($drv in $drivers) {
                        $DMA_Found.Found = $true
                        $DMA_Found.Score += 8
                        $DMA_Found.Details += @{ Driver = "$($drv.Name)"; Type = "Kernel Driver"; Severity = "CRITICAL" }
                        Write-Status "Red" "SUSPICIOUS KERNEL DRIVER: $($drv.Name)"
                    }
                }
            } catch { continue }
        }

    } catch {
        Write-Status "Yellow" "PCIe scan encountered errors (may need admin rights): $_"
    }

    return $DMA_Found
}

# ============================================
# CHEAT TRACE DETECTION
# ============================================

function Detect-CheatTraces {
    Write-Status "Cyan" "Scanning for cheat software traces..."
    
    $Traces = @{ Found = $false; Details = @(); Score = 0 }
    
    Write-Status "Blue" "Checking RecentDocs registry entries..."
    try {
        $recentPath = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
        
        if (Test-Path $recentPath) {
            $items = Get-ChildItem -Path $recentPath -ErrorAction SilentlyContinue
            
            foreach ($item in $items) {
                $name = $item.PSChildName
                
                if ($name -match "\.(tlscan|cheat|hack|injector|loader|trainer)\." -or
                    $name -match "fuser|makcu|blaze|hyperion" -or
                    $name -match "^.{1,3}$") {
                    
                    $Traces.Found = $true
                    $Traces.Score += 5
                    $Traces.Details += @{ Name = "$($item.PSChildName)"; Path = "$recentPath\$($item.PSChildName)"; Type = "RecentDocs Entry"; Severity = "MEDIUM" }
                    Write-Status "Yellow" "Suspicious RecentDoc: $($item.PSChildName)"
                }
            }
        }
    } catch { continue }

    Write-Status "Blue" "Scanning BAM activity monitor entries..."
    
    try {
        $bamPath = "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
        
        if (Test-Path $bamPath) {
            $settings = Get-ChildItem -Path $bamPath | Where-Object { $_.Name -like "*1001" }
            
            foreach ($setting in $settings) {
                try {
                    $items = Get-ItemProperty -Path $setting.PSPath -ErrorAction SilentlyContinue
                    
                    foreach ($item in $items.PSObject.Properties) {
                        if (($item.Name -match "exe$") -and 
                            -not $item.Value -match "FileSyncConfig.exe|OutlookForWindows") {
                            
                            if ($item.Value -match "loader|injector|hack|cheat|trainer" -i) {
                                $Traces.Found = $true
                                $Traces.Score += 3
                                $Traces.Details += @{ Executable = "$($item.Value)"; Type = "BAM Entry"; Severity = "MEDIUM" }
                            }
                        }
                    }
                } catch { continue }
            }
        }
    } catch { continue }

    Write-Status "Blue" "Analyzing Windows Prefetch files..."
    
    try {
        $prefetchPath = "C:\Windows\Prefetch"
        
        if (Test-Path $prefetchPath) {
            $pfFiles = Get-ChildItem -Path $prefetchPath -Filter "*.pf" -File | 
                Where-Object { $_.Name -match "loader|injector|hack|cheat|trainer" -i }
            
            foreach ($pf in $pfFiles) {
                $Traces.Found = $true
                $Traces.Score += 2
                $Traces.Details += @{ File = "$($pf.Name)"; LastRun = "$($pf.LastWriteTime)"; Type = "Prefetch"; Severity = "LOW" }
            }
        }
    } catch { continue }

    Write-Status "Blue" "Checking Compatibility Assistant entries..."
    
    try {
        $compatPath = "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
        
        if (Test-Path $compatPath) {
            $entries = Get-ItemProperty -Path $compatPath -ErrorAction SilentlyContinue
            
            foreach ($entry in $entries.PSObject.Properties) {
                if (($entry.Name -match "exe$") -and 
                    -not $entry.Value -match "FileSyncConfig.exe|OutlookForWindows" -and
                    -not [string]::IsNullOrWhiteSpace($entry.Value)) {
                    
                    if ($entry.Value -match "disable|bypass|cheat|hack" -i) {
                        $Traces.Found = $true
                        $Traces.Score += 4
                        $Traces.Details += @{ Executable = "$($entry.Name)"; Value = "$($entry.Value)"; Type = "AppCompat Flag"; Severity = "MEDIUM" }
                    }
                }
            }
        }
    } catch { continue }

    Write-Status "Blue" "Scanning for known cheat files..."
    
    $commonPaths = @("$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "$env:LOCALAPPDATA\Temp")

    foreach ($path in $commonPaths) {
        if (Test-Path $path) {
            try {
                $files = Get-ChildItem -Path $path -Recurse -Depth 2 -Include "*.exe", "*.dll" | 
                    Where-Object { $_.Name -match "loader|injector|hack|cheat|trainer|fuser|makcu" -i }
                
                foreach ($file in $files) {
                    if (-not $Traces.Details.Any({ $_."Type" -eq "File" -and $_."Executable" -like "*$($file.Name)*" })) {
                        $Traces.Found = $true
                        $Traces.Score += 2
                        $Traces.Details += @{ File = "$($file.FullName)"; Type = "Suspicious File"; Severity = "HIGH" }
                    }
                }
            } catch { continue }
        }
    }

    return $Traces
}

# ============================================
# HARDWARE & SYSTEM INFO
# ============================================

function Gather-HardwareInfo {
    Write-Status "Cyan" "Collecting hardware information..."
    
    $GPU = (Get-WmiObject Win32_VideoController).Name
    
    try {
        $PCIe_Slots = Get-WmiObject -Class Win32_SystemSlot | Where-Object { $_.SlotDesignation -like "*PCI*" } | Select-Object SlotDesignation, Status, AdapterType
        
        $Devices = Get-WmiObject Win32_PnPEntity | Where-Object { $_.PNPDeviceID -match "PCI" } | Select-Object Name, Manufacturer, PNPDeviceID, Status | Sort-Object Name
    } catch {
        Write-Status "Yellow" "Hardware enumeration limited (may need admin rights)"
    }

    return @{ GPU = $GPU; PCIe_Slots = $PCIe_Slots; Devices = $Devices }
}

# ============================================
# REPORT GENERATION
# ============================================

function Generate-Report {
    param($DMA, $Traces, $Hardware)
    
    $FullReport = @{
        Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        Hostname  = $env:COMPUTERNAME
        UserName  = $env:USERNAME
        
        DMA_Detection = @{
            Found      = $DMA.Found
            Score      = $DMA.Score
            Details    = $DMA.Details | ForEach-Object { [PSCustomObject]@{ Path = $_.Path; Key = $_.Key; Device = $_.Device; Driver = $_.Driver; Slot = $_.Slot; Type = $_.Type; Severity = $_.Severity } }
        }

        Cheat_Traces = @{
            Found      = $Traces.Found
            Score      = $Traces.Score
            Details    = $Traces.Details | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Executable = $_.Executable; File = $_.File; Path = $_.Path; Value = $_.Value; Type = $_.Type; Severity = $_.Severity } }
        }

        Hardware = @{
            GPU          = $Hardware.GPU
            PCIe_Slots   = $Hardware.PCIe_Slots | ForEach-Object { [PSCustomObject]@{ Slot = $_.SlotDesignation; Status = $_.Status; Type = $_.AdapterType } }
            Devices      = $Hardware.Devices | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Manufacturer = $_.Manufacturer; ID = $_.PNPDeviceID } }
        }

        Overall_Assessment = @{ Risk_Level = Get-RiskLevel ($DMA.Score + $Traces.Score); DMA_Detected = $DMA.Found; Cheat_Traces = $Traces.Found }
    }

    $FullReport | ConvertTo-Json -Depth 10 | Out-File -FilePath $ReportFile -Encoding UTF8
    
    Write-Summary $DMA $Traces $Hardware > $SummaryFile
    
    return @{ Report = $FullReport; JSONPath = $ReportFile; SummaryPath = $SummaryFile }
}

function Get-RiskLevel {
    param($Score)
    
    if ($Score -ge 30) { return "CRITICAL" }
    elseif ($Score -ge 15) { return "HIGH" }
    elseif ($Score -ge 7) { return "MEDIUM" }
    else { return "LOW" }
}

function Write-Summary {
    param($DMA, $Traces, $Hardware)
    
    $risk = Get-RiskLevel ($DMA.Score + $Traces.Score)
    
    @"
================================================================================
                    PC CHECK PRO v2.0 - DIAGNOSTIC SUMMARY
================================================================================

Timestamp: $($Report.Timestamp)
Hostname:  $env:COMPUTERNAME
User:      $env:USERNAME

--------------------------------------------------------------------------------
                              OVERALL ASSESSMENT
--------------------------------------------------------------------------------
Risk Level:   $risk
DMA Detected: $($DMA.Found)
Cheat Traces: $($Traces.Found)

--------------------------------------------------------------------------------
                            DMA HARDWARE DETECTION
--------------------------------------------------------------------------------
Score:        $($DMA.Score) points

"@ 

    if ($DMA.Details.Count -gt 0) {
        foreach ($detail in $DMA.Details | Where-Object { $_.Severity -eq "CRITICAL" }) {
            Write-Host "$($Colors.Red) [CRITICAL] $($detail.Type): $($detail.Driver)" -ForegroundColor Red
        }
        foreach ($detail in $DMA.Details | Where-Object { $_.Severity -eq "HIGH" }) {
            Write-Host "$($Colors.Yellow) [HIGH] $($detail.Type): $($detail.Device)" -ForegroundColor Yellow
        }
    } else {
        Write-Status "Green" "No DMA indicators found."
    }

    @"

--------------------------------------------------------------------------------
                            CHEAT TRACE DETECTION  
--------------------------------------------------------------------------------
Score:        $($Traces.Score) points

"@ 

    if ($Traces.Details.Count -gt 0) {
        foreach ($detail in $Traces.Details | Where-Object { $_.Severity -eq "HIGH" }) {
            Write-Host "$($Colors.Red) [HIGH] $($detail.Type): $($detail.Executable)" -ForegroundColor Red
        }
        foreach ($detail in $Traces.Details | Where-Object { $_.Severity -eq "MEDIUM" }) {
            Write-Host "$($Colors.Yellow) [MEDIUM] $($detail.Type): $($detail.Name)" -ForegroundColor Yellow
        }
    } else {
        Write-Status "Green" "No cheat traces detected."
    }

    @"

--------------------------------------------------------------------------------
                              HARDWARE INFORMATION
--------------------------------------------------------------------------------
GPU:          $Hardware.GPU

PCIe Slots:   $($Hardware.PCIe_Slots.Count) found

"@ 

    if ($Hardware.Devices.Count -gt 0) {
        Write-Host "Detected PCIe Devices:" -ForegroundColor Cyan
        foreach ($dev in $Hardware.Devices | Select-Object -First 10) {
            Write-Host "  - $($dev.Name) [$(if($dev.Manufacturer){$($dev.Manufacturer)} else {'Unknown'})]" -ForegroundColor Gray
        }
    }

    @"

================================================================================
                              END OF REPORT
================================================================================
"@ 
}

# ============================================
# EMAIL DELIVERY (SECURE CREDENTIALS)
# ============================================

function Send-EmailReport {
    if (-not $FromAddress -or -not $ToAddress) {
        Write-Status "Yellow" "Skipping email: From/To addresses not provided."
        return
    }

    try {
        $ApiKey = [System.Environment]::GetEnvironmentVariable("PCCHECK_API_KEY")
        
        if (-not $ApiKey) {
            Write-Status "Yellow" "No API key configured. Using basic auth."
            
            $message = New-Object Net.Mail.MailMessage($FromAddress, $ToAddress)
            $message.Subject = "PC Check Report - $($env:COMPUTERNAME)"
            $message.Body = @"
Please find attached the PC Check diagnostic report for this system.

Report Summary:
- DMA Detection: $($DMA.Found)
- Cheat Traces: $($Traces.Found)  
- Risk Level: $(Get-RiskLevel ($DMA.Score + $Traces.Score))

Full JSON report is attached.
"@ 

            $attachment = New-Object Net.Mail.Attachment($ReportFile)
            $message.Attachments.Add($attachment)

            $smtpClient = New-Object Net.Mail.SmtpClient($SMTPServer, $SMTPPort)
            $smtpClient.EnableSsl = $true
            
            $credentials = Get-Credential -Message "Enter credentials for $FromAddress"
            
            $smtpClient.Credentials = New-Object System.Net.NetworkCredential(
                $credentials.UserName, 
                $credentials.GetNetworkCredential().Password
            )

            $smtpClient.Send($message)
            Write-Status "Green" "Report emailed successfully."
        } else {
            Write-Status "Blue" "Sending via configured API..."
            
            $payload = @{
                FromEmail    = $FromAddress
                ToEmail      = $ToAddress
                Subject      = "PC Check Report - $($env:COMPUTERNAME)"
                Message      = "Diagnostic report attached."
                Attachment   = $ReportFile
            } | ConvertTo-Json

            Invoke-RestMethod -Uri "https://api.mailjet.com/v3.1/send" `
                -Method Post `
                -Headers @{ Authorization = "Basic $(ConvertTo-SecureString "$ApiKey:$ApiKey" | [System.Text.Encoding]::ASCII.GetBytes())" } `
                -Body $payload

            Write-Status "Green" "Report sent via API."
        }
    } catch {
        Write-Status "Red" "Failed to send email: $_"
    }
}

# ============================================
# CUSTOM ASCII ART (Embedded in script)
# ============================================
$CustomAsciiArt = @"
  __      ___  _____   ____    _     _______ 
 / /\ \    / / |  __ \ / __ \  | |   |__   __|
/  _  \  / /  | |__) || |  | | | |     | |   
| | | | |/ /   |  ___/| |  | | | |     | |   
| |_| |/___/   | |    | |__| | | |     | |   
 \_____/       |_|     \____/  |_|     |_|   

        PC CHECK PRO v3.0
      DMA & Cheat Detection Tool
"

function Show-AsciiArt {
    Write-Host $CustomAsciiArt -ForegroundColor Cyan
}

# ============================================
# MAIN EXECUTION
# ============================================

try {
    # Validate token if set (Option 3 - Rotating Tokens)
    if ($env:PCCHECK_TOKEN) {
        Validate-Token -Token $env:PCCHECK_TOKEN
    } else {
        Write-Status "Yellow" "WARNING: No PCCHECK_TOKEN environment variable set. Running in demo mode."
    }

    Write-Host "`n=========================================" -ForegroundColor Cyan
    Write-Host "       PC CHECK PRO v2.0" -ForegroundColor White
    Write-Host "=========================================`n" -ForegroundColor Cyan
    
    $Init = Initialize-Check
    $DMA = Detect-DMAHardware
    $Traces = Detect-CheatTraces
    $Hardware = Gather-HardwareInfo
    $Report = Generate-Report $DMA $Traces $Hardware

    Write-Summary $DMA $Traces $Hardware | Out-Null
    
    if ($JSONOutputOnly) {
        Write-Host "`nFull JSON report saved to:" -ForegroundColor Green
        Write-Host $Report.JSONPath -ForegroundColor Cyan
    } else {
        Write-Host "`nReports generated:" -ForegroundColor Green
        Write-Host "  - Summary: $($Init.SummaryFile)" -ForegroundColor Cyan
        Write-Host "  - JSON:    $($Report.JSONPath)" -ForegroundColor Cyan
        
        if ($EmailReport) {
            Send-EmailReport $DMA $Traces
        }
    }

} catch {
    Write-Status "Red" "Error during execution: $_"
} finally {
    # Cleanup temp files (optional - comment out to keep reports)
    # Remove-Item -Path $Init.ScratchDir -Recurse -Force -ErrorAction SilentlyContinue
}