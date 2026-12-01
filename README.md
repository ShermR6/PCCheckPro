# PC Check Pro v2.0 - Enhanced Anti-Cheat Diagnostic Tool

A comprehensive PowerShell-based diagnostic tool designed to detect DMA hardware, cheat software traces, and suspicious system configurations on Windows PCs.

---

## ⚠️ IMPORTANT: CONSENT & PRIVACY NOTICE

This tool performs **read-only** system diagnostics. It does NOT modify files, install programs, or send data without explicit user consent.

### What This Tool Does:
- ✅ Scans registry entries (BAM, RecentDocs, AppCompat)
- ✅ Analyzes hardware configuration (PCIe devices, GPUs)
- ✅ Checks for known cheat file patterns and DMA signatures
- ✅ Generates a local JSON report and human-readable summary

### What This Tool Does NOT Do:
- ❌ Modify system files or settings
- ❌ Install software or drivers
- ❌ Access personal documents/photos
- ❌ Send data to external servers without explicit configuration

**Always run this tool with the target user's knowledge and consent.**

---

## 🔐 TOKEN-BASED ACCESS CONTROL (Option 3)

This version uses rotating tokens for secure access control. Tokens are automatically generated every Sunday at midnight UTC via GitHub Actions.

### For Administrators:
1. **Assign tokens** to each authorized user from `tokens.txt`
2. **Send tokens privately** via email, Discord DM, or encrypted message
3. **Monitor rotation**: New tokens appear on Sundays; notify users if needed
4. **Revoke access instantly** by editing `tokens.txt` on GitHub

### For Users:
1. Set your assigned token as an environment variable before running:
   ```powershell
   $env:PCCHECK_TOKEN = "user_1|a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6"
   ```
2. Run the script (see below)

**Tokens expire after 1 year and are automatically rotated.**

---

## 🚀 Quick Start

### Prerequisites
- Windows 10/11 (PowerShell 5.1+)
- Administrator privileges for full detection accuracy

### Installation

#### Option A: Direct Download & Run
```powershell
# Clone or download the repository
git clone https://github.com/YOUR_USERNAME/PCCheckPro.git
cd PCCheckPro

# Set your token (replace with your assigned token)
$env:PCCHECK_TOKEN = "user_1|your_actual_token_here"

# Run with bypassed execution policy
.\PCCheckPro.ps1 -ExecutionPolicy Bypass
```

#### Option B: One-Liner (with token)
```powershell
$env:PCCHECK_TOKEN = "user_1|your_actual_token_here"; iwr -useb https://raw.githubusercontent.com/YOUR_USERNAME/PCCheckPro/main/PCCheckPro.ps1 | iex
```

---

## 📋 Usage Examples

### Basic Scan (with token)
```powershell
$env:PCCHECK_TOKEN = "user_1|your_token"
.\PCCheckPro.ps1 -ExecutionPolicy Bypass
```

### With Email Report Delivery
```powershell
$env:PCCHECK_TOKEN = "user_1|your_token"
.\PCCheckPro.ps1 -EmailReport `
    -FromAddress "youremail@example.com" `
    -ToAddress "admin@example.com"
```

### JSON-Only Output (for automation)
```powershell
$env:PCCHECK_TOKEN = "user_1|your_token"
.\PCCheckPro.ps1 -JSONOutputOnly
# Output saved to: C:\Users\YourName\AppData\Local\Temp\PCCheck_XXXXX\report.json
```

### Custom SMTP Settings
```powershell
$env:PCCHECK_TOKEN = "user_1|your_token"
.\PCCheckPro.ps1 -SMTPServer "smtp.gmail.com" -SMTPPort 587 `
    -FromAddress "you@example.com" -ToAddress "admin@example.com"
```

---

## 🔍 Detection Capabilities

| Category | What It Checks For |
|----------|-------------------|
| **DMA Hardware** | Fuser/Makcu/Blaze PCIe devices, kernel drivers, registry signatures |
| **Cheat Traces** | RecentDocs entries, BAM activity, Prefetch files, AppCompat flags |
| **File Patterns** | Executables with "loader", "injector", "hack" in names |
| **Hardware Info** | GPU models, PCIe slot status, device enumeration |

### Risk Scoring System
- **CRITICAL (30+ points)**: Kernel drivers, direct DMA detection
- **HIGH (15-29 points)**: Suspicious devices, registry entries
- **MEDIUM (7-14 points)**: File traces, prefetch anomalies
- **LOW (< 7 points)**: Minor indicators or false positives

---

## 🛡️ Security & Privacy

### For Users Running This Tool:
1. Always verify the repository owner's identity before running
2. Check commit history for recent changes
3. Run in a virtual machine if testing on sensitive systems
4. Review the generated report before sharing externally

### For Administrators Deploying This Tool:
1. **Obtain written consent** from each user being scanned
2. Explain exactly what will be checked and why
3. Store reports securely with access controls
4. Never share raw registry dumps or file listings publicly
5. Consider legal counsel for competitive gaming enforcement

---

## 📊 Report Output

The tool generates two files in a temporary folder:

1. **`summary.txt`** - Human-readable console output saved to disk
2. **`report.json`** - Structured JSON data for programmatic analysis

Example summary structure:
```
================================================================================
                    PC CHECK PRO v2.0 - DIAGNOSTIC SUMMARY
================================================================================

Timestamp: 2024-11-29 15:30:45
Hostname: DESKTOP-USER01
User: ANDREW

--------------------------------------------------------------------------------
                              OVERALL ASSESSMENT
--------------------------------------------------------------------------------
Risk Level: HIGH
DMA Detected: True
Cheat Traces: False

--------------------------------------------------------------------------------
                            DMA HARDWARE DETECTION
--------------------------------------------------------------------------------
Score:        23 points

[CRITICAL] Kernel Driver: fuser
[HIGH] PCIe Device: Fuser Blaze - Fuser Inc.
```

---

## 🐛 Troubleshooting

### "Access Denied" Errors
- Run PowerShell as Administrator (right-click → Run as administrator)
- Some registry paths require elevated privileges

### Execution Policy Blocked the Script
```powershell
# Temporary bypass for current session only
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\PCCheckPro.ps1
```

### Invalid Token Error
- Verify your token matches exactly what was assigned to you
- Check if the token has expired (tokens expire after 1 year)
- Contact an administrator for a new token

### Email Not Sending
- Configure SMTP credentials via environment variable: `PCCHECK_API_KEY`
- Or use `-FromAddress` and `-ToAddress` parameters with standard SMTP

---

## 📜 Version History

See [CHANGELOG.md](./CHANGELOG.md) for detailed release notes.

---

## 🤝 Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](./LICENSE) file for details.

---

## ❓ Support & Questions

For questions, bug reports, or feature requests:
- **GitHub Issues**: https://github.com/YOUR_USERNAME/PCCheckPro/issues
- **Discussions**: https://github.com/YOUR_USERNAME/PCCheckPro/discussions