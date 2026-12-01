# PC Check Pro

A read-only Windows check for cheat software, DMA cheat hardware, input-spoofing boxes and trace cleaning. Run it, and it uploads a report for staff to review and gives you a check code to hand over. A copy is also saved to your Desktop.

It changes nothing and deletes nothing on your PC.

## Run it

Open PowerShell and paste:

```powershell
irm https://raw.githubusercontent.com/ShermR6/PCCheckPro/main/PCCheckPro.ps1 | iex
```

It asks to reopen as administrator. Say yes: without admin it can't read Windows' program-run history (BAM, Prefetch) or boot settings, and the report will say the check was limited.

It asks for your Discord or in-game name, runs the check, uploads the report and shows a six-character **check code**. Give that code to the staff member who asked for the check.

The report also opens in your browser, and two files are saved on your Desktop:

- `PCCheck_<PC name>_<date>.html` is the report to share.
- `PCCheck_<PC name>_<date>.json` has the same data in machine-readable form.

A typical run takes 15 to 60 seconds.

## What it checks

| Area | What it looks at | What gets flagged |
|---|---|---|
| Program-run history | BAM, Prefetch, UserAssist, MuiCache, Compatibility Assistant, AppSwitched | Cheat, injector, spoofer, loader and macro names; programs run from user folders and then deleted |
| Files | Desktop, Downloads, Documents, Temp, AppData, ProgramData, other drives (shallow) | Cheat-named files, `.tlscan` files, FPGA firmware files, unsigned `.sys` drivers in user folders |
| Recent files and Recycle Bin | RecentDocs, Recent shortcuts, Recycle Bin item names | Cheat-named or `.tlscan` items |
| Running and installed programs | Process list, Uninstall registry keys | Cheat tools, macro tools, debuggers |
| Kernel drivers | Every registered driver, signature of every running one | Drivers loaded from user folders, unsigned drivers, known abusable drivers used by kdmapper-style loaders |
| DMA hardware | PCIe devices, USB devices | Xilinx/FPGA devices, FT601 USB bridges, devices Windows can't drive |
| Input boxes | USB vendor IDs | CH340/CH9329, CP210x, Arduino, ESP32 and similar chips used to build KMBox/Makcu-style boxes |
| Fusers | Monitor names | Displays named like a fuser |
| Hardware history | Every PCIe and input-box USB device Windows has seen, with first-install, last-connected and removal dates | An FPGA, FT601 or KMBox-type device that was plugged in before but unplugged for the check |
| DMA protection (BIOS) | IOMMU (Intel VT-d / AMD-Vi, read from the BIOS's ACPI tables), Kernel DMA Protection, VBS, Memory Integrity, Secure Boot, CPU virtualization, TPM, vulnerable-driver blocklist, DMA device policy | Cross-checked against DMA traces: IOMMU off plus DMA traces is High, every protection off is Medium, IOMMU off alone is Low |
| Downloads | Chrome, Edge, Brave, Vivaldi, Opera and Firefox download history (including rows left behind after history was cleared), the "downloaded from the internet" mark on files still on disk, and the registry's Open/Save dialog history | Cheat-named runnable files (exe, dll, scripts, archives, firmware), with the site they came from and whether they've since been deleted |
| Registry history | Run box (Win+R), Explorer address bar, which program last used an Open/Save dialog in which folder | Cheat-named entries |
| Prefetch (parsed) | Run count, last 8 run times and every file each program loaded | A game that loaded a DLL from Downloads, Desktop, Documents or Temp (injection); cheat-named DLLs loaded from user folders |
| Amcache | Windows' inventory of programs that have run, with each file's SHA1, kept even after the file is deleted | Cheat-named programs, and any SHA1 staff marked as a known cheat (renaming doesn't help) |
| Protected programs | PE sections and code randomness of programs in user folders | Unsigned programs wrapped in VMProtect, Themida, Enigma or Obsidium (how paid loaders ship), or with encrypted code |
| Driver installs | Every driver install in the last 180 days (System event 7045), with install counts | Drivers installed from user folders, known abusable drivers, drivers installed and then removed |
| Restart timing | Minutes since the last restart | A restart right before the check, Medium when cheat traces were also found |
| Disguised DMA cards | Every PCIe device's class, link and child devices | A "network card" with no working network adapter, an NVMe controller with no drive, a device Windows cannot run, blank subsystem IDs |
| KMBox / Makcu | USB IDs and which devices share one physical box | MAKCU's CH343 control port, and any serial control chip that is the same physical device as a mouse |
| Fusers | Monitor name, maker, serial, connection | Fuser names, displays with no model name, two displays with the same identity (copied EDID) |
| AI aimbots / colorbots | Interception driver, Python environments, model files, hosts file | Screen capture + object detection + input libraries together, KMBox / MAKCU libraries, game-related YOLO models, hosts entries blocking anti-cheat |
| HWID spoofers | SMBIOS UUID, MAC overrides, board and disk serials, MachineGuid | Blank UUID, overridden MAC, SMBIOS editors and MAC changers in run history |
| Boot security | bcdedit, Secure Boot, Memory Integrity | Test-signing, disabled integrity checks, kernel debugging |
| Trace tampering | BAM and SysMain services, Prefetch setting and history, USN journal, event logs | Disabled tracing, cleared Prefetch, cleared event logs |
| Defender | Status, exclusions, detections, settings changes | Exclusions for cheat folders or whole drives, HackTool detections, protection turned off |
| Accounts | Rainbow Six Siege profile folders, Steam logins | Listed with profile links (not scored) |

## Reading the report

Each finding has a severity:

- **Critical:** strong cheat indicator, such as an FPGA device on the PCIe bus, a `.tlscan` file, or DMA/KMBox software.
- **High:** a cheat-named program that ran or exists, test-signing, a cleared event log, a broad Defender exclusion.
- **Medium:** worth a question, such as a loader/macro tool, an unsigned driver, Defender turned off, or a cleared Prefetch.
- **Low:** usually innocent, such as debuggers, common abusable drivers (MSI Afterburner, RGB tools), or a deleted program from Downloads.

Inside each section, flagged rows and settings are highlighted with a reason, sorted to the top, and the section opens on its own.

BIOS settings, read the right way round: **IOMMU (VT-d / AMD-Vi), Secure Boot, TPM, VBS and Memory Integrity are suspicious when OFF.** A DMA card can only read game memory freely with the IOMMU off, and FACEIT and Vanguard require these on. Test-signing and kernel debugging are suspicious when ON. CPU virtualization (VT-x / SVM) is neutral. Kernel DMA Protection being off is normal on desktops.

The verdict is the highest severity found: **FLAGGED** (critical), **SUSPICIOUS** (high), **REVIEW** (medium) or **CLEAN**.

Findings are leads, not proof. Files can be renamed, hardware can be spoofed, and things like AutoHotkey or MSI Afterburner have normal uses. Read the evidence and ask about it before deciding anything.

## For staff: viewing reports

Reports land at https://pccheck-reports.vercel.app. Sign in with the staff password to see every report, newest first, with the code, name, PC, verdict and finding counts. Search by code or name, open a report for the full evidence, download its JSON, or delete it.

**Known cheat hashes.** In a report's Amcache or Executables section, press **Mark as cheat** next to a file you've confirmed is a cheat. Its SHA1 goes on the list at `/hashes`, and every report (old and new) that contains that file is flagged as a known cheat with verdict FLAGGED, even if the file was renamed or deleted. You can also add hashes by hand on `/hashes`.

The service code is in [`server/`](server/): Vercel functions with private Vercel Blob storage. Reports are rendered from their JSON on the server; uploaded HTML is never stored or shown. To change the password, update `ADMIN_PASSWORD` in the Vercel project settings and redeploy, which signs everyone out.

## Options

When you run it as a downloaded file:

```powershell
.\PCCheckPro.ps1 -Days 14 -OutDir C:\Reports -NoOpen -Yes
```

For the one-liner, set the same options as environment variables first:

```powershell
$env:PCCHECK_DAYS = 14; irm https://raw.githubusercontent.com/ShermR6/PCCheckPro/main/PCCheckPro.ps1 | iex
```

| Option | Env var | Default | Meaning |
|---|---|---|---|
| `-Days` | `PCCHECK_DAYS` | 30 | How far back the program timeline and event-log checks look |
| `-OutDir` | `PCCHECK_OUTDIR` | Desktop | Where the report is saved |
| `-NoOpen` | `PCCHECK_NOOPEN=1` | off | Don't open the report when done |
| `-Yes` | `PCCHECK_YES=1` | off | Skip the start prompt, the name prompt and elevation |
| `-Name` | `PCCHECK_NAME` | asked | Name shown to staff with the report |
| `-NoUpload` | `PCCHECK_NOUPLOAD=1` | off | Keep the report local only |

## Limits

- The uploaded report comes straight from the scan, so editing the Desktop copy changes nothing staff see. A determined player could still run a modified copy of the script, so screen-share important checks.
- DMA cards with custom firmware can impersonate ordinary devices, so a clean hardware section doesn't rule DMA out.
- It only reads what Windows records. A fresh Windows install or a second PC leaves little to find.

## Requirements

Windows 10 or 11 with Windows PowerShell 5.1 (built in) or PowerShell 7.

## License

MIT. See [LICENSE](LICENSE).
