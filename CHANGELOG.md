# Changelog

## [3.4.0] - 2026-11-30

### Added
- Prefetch parsing (Windows 10/11 compressed format): run count, last 8 run times and the files each program loaded. Flags a game that loaded a DLL from Downloads, Desktop, Documents or Temp, and cheat-named DLLs loaded from user folders.
- Amcache: Windows' inventory of programs that have run, with each file's SHA1, including deleted ones.
- Known cheat hashes on the staff site: "Mark as cheat" on any file hash in a report, a `/hashes` page, and every report matched against the list (renamed or deleted files still match).
- Protected-program check: unsigned programs wrapped in VMProtect, Themida, Enigma or Obsidium, or with encrypted code, are flagged, with SHA1 for each.
- Driver install history from System event 7045 (180 days, repeats collapsed): drivers installed from user folders, known abusable drivers, drivers installed and then removed.
- Restart timing: a restart right before the check is flagged, Medium when cheat traces were also found.
- Uploads over the size limit shorten long lists and keep every flagged row.

## [3.3.0] - 2026-11-30

### Added
- Row-level flags with a reason in every evidence section. Sections with flagged rows or settings show a count and open automatically. Flagged rows are highlighted and sorted to the top.
- PCIe: class, link speed and a "does it do its job" check. A network controller with no working network adapter, or an NVMe controller with no drive, is flagged as a likely disguised DMA card. Blank subsystem IDs are also flagged.
- USB: the MAKCU control port ID (WCH CH343, 1A86:55D3) is flagged, and a serial control chip that is the same physical device as a mouse is flagged High (the KMBox / Makcu pattern).
- Monitors: connection type and serial, displays with no model name, and two displays reporting the same identity (a copied EDID).
- BIOS and boot settings: each one says whether it is suspicious when on or off. IOMMU, Secure Boot, TPM, VBS and Memory Integrity are suspicious when OFF; test-signing and kernel debug when ON. Secure Boot off, legacy (CSM) boot and TPM off now raise findings.
- AI aimbot / colorbot traces: the Interception input driver, Python environments that combine screen capture, object detection and input libraries, KMBox / MAKCU control libraries, and game-related detection models (best.pt, .engine, .onnx).
- Hosts file entries that block anti-cheat or game servers.
- HWID spoofer traces: blank SMBIOS UUID and manually overridden MAC addresses, with board serial, MachineGuid and disk serials listed.
- New name rules: fuser brands (Dichen), DMA card brands, SMBIOS editors (AMIDEWIN, DMIEdit), the Clumsy lag switch and WinDivert, EDID / firmware tools (Monitor Asset Manager, Vivado, OpenOCD), trace cleaners (USBOblivion, PrivaZer, BleachBit), MAC changers, Cronus / reWASD, and colorbots.

## [3.2.0] - 2026-11-30

### Added
- DMA protection cross-check. Reads whether the IOMMU (Intel VT-d / AMD-Vi) is on straight from the BIOS's ACPI tables, plus Kernel DMA Protection, VBS, Memory Integrity, Secure Boot, CPU virtualization, TPM, the vulnerable-driver blocklist and the DMA device policy. Weighs them against DMA traces found elsewhere in the scan.
- Hardware history: PCIe and input-box USB devices that were connected before but not during the check, with dates.
- Downloads, present and past: browser download history for Chrome, Edge, Brave, Vivaldi, Opera and Firefox (including leftovers after history was cleared), "downloaded from the internet" marks on files, and registry Open/Save dialog history. Each entry shows the source site and whether the file still exists.
- Registry history: Run box, Explorer address bar, and Open/Save dialog folders per program.

## [3.1.0] - 2026-11-30

### Added
- Reports upload to the PC Check Pro server (https://pccheck-reports.vercel.app) and the player gets a check code to give staff. Staff sign in to list, search, view, download and delete reports.
- Name prompt so staff know whose report it is.
- `-Name` / `PCCHECK_NAME` and `-NoUpload` / `PCCHECK_NOUPLOAD` options.

## [3.0.0] - 2026-11-30

Full rewrite. The 2.0 script did not parse on Windows PowerShell 5.1, and most of its checks could never match.

### Added
- Program-run history from BAM (all users, with last-run times), Prefetch, UserAssist, MuiCache, Compatibility Assistant and AppSwitched, merged into one timeline with on-disk and signer status.
- Detection of programs that ran from user folders and were then deleted.
- Kernel driver checks: drivers loaded from user folders, unsigned running drivers, known abusable drivers used by kdmapper-style loaders.
- DMA hardware checks by vendor ID (Xilinx and other FPGA vendors, FT601 USB bridges) instead of device names.
- Input-box checks (KMBox, Makcu, Arduino-style spoofers) by USB vendor ID, and fuser checks by monitor name.
- Trace-tampering checks: BAM/SysMain disabled, Prefetch off or recently cleared, USN journal off, event logs cleared.
- Boot security: test-signing, disabled integrity checks, kernel debugging, Secure Boot, Memory Integrity.
- Defender: exclusions, HackTool detections, protection turned off, exclusions added.
- `.tlscan` and FPGA firmware file detection.
- Steam and Rainbow Six Siege accounts with profile links.
- HTML report with a verdict, severity-ranked findings and evidence sections, plus JSON.
- Offers to relaunch as administrator, including from the `irm | iex` one-liner.

### Removed
- Token access control (the token list never existed, and the script ran without a token anyway).
- Email delivery. Reports stay on the PC.

## [2.0.0] - 2024-11-29

- Initial release.
