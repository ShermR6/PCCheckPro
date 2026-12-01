# Changelog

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
