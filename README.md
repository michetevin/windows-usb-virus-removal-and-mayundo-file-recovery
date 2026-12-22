# GLP Removal 0.4.1 beta — Windows USB virus removal and MAYUNDO file recovery

[Download GLP-Removal-0.4.1.exe](https://github.com/michetevin/windows-usb-virus-removal-and-mayundo-file-recovery/releases/download/v0.4.1-beta.1/GLP-Removal-0.4.1.exe) · [Checksums](https://github.com/michetevin/windows-usb-virus-removal-and-mayundo-file-recovery/releases/download/v0.4.1-beta.1/SHA256SUMS.txt)

Portable, unsigned Windows 11 utility for MAYUNDO and GPLControl. Only the EXE is needed. No installation, PowerShell, account, background service or automatic startup. Keep Defender enabled. Do not bypass security warnings. Prefer an isolated computer for suspected media.

## Use the app

1. Double-click the EXE from a trusted local disk. Approve **Check PC** or choose No for USB monitoring only. Monitoring runs while the window is open. Approve each drive scan. If a device is missed, select its root with **Scan drive or folder**. Never open suspicious shortcuts.
2. Review findings. Choose **Clean and restore** or accept the prompt that appears for exact matches or supported recovery folders. The confirmation covers the displayed target and actions. Declining leaves the files alone. An ordinary scan saves a local report even if you decline cleanup.
3. Keep the drive connected until verification and rescan finish. Check coverage warnings and any remaining review items. **Windows Security** opens Defender for unresolved detections. A zero count cannot guarantee a clean machine.
4. **Local reports** opens %LOCALAPPDATA%\MayundoGuard. Keep recovery backups until you have independently checked your files. Each cleanup and its rescan share a local report. The **Review & send** button is separate and optional.

## Cleanup safeguards

Only the two exact SHA-256 matches in [Scanner.cs](Scanner.cs) qualify for quarantine. One matches the [published MAYUNDO script](AUDIT.md), the other a [GPLControl sample](https://tools.malwaretips.com/file-scan/3f3e84744c41d44ce8ec2cbbb6e97b837b5ea9e18cadee57781497ad23d80e09). Suspicious names alone never authorize deletion. No upstream batch code is used.

The vault rechecks each file under an exclusive handle and verifies its encrypted Windows DPAPI copy before removal. **Recover inert copy** writes a .disabled file under the same Windows account. Never execute it. Vault and single-document backups support primary content up to 64 MiB. They do not preserve alternate streams, ACLs or full file metadata.

PC cleanup checks selected profile.js and GPLControl paths, startup folders and current-user Helper and GPLControl Run values. Only directly matching plain startup commands are removed after the corresponding exact malware file is quarantined. Their original names and commands are backed up locally using DPAPI. Running processes, services, scheduled tasks and other accounts can require additional cleanup. No blanket process termination or registry deletion.

Windows Defender exposes a global removal operation. The app only requests it after quarantine when the sole active detection is Packunwan with matching file resources and it rechecks the active list. The list can change concurrently. Other alerts and permissions problems require Windows Security. History remains intact.

## Built-in folder recovery

USB root scans support FAT32 and exFAT with a single MAYUNDO or Explorer\MAYUNDO folder. A private Recovery-* folder contains Files and private-checksums.txt. The backup includes personal files and must never be shared. Allow enough free space on the PC. The app verifies the local backup, moves top-level entries without overwriting, checks restored SHA-256 values and removes only empty wrappers. It preserves the directory structure and existing hidden flags. The companion script from the older [recovery guide](RECOVERY.md) is optional.

Unsupported file types, unrecognized folder settings, name conflicts, unreadable files, multiple layouts, missing space or drive changes can block recovery. Consult [Recovery.cs](Recovery.cs) for allowed extensions. File types and byte verification cannot establish safety. Use a stable drive with no concurrent writers. Multiple moves are not atomic. On interruption, keep both copies and compare the remaining source and root with the private backup before retrying. Scan restored documents with Defender before use.

## Local logs and optional sharing

The app uses no network service for detection. It checks existing DNS Client and Sysmon logs for exact matches to literal hosts from flagged files. Up to seven days, 3000 events, four seconds and 100 matches per channel. A URL or DNS event cannot prove malicious contact. It never resolves sample domains. Reports omit ordinary filenames and unrelated DNS history. Local file paths appear on screen. [Field notes](FIELD-NOTES.md)

For sharing, select a local .review.json file and inspect the exact JSON. **Keep local** is the default. **Send this report once** sends a single HTTPS POST to https://glp-removal.innova.bi/api/v1/reports without redirects. Consent applies to that summary only. No automatic uploads, connectivity checks, queued retries, raw logs, device identifiers, usernames, documents or samples. Static hostnames may be sensitive. The receiving service sees the source IP. If delivery is unconfirmed, the file stays local. A later manual retry could duplicate a submission.

Summaries contain version, UTC timestamp, scope, processing status and at most 16 findings with family, SHA-256 and up to four static hosts each. Version 0.4 also previews and shares matching DNS and connection flags, never raw events. Processed means actions ran. Consult the local rescan for the final state. The live Cloudflare Worker stores accepted summaries privately for 30 days from receipt. Local copies remain until you delete them. Versions before 0.3.1 cannot upload to this endpoint. See [deployment details](REPORTING.md).

## Limits and development

The scanner reads local file contents without running them. Per scan limits include 128 MiB per file, 8 GiB total, 100000 entries, 64 levels and 2000 findings. Text checks inspect up to 512 KiB. No archive unpacking. Reparse and offline entries are skipped. Removable and Windows Storage USB volumes are polled every three seconds while idle. The tool does not prevent execution by other programs.

Developers can run ./build.ps1 with PowerShell 7 on Windows and .NET Framework 4.8 csc. Inert tests cover hashes, quarantine safeguards, two folder layouts, collisions, hidden attributes, unreviewed types, report filtering and startup matching. No live malware execution. The 0.3 workflow has not yet been tested on physical infected media.

The optional Node 22+ reference receiver uses REVIEW_DIRECTORY outside the web root and listens on loopback port 8787. Run node receiver-test.mjs for an isolated synthetic test. For hosting, configure HTTPS, request rate and size limits, retention, private filesystem permissions and access control. Treat submissions as untrusted and never visit submitted hostnames.




