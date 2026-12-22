# MayundoGuard
Portable Windows 11 beta for offline inspection of MAYUNDO and GPLControl. MIT licensed. No installation, administrator privileges, network requests, automatic startup, service or telemetry. Keep Defender enabled. The release is unsigned. Never bypass a security warning.

[Download the portable build and checksum](https://github.com/michetevin/MayundoGuard/releases/tag/v0.2.0-beta.1)

## First inspection
1. Run MayundoGuard-0.2.exe from a trusted local disk. Use **Check PC** for selected startup locations. Only scan with the owner's consent.
2. Enable **Monitor USB** and approve each drive. This polls ready removable drives and tries Windows Storage for USB disks every three seconds while idle. Closing the app ends monitoring. If a drive is missed, use **Scan drive or folder**. Avoid opening shortcuts or scripts. Prefer a dedicated isolated PC for suspect media. This utility cannot block devices or prevent execution by other applications.
3. Review the location on screen and save the report before disconnecting. Check coverage warnings. A clear report is no guarantee. Treat suspicious shortcuts and hidden folders as evidence. Preserve originals. Do not format the drive.
4. Use **Back up document** only for a document you have independently identified and scanned with Defender. Type its full path if hidden. Select a trusted separate disk. This creates a byte-verified .backup file. The utility cannot certify document safety.
5. Select one EXACT match and choose **Quarantine selected**. Approve the specific file. It is rehashed under an exclusive handle, encrypted for this Windows user with DPAPI and verified before removal. A fresh scan follows. Review-only detections, shortcuts and registry entries remain untouched. Check Defender and rescan the PC and drive separately before reuse.
6. **Recover inert copy** writes a new .disabled file. Keep it isolated. Do not open or execute it. An extension does not make malicious bytes safe. The vault stays intact. Keep the same Windows account and profile. The vault and backup preserve primary contents only, not paths, permissions, timestamps or alternate streams. Limit 64 MiB. No overwriting.

## Restoring a nested folder

See the [recovery guide](RECOVERY.md) for the optional Recover.ps1 companion. It creates a private verified backup before moving content out of Explorer\MAYUNDO. The scanner itself never moves a folder.

## Evidence and privacy
Each scan writes a separate UTC text file under %LOCALAPPDATA%\MayundoGuard. Quarantine actions appear in the original report with a random vault filename under Vault. The screen shows local paths. Reports omit paths beyond drive roots, account names, machine IDs, full URLs, document contents and unrelated browsing history. Review hostnames before sharing because they may contain private labels. No uploads. Directory access, antivirus and Windows shell dialogs are subject to Windows settings. Remove reports manually when no longer needed.

Static hosts come from literal HTTP(S) URLs in known files or suspicious scripts and launcher shortcuts. Obfuscation, separate strings, raw addresses and other protocols can evade extraction. Exact host or IP matches in existing DNS Client and Sysmon records are reported separately. Up to seven days, 3000 events, four seconds and 100 matches per channel. No live packet capture or DNS resolution. Disabled or inaccessible logging means evidence may be missing. A DNS lookup does not prove a successful connection or identify the malware as its source.

## Scope
Hashes local files in memory, including hidden content, without retaining ordinary files. Skips linked and offline entries. Limits per scan include 128 MiB per file, 8 GiB total, 100000 entries, depth 64 and 2000 findings. Text heuristics read the first 512 KiB. Archives are not unpacked. Host checks cover selected profile.js paths, Public Libraries, two current-user Run value names and Startup folders. Blank startup commands are ignored. Other accounts, tasks, services, running processes and memory are outside scope. Never rely on this beta alone for containment.

Only two SHA-256 fingerprints qualify for quarantine. See [MAYUNDO research and static audit](AUDIT.md) and [GPLControl sample analysis](https://tools.malwaretips.com/file-scan/3f3e84744c41d44ce8ec2cbbb6e97b837b5ea9e18cadee57781497ad23d80e09). No upstream cleanup code or samples are included.

## Build and test
Run ./build.ps1 in PowerShell from this folder. Uses Windows .NET Framework 4.8 csc, no packages. Tests use synthetic text, a fake shortcut and local encrypted fixtures. No live malware, hardware USB integration or infected-machine testing. Outputs appear in bin. Verify release downloads with Get-FileHash and compare SHA256SUMS.txt.


[Read the anonymized field notes](FIELD-NOTES.md) for the observed USB layout and Defender follow-up.
