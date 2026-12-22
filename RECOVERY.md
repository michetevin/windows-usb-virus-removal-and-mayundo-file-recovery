# Recovering a nested Explorer\MAYUNDO folder

A folder name alone cannot establish infection. This optional companion script supports one observed arrangement on a FAT32 USB disk. Use a trusted Windows PC and keep Defender enabled. Close files and apps using the drive. Do not browse it through Explorer or run its contents. Never execute a file to obtain network evidence.

1. Scan the entire drive. Preserve the report locally. Quarantine confirmed malware, then rescan. Stop if unknown executable content or active malware remains. Check Windows Security for unresolved alerts. A previous scan result can be stale.
2. Verify the drive letter and select a fresh private folder on a separate internal disk with enough space. Do not use a repository or a synced folder. The backup contains personal files and a private manifest of names, hashes and attributes. Never upload either. Use a trusted, unmodified backup throughout.
3. Run the commands below separately from the release directory in PowerShell. Replace E with the correct USB letter. Only run Restore after confirming the counts, reviewing the data and authorizing the moves. The backup step is read-only on the USB. The portable scanner never invokes these commands automatically.

~~~powershell
$dest = Join-Path $env:LOCALAPPDATA ('MayundoGuard\Backup-' + [guid]::NewGuid())
.\Recover.ps1 -Drive E -Backup $dest -Stage Backup
.\Recover.ps1 -Drive E -Backup $dest -Stage Restore
.\Recover.ps1 -Drive E -Backup $dest -Stage Verify
~~~

Backup computes SHA-256 while streaming each file and checks the local copy. Restore checks backup hashes, volume identity, inventory, allowed extensions and all top-level conflicts before moving entries to the root on the same USB volume. It preserves hierarchy and hidden attributes. Only empty wrapper directories are removed after verification. Verify compares restored data against the manifest. Keep the backup until independently satisfied.

The script is designed for a stable, offline drive with no concurrent writes. Stop on errors. Multiple moves are not atomic. If interrupted, keep the drive and backup intact, compare the root and original directory against the private manifest, and recover missing files individually without overwriting. The Files directory mirrors the original content. Do not blindly repeat Restore. File extensions and hash consistency do not guarantee safe content. The tool does not repair damaged files, decrypt files or certify documents. Unsupported file types require manual review. Do not bypass script execution policies.

## Defender alert handling

If a quarantined executable is still listed as active, compare the exact threat, path and timestamp with Defender Protection History. Use the specific threat's remediation action and verify the resulting status and event log. Do not allow-list it, clear history or disable security. The scanner leaves Defender controls to the operator.
