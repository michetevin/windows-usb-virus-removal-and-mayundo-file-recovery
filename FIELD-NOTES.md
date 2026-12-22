# USB recovery field notes

## What we observed

A USB root executable named USB-Explorer.exe matched the [known GPLControl fingerprint](https://tools.malwaretips.com/file-scan/3f3e84744c41d44ce8ec2cbbb6e97b837b5ea9e18cadee57781497ad23d80e09). Defender called the same path PUA:Win32/Packunwan. The volume contained a nested Explorer\MAYUNDO directory holding user data. The folder name alone does not prove a particular malware family created it. No JavaScript sample from the upstream analysis was confirmed.

The only readable HTTP hostname extracted was schemas.microsoft.com. This is consistent with an XML namespace. Do not block a domain or infer a command server from a string alone. No matching retained DNS events established contact. Connection history was incomplete.

## Recovery sequence

1. Confirm the exact hash and preserve the read-only report. The scanner quarantined the matching executable and verified its encrypted copy. A second full drive scan found no exact matches or read warnings.
2. Defender still marked the original path active. Only that resource was associated with the sole active threat. The remediation command reported an error, but Defender event 1117 subsequently recorded success and the active flag cleared. Always recheck both results. Avoid blanket removal when other detections are present.
3. Make a separate local backup with per-file SHA-256 verification. Check all destination names before moving anything. Preserve normal hidden attributes, including Office lock files. Never apply recursive attribute changes across the volume.
4. Move the original entries to the root, verify them against the private manifest, and remove only empty wrapper directories. See [the recovery procedure](RECOVERY.md).

No personal paths, filenames, private manifests, documents, raw event logs or malware samples are included here. The application sends no incident data to GitHub. This note is a manually written summary.
