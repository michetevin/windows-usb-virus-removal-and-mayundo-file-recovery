# MAYUNDO source audit

Reviewed Gedeon Tchibanvunya's repository at revision a924a52c7ad67c8758083300c8f53c8fdfca3f54. This was a static review of the published analysis and selected cleanup operations. No malware or upstream batch file was executed. [Repository snapshot](https://github.com/GedeonTch/MAYUNDO-MALWARE-ANALYSIS/tree/a924a52c7ad67c8758083300c8f53c8fdfca3f54)

## Cleanup risks

| Batch line | Observed behavior | Impact |
| --- | --- | --- |
| 305 | Forcibly terminates every accessible wscript.exe process | Interrupts unrelated scripts and can lose work |
| 310 | Deletes the current user's Run value named Helper | Removes legitimate startup configuration if the value belongs to another application |
| 420 | Recursively clears hidden, system and read-only attributes on the selected volume | Alters unrelated files and directories, including intentionally hidden data |

Each command discards its diagnostic output. A success message alone cannot establish that cleanup succeeded. [Reviewed batch file](https://github.com/GedeonTch/MAYUNDO-MALWARE-ANALYSIS/blob/a924a52c7ad67c8758083300c8f53c8fdfca3f54/winGuardian/winGuardian.bat#L305)

## Detection architecture

The author's observed sample has SHA-256 1c98dcb9fd0181016e50a12eba10a4c51202b6a9c977c0f70d083d7e9501fcec. Treat a digest match as evidence for that exact sample. Report root start.js, host profile.js, associated lock files, shortcut patterns and the Helper startup command as contextual evidence. A filename alone cannot establish infection. Changed samples may evade the exact digest. [Published observations](https://github.com/GedeonTch/MAYUNDO-MALWARE-ANALYSIS/blob/a924a52c7ad67c8758083300c8f53c8fdfca3f54/README.md)

Run discovery with ordinary user privileges. Read candidate files as data and inspect shortcut metadata without launching shortcuts. Bound reads, skip reparse points, and record inaccessible paths as coverage gaps. Keep host findings distinct from findings on each removable volume. If remediation is implemented, require selection and revalidation of the specific evidence immediately before modification. Preserve an off-volume recovery copy and a record of original state.

## Licensing

The reviewed tree contains no dedicated license file. Its README labels the analysis TLP:WHITE. That label concerns sharing. This review identified no explicit grant to redistribute the cleaner under an open-source license. Use independently written scanner code and credit the published observations. [Repository tree](https://github.com/GedeonTch/MAYUNDO-MALWARE-ANALYSIS/tree/a924a52c7ad67c8758083300c8f53c8fdfca3f54)
