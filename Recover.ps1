# Run with Windows PowerShell 5.1 or PowerShell 7 on Windows.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z]$')][string]$Drive,
    [Parameter(Mandatory)][string]$Backup,
    [ValidateSet('Backup','Restore','Verify')][string]$Stage='Backup'
)
$ErrorActionPreference='Stop'
$root=$Drive+':\'
$volume=Get-Volume -DriveLetter $Drive
$disk=Get-Partition -DriveLetter $Drive | Get-Disk
if($disk.BusType -ne 'USB' -or $volume.FileSystem -ne 'FAT32'){throw 'Requires a FAT32 USB volume.'}
if($Backup -notmatch '^[A-Za-z]:\\' -or $Backup.Substring(2).Contains(':')){throw 'Choose an absolute local backup path.'}
$Backup=[IO.Path]::GetFullPath($Backup)
$targetDrive=$Backup.Substring(0,1)
if((Get-Partition -DriveLetter $targetDrive | Get-Disk).BusType -notin 'NVMe','SATA','ATA','RAID','SAS'){throw 'Use an internal backup disk.'}
for($p=$Backup;$p;$p=[IO.Path]::GetDirectoryName($p)){
    if((Test-Path -LiteralPath $p) -and ([IO.File]::GetAttributes($p) -band 1024)){throw 'Linked backup location.'}
}
$source=Join-Path $root 'Explorer\MAYUNDO'
$data=Join-Path $Backup 'Files'
$manifest=Join-Path $Backup 'private-manifest.xml'
if($Stage -ne 'Verify'){
    foreach($dir in @((Split-Path $source),$source)){
        if([IO.File]::GetAttributes($dir) -band 1024){throw 'Unsupported linked folder.'}
    }
}
if(Test-Path -LiteralPath (Join-Path $root 'USB-Explorer.exe')){throw 'Quarantine the executable and rescan first.'}
function Get-SafeTree([string]$Path){
    foreach($entry in Get-ChildItem -LiteralPath $Path -Force){
        if($entry.Attributes -band 1024){throw 'Linked entry detected.'}
        $entry
        if($entry.PSIsContainer){Get-SafeTree $entry.FullName}
    }
}
function Assert-Match([string]$Path,$Record){
    if([IO.File]::GetAttributes($Path) -band 1024){throw 'Linked file.'}
    if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Record.Hash){throw 'Verification failed. Stop and preserve both copies.'}
}
if($Stage -eq 'Backup'){
    if(Test-Path -LiteralPath $Backup){throw 'Backup must be a new directory.'}
    $items=@(Get-SafeTree $source)
    if(!$items.Count){throw 'Empty source.'}
    $total=($items | Where-Object {!$_.PSIsContainer} | Measure-Object Length -Sum).Sum
    if((Get-Volume -DriveLetter $targetDrive).SizeRemaining -lt ($total+100MB)){throw 'Insufficient space.'}
    [IO.Directory]::CreateDirectory($data) | Out-Null
    $buffer=New-Object byte[] 1048576
    $records=foreach($item in $items){
        $rel=$item.FullName.Substring($source.Length+1)
        $dest=Join-Path $data $rel
        $record=[pscustomobject]@{Relative=$rel;Folder=$item.PSIsContainer;Hash='';Attributes=[int]$item.Attributes}
        if($item.PSIsContainer){[IO.Directory]::CreateDirectory($dest) | Out-Null}
        else {
            $stream=[IO.File]::OpenRead($item.FullName)
            $sha=[Security.Cryptography.SHA256]::Create()
            try {
                $out=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
                try {
                    while(($n=$stream.Read($buffer,0,$buffer.Length)) -gt 0){
                        $null=$sha.TransformBlock($buffer,0,$n,$null,0)
                        $out.Write($buffer,0,$n)
                    }
                    $out.Flush($true)
                    $null=$sha.TransformFinalBlock($buffer,0,0)
                    $record.Hash=[BitConverter]::ToString($sha.Hash).Replace('-','')
                } finally {$out.Dispose()}
            } finally {$stream.Dispose();$sha.Dispose()}
            Assert-Match $dest $record
            [IO.File]::SetLastWriteTimeUtc($dest,$item.LastWriteTimeUtc)
            [IO.File]::SetAttributes($dest,$item.Attributes)
        }
        $record
    }
    [pscustomobject]@{Volume=$volume.UniqueId;Entries=$records;Bytes=$total} | Export-Clixml -LiteralPath $manifest -NoClobber
    "Verified $(@($records | Where-Object {!$_.Folder}).Count) files, $total bytes. No USB changes."
    return
}
if([IO.File]::GetAttributes($manifest) -band 1024 -or [IO.File]::GetAttributes($data) -band 1024){throw 'Linked backup.'}
$plan=Import-Clixml -LiteralPath $manifest
if($plan.Volume -ne $volume.UniqueId -or !$plan.Volume){throw 'Different volume.'}
$entries=@($plan.Entries)
$index=@{}
foreach($record in $entries){
    $rel=[string]$record.Relative
    if(!$rel -or $rel -match '[:/]|(^|\\)(\.{1,2}|)(\\|$)|[ .](\\|$)' -or $index.ContainsKey($rel)){throw 'Invalid manifest path.'}
    $index.Add($rel,$record)
}
$top=@($entries | Where-Object {!$_.Relative.Contains('\')})
if(!$top.Count){throw 'No recovery entries.'}
function Test-Inventory([string]$Base,[switch]$CheckHashes){
    $found=0
    foreach($item in Get-SafeTree $Base){
        $relative=$item.FullName.Substring($Base.TrimEnd('\').Length+1)
        $r=$index[$relative]
        if(!$r -or $r.Folder -ne $item.PSIsContainer){throw 'Inventory changed.'}
        if(!$item.PSIsContainer){
            if($item.Extension -notin '.cr2','.jpg','.jpeg','.png','.pdf','.docx','.xlsx','.pptx','.txt','.tmp','.device','.ini'){throw 'Unreviewed file type. Stop for manual review.'}
            if($CheckHashes){Assert-Match $item.FullName $r}
        }
        $found++
    }
    if($found -ne $entries.Count){throw 'Missing entries.'}
}
if($Stage -eq 'Restore'){
    Test-Inventory $data -CheckHashes
    Test-Inventory $source
    foreach($entry in $top){
        if(Test-Path -LiteralPath (Join-Path $root $entry.Relative)){throw 'Destination conflict. No moves attempted.'}
    }
    foreach($entry in $top){
        $from=Join-Path $source $entry.Relative
        $to=Join-Path $root $entry.Relative
        if($entry.Folder){[IO.Directory]::Move($from,$to)}
        else{[IO.File]::Move($from,$to)}
    }
    'Moved top-level entries without overwriting. Verifying USB contents.'
}
foreach($entry in $entries){
    $path=Join-Path $root $entry.Relative
    $attr=[IO.File]::GetAttributes($path)
    if(($attr -band 1024) -or ([bool]($attr -band 16) -ne $entry.Folder)){throw 'Unexpected object.'}
    if(!$entry.Folder){Assert-Match $path $entry}
}
if($Stage -eq 'Restore'){
    foreach($wrapper in @($source,(Split-Path $source))){
        if([IO.Directory]::Exists($wrapper) -and ![IO.Directory]::GetFileSystemEntries($wrapper).Length){
            [IO.Directory]::Delete($wrapper,$false)
        }
    }
}
"Verified $(@($entries | Where-Object {!$_.Folder}).Count) files, $($plan.Bytes) bytes on USB."

