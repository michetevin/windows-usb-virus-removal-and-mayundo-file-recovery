# Synthetic local fixture. Never points the recovery code at a real USB.
$ErrorActionPreference='Stop'
$testDir=Join-Path $env:TEMP ('MayundoGuard-'+[Guid]::NewGuid().ToString('N'))
$testRoot=Join-Path $testDir 'USB'
$testBackup=Join-Path $testDir 'Backup'
$src=Join-Path $testRoot 'Explorer\MAYUNDO'
[IO.Directory]::CreateDirectory((Join-Path $src 'Notes')) | Out-Null
[IO.File]::WriteAllText((Join-Path $src 'Notes\one.txt'),'fixture')
[IO.File]::WriteAllText((Join-Path $src 'top.txt'),'second')
function Get-Disk { [pscustomobject]@{BusType=$script:testBus} }
function Get-Partition {param($DriveLetter) $script:testBus=if($DriveLetter -eq 'Z'){'USB'}else{'NVMe'}; 1}
function Get-Volume {param($DriveLetter) [pscustomobject]@{UniqueId='fixture';FileSystem='FAT32';SizeRemaining=1GB}}
$text=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Recover.ps1')
$line='$root=$Drive+' + "':\'"
if(!$text.Contains($line)){throw 'Fixture root substitution failed.'}
$run=[scriptblock]::Create($text.Replace($line,'$root=$testRoot'))
& $run Z $testBackup Backup
[IO.File]::WriteAllText((Join-Path $testRoot 'top.txt'),'conflict')
function Assert-Blocked([string]$expected){
    try {& $run Z $testBackup Restore}
    catch {if($_.Exception.Message.Contains($expected)){return}; throw}
    throw 'Unsafe restore.'
}
Assert-Blocked 'Destination conflict'
if([IO.File]::ReadAllText((Join-Path $testRoot 'top.txt')) -ne 'conflict'){throw 'Overwrite.'}
[IO.File]::Move((Join-Path $testRoot 'top.txt'),(Join-Path $testDir 'saved.txt'))
[IO.File]::WriteAllText((Join-Path $testBackup 'Files\top.txt'),'changed')
Assert-Blocked 'Verification failed'
[IO.File]::WriteAllText((Join-Path $testBackup 'Files\top.txt'),'second')
& $run Z $testBackup Restore
& $run Z $testBackup Verify
if((Test-Path $src) -or [IO.File]::ReadAllText((Join-Path $testRoot 'Notes\one.txt')) -ne 'fixture'){throw 'Recovery failed.'}
'Recovery tests passed.'
