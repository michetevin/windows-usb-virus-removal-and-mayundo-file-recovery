$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
New-Item -ItemType Directory -Path bin -Force | Out-Null
$common = @('/nologo','/optimize+','/r:System.Management.dll','/r:System.Security.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','App.cs','Scanner.cs','History.cs','Vault.cs')
& $csc /main:TestRunner /out:bin\Tests.exe @common Tests.cs VaultTests.cs
if ($LASTEXITCODE) {throw 'Test build failed'}
& .\bin\Tests.exe
if ($LASTEXITCODE) {throw 'Tests failed'}
& $csc /target:winexe /out:bin\MayundoGuard.exe @common
if ($LASTEXITCODE) {throw 'Build failed'}
(Get-FileHash .\bin\MayundoGuard.exe).Hash + '  MayundoGuard.exe' | Set-Content -Encoding ascii bin\SHA256SUMS.txt


