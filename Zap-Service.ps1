#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Install','Refresh','Remove')][string]$Action)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ZapTunnel'
$exe = Join-Path $dir 'Zap.exe'
$command = '"' + $exe + '" --service'
$name = 'ZapTunnel'
$service = Get-Service -Name $name -ErrorAction SilentlyContinue
$files = 'Zap.exe','xray.exe','wintun.dll','geosite.dat','geoip.dat','LICENSE','LICENSE-Wintun'

function Save-ZapSnapshot {
    $job = Start-Process -FilePath $exe -ArgumentList '--snapshot' -WindowStyle Hidden -Wait -PassThru
    if ($job.ExitCode -ne 0) { throw 'Could not save snapshot. Check your Zap server and routing settings.' }
}

function Remove-ZapServiceFiles {
    foreach ($file in $files + 'tunnel.bin','tunnel.tmp') {
        [IO.File]::Delete((Join-Path $dir $file))
    }
    if (!(Get-ChildItem -LiteralPath $dir -Force)) { [IO.Directory]::Delete($dir) }
}

if ($Action -eq 'Install') {
    if ($service -or (Test-Path -LiteralPath $dir)) { throw 'ZapTunnel already exists.' }
    & (Join-Path $PSScriptRoot 'Install.ps1') -CheckOnly
    [void](New-Item -ItemType Directory -Path $dir)
    try {
        $acl = Get-Acl -LiteralPath $dir
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $id = [Security.Principal.SecurityIdentifier]::new($sid)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
        }
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $dir -AclObject $acl
        $hashes = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'package.json') | ConvertFrom-Json).sha256
        foreach ($file in $files) {
            $target = Join-Path $dir $file
            [IO.File]::Copy((Join-Path $PSScriptRoot $file),$target)
            if ((Get-FileHash -LiteralPath $target).Hash -ne $hashes.$file) { throw "Corrupt file: $file" }
        }
        Save-ZapSnapshot
        New-Service -Name $name -BinaryPathName $command -DisplayName 'Zap Tunnel' -StartupType Manual
    } catch {
        Remove-ZapServiceFiles
        throw
    }
    return
}
if (!$service -or $service.Status -ne 'Stopped') { throw 'ZapTunnel must exist and be stopped.' }
if ((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name").ImagePath -ne $command -or
    ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected service configuration.' }
if ($Action -eq 'Refresh') { Save-ZapSnapshot; return }
& "$env:SystemRoot\System32\sc.exe" delete $name
if ($LASTEXITCODE) { throw 'Could not remove ZapTunnel.' }
Remove-ZapServiceFiles
