param([switch]$Startup, [switch]$NoStartup, [switch]$CheckOnly, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'

$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Zap'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Zap'
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'Zap.lnk'
$login = Join-Path ([Environment]::GetFolderPath('Startup')) 'Zap.lnk'
$exe = Join-Path $root 'Zap.exe'
$files = 'Zap.exe','xray.exe','wintun.dll','geosite.dat','geoip.dat','LICENSE','LICENSE-Wintun','Zap.md','Install.ps1','Zap-Service.ps1'
$managed = $files + 'package.json','Uninstall.ps1'

function Test-ZapPackage($folder) {
    $manifest = Get-Content -LiteralPath (Join-Path $folder 'package.json') -Raw | ConvertFrom-Json
    if ($manifest.version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid Zap version' }
    foreach ($file in $files) {
        $actual = (Get-FileHash -LiteralPath (Join-Path $folder $file)).Hash
        if ($actual -ne $manifest.sha256.$file) { throw "Checksum mismatch: $file" }
    }
    return $manifest.version
}

function Remove-ZapFiles($folder) {
    foreach ($file in $managed) {
        $path = Join-Path $folder $file
        if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    }
    if (!(Get-ChildItem -LiteralPath $folder -Force)) { [IO.Directory]::Delete($folder) }
}

function New-ZapShortcut($path, $argsText) {
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $exe
    $link.Arguments = $argsText
    $link.IconLocation = "$exe,0"
    $link.WorkingDirectory = $root
    $link.Save()
    if (!$argsText) {
        # SLDF_RUNAS_USER on the Start menu shortcut only.
        $bytes = [IO.File]::ReadAllBytes($path)
        $bytes[21] = $bytes[21] -bor 0x20
        [IO.File]::WriteAllBytes($path, $bytes)
    }
}

if ($CheckOnly) {
    Write-Output "Verified Zap $(Test-ZapPackage $PSScriptRoot)"
    return
}
if ($Startup -and $NoStartup) { throw 'Choose either -Startup or -NoStartup.' }
if (Get-Process -Name Zap -ErrorAction SilentlyContinue) {
    Add-Type -AssemblyName System.Windows.Forms
    [void][Windows.Forms.MessageBox]::Show('Quit Zap from the tray first.', 'Zap')
    throw 'Zap is running.'
}
$registered = (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).InstallLocation
if ((Test-Path -LiteralPath $key) -and $registered -ne $root) { throw 'Different installation registered.' }
$exists = Test-Path -LiteralPath $root
if ($exists -and ($registered -ne $root -or ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint))) {
    throw "Unexpected install directory: $root"
}
$shell = New-Object -ComObject WScript.Shell
foreach ($path in $menu,$login) {
    if ((Test-Path -LiteralPath $path) -and $shell.CreateShortcut($path).TargetPath -ne $exe) {
        throw "Unrelated shortcut: $path"
    }
}
if ($Uninstall) {
    if ($PSScriptRoot -ne $root -or $registered -ne $root) { throw 'Use Installed apps to uninstall Zap.' }
    Remove-ZapFiles $root
    [IO.File]::Delete($menu)
    [IO.File]::Delete($login)
    Remove-Item -LiteralPath $key
    return
}

if ($PSScriptRoot -eq $root) { throw 'Run Install.ps1 from a freshly extracted package.' }
$id = [guid]::NewGuid()
$stage = "$root-$id.new"
$backup = "$root-$id.old"
[void][IO.Directory]::CreateDirectory($stage)
try {
    foreach ($file in $files + 'package.json') {
        [IO.File]::Copy((Join-Path $PSScriptRoot $file), (Join-Path $stage $file))
    }
    $version = Test-ZapPackage $stage
    if ($exists) { [IO.Directory]::Move($root, $backup) }
    try {
        [IO.Directory]::Move($stage, $root)
    } catch {
        if ($exists) { [IO.Directory]::Move($backup, $root) }
        throw
    }
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-ZapFiles $stage }
}

if (!(Test-Path -LiteralPath $key)) { [void](New-Item -Path $key -Force) }
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$values = @{
    DisplayName = 'Zap'
    DisplayVersion = $version
    DisplayIcon = $exe
    InstallLocation = $root
    UninstallString = ('"{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}\Install.ps1" -Uninstall' -f $ps, $root)
}
foreach ($name in $values.Keys) { Set-ItemProperty -LiteralPath $key -Name $name -Value $values[$name] }
New-ZapShortcut $menu ''
if ($Startup) { New-ZapShortcut $login '--tray' }
if ($NoStartup) { [IO.File]::Delete($login) }
if ($exists) {
    Remove-ZapFiles $backup
    if (Test-Path -LiteralPath $backup) { Write-Warning "Unrecognized files kept in $backup" }
}
Write-Output "Installed Zap $version in $root"
