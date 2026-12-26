$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $expected = @{
        'geoip.dat' = '0E5380F9386523BE10408024796895CF020C723F5983BEB16776EA6DB697ED6A'
        'geosite.dat' = '4ABB2103FB786456108124E82271EA99CA6F9DD109937F33E7181DA614F295BA'
        'xray.exe' = 'AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB'
        'wintun.dll' = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
    }
    foreach ($file in $expected.Keys) {
        if ((Get-FileHash "dist\$file").Hash -ne $expected[$file]) { throw "Unexpected binary: $file" }
    }
    cargo build --release --locked
    if ($LASTEXITCODE) {throw 'Build failed'}
    $version = (cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json).packages.version
    if ($LASTEXITCODE -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid Cargo version' }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $binary = Join-Path $target 'release\zap.exe'
    $resource = (Get-Item $binary).VersionInfo
    if ($resource.FileVersion -ne $version -or $resource.ProductVersion -ne $version) { throw 'Incorrect Zap.exe version' }
    $folder = "Zap-$version-Windows-x64"
    New-Item -ItemType Directory -Force $folder | Out-Null
    Copy-Item $binary "$folder\Zap.exe"
    Copy-Item docs\GUIDE.md "$folder\Zap.md"
    Copy-Item Install.ps1,Zap-Service.ps1,dist\xray.exe,dist\wintun.dll,dist\geosite.dat,dist\geoip.dat,dist\LICENSE,dist\LICENSE-Wintun $folder
    $files = 'Zap.exe','xray.exe','wintun.dll','geosite.dat','geoip.dat','LICENSE','LICENSE-Wintun','Zap.md','Install.ps1','Zap-Service.ps1'
    $hashes = @{}
    foreach ($file in $files) { $hashes[$file] = (Get-FileHash "$folder\$file").Hash }
    @{ version = $version; sha256 = $hashes } | ConvertTo-Json | Set-Content "$folder\package.json" -Encoding ASCII
    & ".\$folder\Install.ps1" -CheckOnly
    $output = Join-Path $target "Zap-$version"
    New-Item -ItemType Directory -Force $output | Out-Null
    $portable = "$output\Zap-$version-Portable-x64.zip"
    $setup = "$output\Zap-$version-Setup-x64.exe"
    tar.exe -a -cf $portable -C $folder @files package.json
    if ($LASTEXITCODE) { throw 'Packaging failed' }

    $metadata = "$output\Version.cs"
    "[assembly: System.Reflection.AssemblyVersion(""$version"")]" | Set-Content $metadata -Encoding ASCII
    $compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    & $compiler /nologo /target:winexe /platform:x64 /codepage:65001 /win32icon:assets\zap.ico `
        /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll `
        /reference:System.Windows.Forms.dll "/resource:$portable,Zap.zip" "/out:$setup" Setup.cs $metadata
    if ($LASTEXITCODE) { throw 'Setup build failed' }
    $check = Start-Process -FilePath $setup -ArgumentList '/verify' -WindowStyle Hidden -Wait -PassThru
    if ($check.ExitCode -ne 0) { throw 'Setup verification failed' }
    Get-FileHash $setup,$portable | ForEach-Object {
        "$($_.Hash.ToLowerInvariant())  $(Split-Path $_.Path -Leaf)"
    } | Set-Content "$output\SHA256SUMS.txt" -Encoding ASCII
    Get-Content "$output\SHA256SUMS.txt"
} finally {
    Pop-Location
}
