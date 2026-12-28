# Windows sürümünün zip'ini hazırlar: target\Kapikulu.zip
# Önce exe'leri derleyin: cargo build --release
#
# Yanlış ya da eski dosya dağıtmamak için zip'ten önce şunlara bakıyor:
# exe'lerin sürümü, Visual C++ paketi isteyip istemedikleri ve WinDivert
# dosyalarının resmi 2.2.2 sürümündekilerle aynı olması.
param(
    # WinDivert.dll ve WinDivert64.sys dosyalarının bulunduğu klasör
    [string]$WinDivert = (Join-Path $PSScriptRoot '..\vendor\windivert\x64')
)
$ErrorActionPreference = 'Stop'
$kok = Split-Path $PSScriptRoot -Parent
$derleme = Join-Path $kok 'target\release'
$zip = Join-Path $kok 'target\Kapikulu.zip'

$surum = [regex]::Match((Get-Content (Join-Path $kok 'Cargo.toml') -Raw), '(?m)^version = "([^"]+)"').Groups[1].Value
foreach ($ad in 'kapikulu-tray.exe', 'kapikulu.exe') {
    $exe = Join-Path $derleme $ad
    $v = (Get-Item $exe).VersionInfo.ProductVersion
    if ($v -ne $surum) { throw "$ad eski: sürümü $v, olması gereken $surum. Önce: cargo build --release" }
    $metin = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
    if ($metin -match '(?i)vcruntime\d+\.dll') { throw "$ad Visual C++ paketi istiyor (crt-static kapalı kalmış)." }
}

$ozetler = @{
    'WinDivert.dll'   = 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
    'WinDivert64.sys' = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
}
foreach ($ad in $ozetler.Keys) {
    $h = (Get-FileHash (Join-Path $WinDivert $ad) -Algorithm SHA256).Hash
    if ($h -ne $ozetler[$ad]) { throw "$ad resmi WinDivert 2.2.2 dosyası değil ($h)." }
}

# zip'teki ad -> dosya
$dosyalar = [ordered]@{
    'BENIOKU.txt'          = Join-Path $PSScriptRoot 'BENIOKU.txt'
    'kapikulu-tray.exe'    = Join-Path $derleme 'kapikulu-tray.exe'
    'kapikulu.exe'         = Join-Path $derleme 'kapikulu.exe'
    'WinDivert.dll'        = Join-Path $WinDivert 'WinDivert.dll'
    'WinDivert64.sys'      = Join-Path $WinDivert 'WinDivert64.sys'
    'WinDivert-LISANS.txt' = Join-Path $kok 'vendor\windivert\LICENSE'
}
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
if (Test-Path $zip) { Remove-Item $zip }
$z = [IO.Compression.ZipFile]::Open($zip, 'Create')
try {
    foreach ($ad in $dosyalar.Keys) {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, $dosyalar[$ad], "Kapikulu/$ad", 'Optimal')
    }
} finally {
    $z.Dispose()
}
"$zip"
"sürüm  $surum"
"sha256 $((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower())"
