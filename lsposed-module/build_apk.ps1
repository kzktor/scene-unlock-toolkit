# build_apk.ps1 -- build the LSPosed module APK without Gradle.
# Requires Android SDK (build-tools + platforms/android-34) and JDK 11.
# NOTE: keep this file ASCII-only; Windows PowerShell 5.1 mis-parses UTF-8
#       comments that carry no BOM.
#
# Usage: powershell -ExecutionPolicy Bypass -File build_apk.ps1
# Output: dist\SceneUnlockLSP-alpha1.apk

param(
    [string]$Sdk   = "D:\Android\Sdk",
    [string]$Jdk   = "C:\Program Files\Java\jdk-11.0.32.1",
    [string]$Build = "34.0.0",
    [string]$Out   = "dist\SceneUnlockLSP-alpha1.apk",
    [string]$VerCode = "106",
    [string]$VerName = "1.7-alpha1"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$bt   = Join-Path $Sdk "build-tools\$Build"
$plat = Join-Path $Sdk "platforms\android-34\android.jar"
$javac = Join-Path $Jdk "bin\javac.exe"
$keytool = Join-Path $Jdk "bin\keytool.exe"

foreach ($p in @($javac, $plat, $bt)) {
    if (-not (Test-Path $p)) { throw "not found: $p" }
}

$stage = Join-Path $root ".build"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path "$stage\classes","$stage\dex","$stage\res","$stage\gen" | Out-Null

# 1) compile resources
& "$bt\aapt2.exe" compile --dir "app\src\main\res" -o "$stage\res.zip"
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }

# 2) build the legacy Xposed stubs from source.
#    (the committed xposed-stubs.jar is Java 21 class files, javac 11 cannot read them)
$stubSrc = Get-ChildItem -Recurse -Filter *.java -Path "stubs\src" | ForEach-Object { $_.FullName }
if (-not $stubSrc) { throw "stubs/src not found" }
New-Item -ItemType Directory -Force -Path "$stage\stubcls" | Out-Null
& $javac -encoding UTF-8 -nowarn -source 8 -target 8 -classpath $plat -d "$stage\stubcls" $stubSrc
if ($LASTEXITCODE -ne 0) { throw "stub javac failed" }
$stubsJar = "$stage\xposed-stubs.jar"
& (Join-Path $Jdk "bin\jar.exe") cf $stubsJar -C "$stage\stubcls" de

# 3) compile the module
$src = Get-ChildItem -Recurse -Filter *.java -Path "app\src\main\java" | ForEach-Object { $_.FullName }
& $javac -encoding UTF-8 -source 11 -target 11 -nowarn -classpath "$plat;$stubsJar" -d "$stage\classes" $src
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# 4) dex
$cls = Get-ChildItem -Recurse -Filter *.class -Path "$stage\classes" | ForEach-Object { $_.FullName }
& "$bt\d8.bat" --release --min-api 26 --lib $plat --output "$stage\dex" $cls
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

# 5) generate manifest with package + version
$manPath = "$stage\AndroidManifest.xml"
$manText = [System.IO.File]::ReadAllText("$root\app\src\main\AndroidManifest.xml")
$manText = $manText.Replace('<manifest ', '<manifest android:versionCode="' + $VerCode + '" android:versionName="' + $VerName + '" ')
$manText = $manText.Replace('xmlns:android="http://schemas.android.com/apk/res/android"', 'xmlns:android="http://schemas.android.com/apk/res/android" package="com.hu.sceneunlock"')
[System.IO.File]::WriteAllText($manPath, $manText, (New-Object System.Text.UTF8Encoding($false)))

# 6) link resources + assets
#    NOTE: -A must use forward slashes, otherwise aapt2 bakes backslashes into
#    the asset entry names ("assets/scene_patch\repatch.sh") and Java's
#    ZipInputStream on the device will not match "assets/scene_patch/".
& "$bt\aapt2.exe" link -o "$stage\base.apk" -I $plat --manifest $manPath -A "app/src/main/assets" `
    --min-sdk-version 26 --target-sdk-version 34 --java "$stage\gen" "$stage\res.zip"
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

# 7) add classes.dex (stored, not deflated)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$apkPath = "$stage\packed.apk"
Copy-Item "$stage\base.apk" $apkPath -Force
$zip = [System.IO.Compression.ZipFile]::Open($apkPath, 'Update')
$entry = $zip.CreateEntry("classes.dex", [System.IO.Compression.CompressionLevel]::NoCompression)
$stream = $entry.Open()
$bytes = [System.IO.File]::ReadAllBytes("$stage\dex\classes.dex")
$stream.Write($bytes, 0, $bytes.Length)
$stream.Close()
$zip.Dispose()

# 8) align + sign
& "$bt\zipalign.exe" -f -p 4 $apkPath "$stage\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

$ks = "$root\dist\sceneunlock.jks"
if (-not (Test-Path $ks)) {
    New-Item -ItemType Directory -Force -Path "$root\dist" | Out-Null
    & $keytool -genkeypair -keystore $ks -alias sceneunlock -storepass sceneunlock `
        -keypass sceneunlock -keyalg RSA -keysize 2048 -validity 10000 `
        -dname "CN=SceneUnlockLSP" 2>&1 | Out-Null
}
$target = Join-Path $root $Out
New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
& "$bt\apksigner.bat" sign --ks $ks --ks-pass pass:sceneunlock --key-pass pass:sceneunlock --out $target "$stage\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

& "$bt\apksigner.bat" verify --print-certs $target | Select-Object -First 3
Write-Host ""
Write-Host ("OK -> " + $target + "  (" + (Get-Item $target).Length + " bytes)")
