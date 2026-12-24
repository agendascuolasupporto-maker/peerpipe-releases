param([ValidateSet("status","test","build-android","build-windows","build-web","deploy-web","verify","clean")][string]$Action="status",[string]$Version="1.0.0",[string]$Repo="agendascuolasupporto-maker/peerpipe-releases",[string]$PagesProject="peerpipe",[string]$PagesBranch="master",[switch]$DeepClean)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$appDir = Join-Path $root "app_flutter"
$plDir = Join-Path $root "portable_launcher"
$rj = Join-Path $root "public\releases.json"
$utf8 = [System.Text.UTF8Encoding]::new($false)
switch ($Action) {
  "status" {
    Write-Host "=== GIT ===" -ForegroundColor Cyan
    Push-Location $root; try { git status -sb; git log -n 3 --oneline } finally { Pop-Location }
    Write-Host "=== RELEASES.JSON ===" -ForegroundColor Cyan
    $j = [IO.File]::ReadAllText($rj, $utf8) | ConvertFrom-Json
    "v$($j.version) ($($j.releasedAt))"
    "  win: $($j.platforms.windows.size) | $($j.platforms.windows.sha256)"
    "  apk: $($j.platforms.android.size) | $($j.platforms.android.sha256)"
    Write-Host "=== DISCO (MB) ===" -ForegroundColor Cyan
    foreach ($d in @("target","app_flutter\build","portable_launcher\target","node_modules","dist")) {
      $fp = Join-Path $root $d
      if (Test-Path $fp) { $mb = [math]::Round(((Get-ChildItem $fp -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1MB), 1); "${d}: $mb MB" }
    }
  }
  "test" {
    Push-Location $appDir; try { flutter test; if ($LASTEXITCODE -ne 0) { throw "flutter test exit $LASTEXITCODE" } } finally { Pop-Location }
    Push-Location $root; try { npm run build; if ($LASTEXITCODE -ne 0) { throw "npm run build exit $LASTEXITCODE" } } finally { Pop-Location }
  }
  "build-android" {
    Push-Location $appDir; try {
      $apk = Join-Path $appDir "build\app\outputs\flutter-apk\app-release.apk"
      if (Test-Path $apk) { Remove-Item $apk -Force }
      flutter build apk --release; if ($LASTEXITCODE -ne 0) { throw "flutter build apk exit $LASTEXITCODE" }
      $aapt = Get-ChildItem "$env:LOCALAPPDATA\Android\Sdk\build-tools" -Filter "aapt.exe" -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
      if ($aapt) { (& $aapt.FullName dump badging $apk 2>&1) | Select-String "^(package:|application-label:|application-label-it:)" }
      $dst = Join-Path $env:TEMP "PeerPipe-$Version-android-universal.apk"
      Copy-Item $apk $dst -Force
      $sha = (Get-FileHash $dst -Algorithm SHA256).Hash.ToLowerInvariant()
      $sz = [string]::Format([Globalization.CultureInfo]::InvariantCulture, "{0:0.0} MB", (Get-Item $dst).Length / 1MB)
      "APK: $dst | $sz | $sha"
    } finally { Pop-Location }
  }
  "build-windows" {
    $env:TrackFileAccess = "false"
    Push-Location $appDir; try {
      flutter build windows --release; if ($LASTEXITCODE -ne 0) { throw "flutter build windows exit $LASTEXITCODE" }
    } finally { Pop-Location; Remove-Item Env:TrackFileAccess -ErrorAction SilentlyContinue }
    $relDir = Join-Path $appDir "build\windows\x64\runner\Release"
    foreach ($req in @("p2pvault.exe","core_rust.dll")) { if (-not (Test-Path (Join-Path $relDir $req))) { throw "Manca $req in Release" } }
    $zip = Join-Path $plDir "payload.zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path "$relDir\*" -DestinationPath $zip -Force
    $mainRs = Join-Path $plDir "src\main.rs"
    $s = [IO.File]::ReadAllText($mainRs, $utf8)
    $bid = "$([DateTime]::UtcNow.Ticks)_$((Get-Item $zip).Length)"
    $n = [regex]::Replace($s, "const BUILD_ID: &str = `"[^`"]+`";", "const BUILD_ID: &str = `"$bid`";")
    if ($n -eq $s) { throw "BUILD_ID non trovato in main.rs" }
    [IO.File]::WriteAllText($mainRs, $n, $utf8)
    Push-Location $plDir; try {
      cargo build --release; if ($LASTEXITCODE -ne 0) { throw "cargo build exit $LASTEXITCODE" }
    } finally { Pop-Location }
    $dst = Join-Path $env:TEMP "PeerPipe-$Version-win-x64-portable.exe"
    Copy-Item (Join-Path $plDir "target\release\p2pvault_portable.exe") $dst -Force
    $sha = (Get-FileHash $dst -Algorithm SHA256).Hash.ToLowerInvariant()
    $sz = [string]::Format([Globalization.CultureInfo]::InvariantCulture, "{0:0.0} MB", (Get-Item $dst).Length / 1MB)
    "EXE: $dst | $sz | $sha"
  }
  "build-web" {
    Push-Location $root; try { npm run build; if ($LASTEXITCODE -ne 0) { throw "npm run build exit $LASTEXITCODE" } } finally { Pop-Location }
  }
  "deploy-web" {
    Push-Location $root; try { npx wrangler pages deploy dist --project-name=$PagesProject --branch=$PagesBranch --commit-dirty=true; if ($LASTEXITCODE -ne 0) { throw "wrangler exit $LASTEXITCODE" } } finally { Pop-Location }
  }
  "verify" {
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $live = Invoke-RestMethod "https://$PagesProject.pages.dev/releases.json?t=$ts" -TimeoutSec 15
    "Live manifest: v$($live.version) ($($live.releasedAt))"
    $rel = (gh api "repos/$Repo/releases/tags/v$Version" | Out-String) | ConvertFrom-Json
    foreach ($k in @("android","windows")) {
      $art = $live.platforms.$k
      $gh = $rel.assets | Where-Object { $_.name -eq $art.fileName } | Select-Object -First 1
      $dig = if ($gh -and $gh.digest) { $gh.digest -replace "^sha256:", "" } else { "" }
      "[$k] manifest=$($art.sha256) | github=$dig | MATCH=$($art.sha256 -eq $dig)"
    }
  }
  "clean" {
    foreach ($n in @("peerpipe_icons_bak","peerpipe_win_bak","peerpipe_old_baks")) { $fp = Join-Path $env:TEMP $n; if (Test-Path $fp) { Remove-Item $fp -Recurse -Force } }
    Get-ChildItem $env:TEMP -Filter "PeerPipe-*-android-universal.apk" -ErrorAction SilentlyContinue | Remove-Item -Force
    Get-ChildItem $env:TEMP -Filter "PeerPipe-*-win-x64-portable.exe" -ErrorAction SilentlyContinue | Remove-Item -Force
    $tb = Join-Path $env:TEMP "onboarding_and_navigation_test.dart.bak"; if (Test-Path $tb) { Remove-Item $tb -Force }
    $tr = Join-Path $root "test-results"; if (Test-Path $tr) { Remove-Item $tr -Recurse -Force }
    "Temp e test-results puliti."
    if ($DeepClean) {
      foreach ($d in @("target\debug","app_flutter\build")) { $fp = Join-Path $root $d; if (Test-Path $fp) { Remove-Item $fp -Recurse -Force; "Rimosso: $d" } }
    }
  }
}
