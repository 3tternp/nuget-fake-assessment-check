<#
.SYNOPSIS
  Read-only endpoint triage for the fake .NET job-assessment / malicious NuGet campaign (Vairav VTS-SA-2026-1126-NUGET-FAKE-ASSESSMENT).
.DESCRIPTION
  Checks the current Windows machine (all user profiles when run as Administrator) for: loader artefacts (OskSupport.dll, osk.exe copies,
  %TEMP%\Launcher.exe), the 13 malicious NuGet packages in NuGet caches and project files, the 6 npm packages, running look-alike processes,
  recent DNS cache entries for api.telegram.org, and campaign GitHub account names in project files.
  It reads and hashes files only. Nothing is executed, changed or uploaded.
.PARAMETER Path        Extra folders to scan for project files (default: C:\Users and D:\ if present).
.PARAMETER OutFile     Optional JSON report.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\nuget_fake_assessment_check.ps1 -OutFile report.json
.NOTES
  Exit codes: 0 clean, 1 compromise indicator or package referenced, 2 review items only.
  Written by Astra (3tternp) / Vairav CSOC. NOT yet executed in Vairav's test environment (no PowerShell available there): test first.
#>
param([string[]]$Path, [string]$OutFile, [int]$MaxDepth = 12)
$ErrorActionPreference = 'SilentlyContinue'
$Advisory = 'VTS-SA-2026-1126-NUGET-FAKE-ASSESSMENT'
$Nuget = 'WinUI.Button','VS_Builder.MSBuildAnalyzer','VS_Builder.WinUI3Controls','HappyOne.MSBuildAnalyzer','HappyOne.WinUI3Controls','Web3TotalButton','RevertButtonIcon','WinUI3IconButton','WindowsAccentColorName','SetButtonColor','InitializeCustomButton','StyledAppButton','StyledComponent'
$Npm = 'axios-test-one','telemetry-metrics','telemetry-axios','axios-native','fs-extra-core','vitest-axios'
$IocStr = 'stevenleedig-ux','figma-share','ThoSuperstarDev','jason-code-super','Carol-White-Super','James-White-Super','gabsantosbus-star','Best-Seller-Dev','WinUI3_Home_Assessment'
$Rank = @{ 'COMPROMISE-INDICATOR' = 3; 'PACKAGE-REFERENCED' = 2; 'REVIEW' = 1 }
$Items = New-Object System.Collections.ArrayList
function Add-Item($Level, $Kind, $P, $Detail) { [void]$Items.Add([pscustomobject]@{ level = $Level; kind = $Kind; path = $P; detail = $Detail }) }
function FInfo($P) { $f = Get-Item -LiteralPath $P -Force; $h = (Get-FileHash -LiteralPath $P -Algorithm SHA256).Hash; "$($f.Length) bytes, modified $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), sha256 $h" }

Write-Host "`nFake .NET assessment / malicious NuGet check | Vairav $Advisory`n"
$profiles = @()
if (Test-Path 'C:\Users') { $profiles = Get-ChildItem 'C:\Users' -Directory -Force | Where-Object { $_.Name -notin 'Public','Default','Default User','All Users' } | ForEach-Object FullName }
if (-not $profiles) { $profiles = @($env:USERPROFILE) }

# 1. Loader artefacts and NuGet caches per profile
foreach ($pr in $profiles) {
  $osk = Join-Path $pr 'AppData\Local\osk'
  if (Test-Path $osk) { Get-ChildItem $osk -Force -File | ForEach-Object { Add-Item 'COMPROMISE-INDICATOR' 'loader-artefact' $_.FullName ('file in %LOCALAPPDATA%\osk (sideload folder) | ' + (FInfo $_.FullName)) } }
  $l = Join-Path $pr 'AppData\Local\Temp\Launcher.exe'
  if (Test-Path $l) { Add-Item 'COMPROMISE-INDICATOR' 'loader-artefact' $l ('Launcher.exe in Temp (WinUI.Button drops avast.exe as Launcher.exe) | ' + (FInfo $l)) }
  foreach ($c in @((Join-Path $pr '.nuget\packages'), (Join-Path $pr 'AppData\Local\NuGet\v3-cache'))) {
    if (Test-Path $c) { Get-ChildItem $c -Directory -Force | Where-Object { $Nuget -contains $_.Name } | ForEach-Object { Add-Item 'PACKAGE-REFERENCED' 'nuget-cache' $_.FullName "malicious package $($_.Name) present in NuGet cache" } }
  }
  foreach ($sub in 'AppData\Local','AppData\Roaming','Downloads') {
    $root = Join-Path $pr $sub
    if (-not (Test-Path $root)) { continue }
    Get-ChildItem $root -Recurse -Depth 3 -File -Force -Include osk.exe,OskSupport.dll,MSBuildAnalyzer.dll,msedgewebview2.exe,updater.exe | ForEach-Object {
      $n = $_.Name.ToLower(); $p = $_.FullName
      if ($n -eq 'osk.exe' -or $n -eq 'osksupport.dll' -or $n -eq 'msbuildanalyzer.dll') { Add-Item 'COMPROMISE-INDICATOR' 'loader-artefact' $p ('campaign file in a user folder | ' + (FInfo $p)) }
      elseif ($n -eq 'msedgewebview2.exe' -and $p -notmatch 'Microsoft|Edge') { Add-Item 'REVIEW' 'masquerade' $p ('msedgewebview2.exe outside Edge folders | ' + (FInfo $p)) }
      elseif ($n -eq 'updater.exe' -and $p -notmatch 'Google|Microsoft|Mozilla|Brave|Opera|Slack|Teams|Zoom|Discord') { Add-Item 'REVIEW' 'masquerade' $p ('updater.exe in AppData; verify publisher | ' + (FInfo $p)) }
    }
  }
}

# 2. Project files and lock files
$roots = @(); if ($Path) { $roots += $Path } else { $roots += 'C:\Users'; if (Test-Path 'D:\') { $roots += 'D:\' } }
$rxNuget = '(?i)(Include|Update|id|Name)\s*=\s*["'']((' + (($Nuget | ForEach-Object { [regex]::Escape($_) }) -join '|') + '))["'']|<id>\s*((' + (($Nuget | ForEach-Object { [regex]::Escape($_) }) -join '|') + '))\s*</id>|"((' + (($Nuget | ForEach-Object { [regex]::Escape($_) }) -join '|') + '))(/[\w.\-+]+)?"\s*:'
$rxNpm = '(?i)["''/@\s](' + (($Npm | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(@|["'':/\s,])'
$rxIoc = '(?i)(' + (($IocStr | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
foreach ($r in $roots) {
  if (-not (Test-Path $r)) { continue }
  Get-ChildItem $r -Recurse -Depth $MaxDepth -File -Force -Include *.csproj,*.vbproj,*.fsproj,*.props,*.targets,*.nuspec,packages.config,packages.lock.json,project.assets.json,package.json,package-lock.json,yarn.lock,pnpm-lock.yaml,README.md,.gitmodules |
    Where-Object { $_.FullName -notmatch '\\(Windows|Program Files|Program Files \(x86\))\\' -and $_.Length -lt 3MB } | ForEach-Object {
      $fp = $_.FullName; $fn = $_.Name; $t = Get-Content -LiteralPath $fp -Raw -ErrorAction SilentlyContinue; if (-not $t) { return }
      if ($fn -match '\.(csproj|vbproj|fsproj|props|targets|nuspec)$|packages\.config|lock\.json|assets\.json') {
        [regex]::Matches($t, $rxNuget) | ForEach-Object { $g = ($_.Groups[2].Value + $_.Groups[4].Value + $_.Groups[6].Value); Add-Item 'PACKAGE-REFERENCED' 'nuget-reference' $fp "references malicious NuGet package $g" }
      }
      if ($fn -match 'package\.json|package-lock\.json|yarn\.lock|pnpm-lock') {
        [regex]::Matches($t, $rxNpm) | ForEach-Object { Add-Item 'PACKAGE-REFERENCED' 'npm-reference' $fp ("references npm package " + $_.Groups[1].Value) }
      }
      $m = [regex]::Match($t, $rxIoc)
      if ($m.Success -and $fn -notmatch 'lock') { Add-Item 'REVIEW' 'ioc-string' $fp ("mentions campaign account/repo '" + $m.Value + "'") }
    }
  Get-ChildItem $r -Recurse -Depth $MaxDepth -Directory -Force -Filter 'WinUI3_Home_Assessment' | ForEach-Object { Add-Item 'REVIEW' 'assessment-folder' $_.FullName 'folder named like the fake take-home repository' }
}

# 3. Running processes and DNS cache
Get-CimInstance Win32_Process | ForEach-Object {
  $p = $_.ExecutablePath; if (-not $p) { return }
  $n = $_.Name.ToLower()
  if ($n -eq 'osk.exe' -and $p -notmatch '^C:\\Windows\\(System32|SysWOW64)\\') { Add-Item 'COMPROMISE-INDICATOR' 'running-process' $p "osk.exe running from a non-system path (PID $($_.ProcessId)); parent PID $($_.ParentProcessId)" }
  if ($n -eq 'launcher.exe' -and $p -match '\\Temp\\') { Add-Item 'COMPROMISE-INDICATOR' 'running-process' $p "Launcher.exe running from Temp (PID $($_.ProcessId))" }
  if ($n -eq 'msedgewebview2.exe' -and $p -notmatch 'Microsoft|Edge') { Add-Item 'REVIEW' 'running-process' $p "msedgewebview2.exe outside Edge folders (PID $($_.ProcessId))" }
}
Get-DnsClientCache | Where-Object { $_.Entry -match 'api\.telegram\.org|newpayapp' } | ForEach-Object { Add-Item 'REVIEW' 'dns-cache' $_.Entry 'DNS cache entry (Telegram API is legitimate; judge by which process uses it)' }

# 4. Report
$best = @{}
foreach ($i in $Items) { $k = "$($i.path)|$($i.kind)|$($i.detail.Substring(0,[Math]::Min(50,$i.detail.Length)))"; if (-not $best.ContainsKey($k) -or $Rank[$i.level] -gt $Rank[$best[$k].level]) { $best[$k] = $i } }
$list = $best.Values | Sort-Object { -$Rank[$_.level] }
$overall = if ($list) { ($list | Select-Object -First 1).level } else { 'CLEAN' }
foreach ($i in $list) { $c = if ($i.level -eq 'REVIEW') { 'Yellow' } else { 'Red' }; Write-Host ("[{0}] {1}" -f $i.level, $i.kind) -ForegroundColor $c; Write-Host "    $($i.path)"; Write-Host "    $($i.detail)`n" }
Write-Host ("Overall: {0}" -f $overall) -ForegroundColor $(if ($overall -eq 'CLEAN') { 'Green' } elseif ($overall -eq 'REVIEW') { 'Yellow' } else { 'Red' })
if ($overall -eq 'CLEAN') { Write-Host 'CLEAN means nothing was found in what was scanned. Other machines, deleted files and unscanned paths are not covered.' }
else { Write-Host 'Next: isolate the machine, keep evidence, rotate browser/GitHub/cloud/NuGet/npm secrets from a clean device, move wallet funds (see the advisory).' }
if ($OutFile) { @{ advisory = $Advisory; overall = $overall; items = $list } | ConvertTo-Json -Depth 4 | Out-File $OutFile -Encoding utf8 }
if ($overall -in 'COMPROMISE-INDICATOR','PACKAGE-REFERENCED') { exit 1 } elseif ($overall -eq 'REVIEW') { exit 2 } else { exit 0 }
