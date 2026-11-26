<div align="center">

# 🕵️ Fake .NET Assessment / Malicious NuGet Checker

**Find out whether a developer machine, repo or build server touched the 13 malicious NuGet packages or the fake job-assessment loader.**

![python](https://img.shields.io/badge/python-3.6%2B-3776AB?logo=python&logoColor=white)
![powershell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
![ecosystem](https://img.shields.io/badge/NuGet%20%2B%20npm-supply%20chain-orange)
![mode](https://img.shields.io/badge/mode-read--only-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

By **Astra** ([@3tternp](https://github.com/3tternp)) · Vairav CSOC · Advisory `VTS-SA-2026-1126-NUGET-FAKE-ASSESSMENT`

</div>

---

## 📚 Contents

[🎯 The campaign](#-the-campaign) · [🚀 Quick start](#-quick-start) · [🔎 What it checks](#-what-it-checks) · [🧮 Verdicts](#-verdicts) · [🖨️ Example output](#️-example-output) · [🩹 If something is found](#-if-something-is-found) · [🧪 Testing](#-testing) · [⚠️ Limits](#️-limits) · [🛡️ Safety](#️-safety)

## 🎯 The campaign

Socket researchers (via The Hacker News, 26 Nov 2026) found **13 malicious NuGet packages** posing as WinUI 3 / WPF button controls, part of a **fake job assessment**: a Web3 freelance posting (LaborX) and a take-home repo `WinUI3_Home_Assessment`. Building the project runs an MSBuild `.targets` file that downloads `OskSupport.dll` and **sideloads it through a copied `osk.exe`**. Related payloads steal **Chrome profile and crypto wallet data**, using GitHub repos as command and control and a Telegram bot for host details.

| Ecosystem | Names |
|---|---|
| 📦 NuGet (13) | `WinUI.Button` · `VS_Builder.MSBuildAnalyzer` · `VS_Builder.WinUI3Controls` · `HappyOne.MSBuildAnalyzer` · `HappyOne.WinUI3Controls` · `Web3TotalButton` · `RevertButtonIcon` · `WinUI3IconButton` · `WindowsAccentColorName` · `SetButtonColor` · `InitializeCustomButton` · `StyledAppButton` · `StyledComponent` |
| 📦 npm (6) | `axios-test-one` · `telemetry-metrics` · `telemetry-axios` · `axios-native` · `fs-extra-core` · `vitest-axios` |

> ℹ️ No file hashes were published in the source, so detection is by **names, paths and behaviour**. Hashes of anything found are printed so you can look them up.

## 🚀 Quick start

### 🪟 Windows endpoint (recommended)

```powershell
git clone https://github.com/3tternp/nuget-fake-assessment-check.git
cd nuget-fake-assessment-check
powershell -ExecutionPolicy Bypass -File .\nuget_fake_assessment_check.ps1 -OutFile report.json
```

Run as **Administrator** to cover every user profile. It also checks running processes and the DNS cache.

### 🐍 Any OS: Python

```bash
python3 nuget_fake_assessment_check.py --host                                   # this user's profile
python3 nuget_fake_assessment_check.py --users-root "C:\Users"                  # every profile on a server or mounted disk
python3 nuget_fake_assessment_check.py /srv/git /build/agents                   # source trees and build agents
python3 nuget_fake_assessment_check.py --logs /var/log/proxy --json out.json    # proxy/DNS/firewall logs
python3 nuget_fake_assessment_check.py C:\src --host --logs D:\logs             # combine modes
```

| Option | Purpose |
|---|---|
| `PATH...` | Scan folders for package references, campaign files and IOC strings |
| `--host` | Check the current user profile (loader artefacts, NuGet cache) |
| `--users-root DIR` | Check every profile under `DIR` |
| `--logs PATH` | Grep logs for `api.telegram.org` and campaign GitHub accounts |
| `--max-depth N` | Folder depth (default 12) |
| `--json FILE` | Save results |

## 🔎 What it checks

| Check | Detail |
|---|---|
| 🧱 **Project references** | The 13 NuGet names in `*.csproj`, `*.props`, `*.targets`, `packages.config`, `packages.lock.json`, `project.assets.json` (matched as package references, so a class called `StyledComponent` is **not** flagged) |
| 📦 **NuGet cache** | `~/.nuget/packages` and `NuGet\v3-cache` entries for the packages |
| 🟦 **npm** | The 6 npm packages in `package.json` and lock files |
| 💀 **Loader artefacts** | `%LOCALAPPDATA%\osk\` (`OskSupport.dll`, copied `osk.exe`), `%TEMP%\Launcher.exe`, `MSBuildAnalyzer.dll`, `VS_Builder.MsBuildAnalyzer.targets`, `lib/env/axios.csproj`, `osk.exe` anywhere outside System32 |
| 🎭 **Look-alikes** | `msedgewebview2.exe` outside Edge folders; `updater.exe` in AppData with an unknown publisher |
| 🔗 **IOC strings** | Campaign GitHub accounts and the `WinUI3_Home_Assessment` folder or repo name in project files, READMEs and `.git/config` |
| 🪵 **Logs** (Python) | `api.telegram.org` and campaign account names in proxy, DNS or firewall logs |
| 🧵 **Processes / DNS cache** (PowerShell) | Running `osk.exe` from a non-system path, `Launcher.exe` from Temp, Telegram DNS entries |

## 🧮 Verdicts

| Verdict | Meaning |
|---|---|
| 🔴 **COMPROMISE-INDICATOR** | Loader artefacts present: treat the machine as compromised |
| 🟠 **PACKAGE-REFERENCED** | A malicious package is referenced or cached: a build may have run it; investigate that machine |
| 🟡 **REVIEW** | Campaign repo or account names, the assessment folder, look-alike files, Telegram log hits |
| 🟢 **CLEAN** | Nothing found **in what was scanned** |

**Exit codes:** `0` clean · `1` compromise indicator or package referenced · `2` review only · `3` usage error

## 🖨️ Example output

```text
Fake .NET assessment / malicious NuGet check | Vairav VTS-SA-2026-1126-NUGET-FAKE-ASSESSMENT

[COMPROMISE-INDICATOR] loader-artefact
    C:\Users\dev1\AppData\Local\osk\OskSupport.dll
    file inside %LOCALAPPDATA%\osk (sideload folder) | 12 bytes, modified 2026-11-26 17:51, sha256 28f24bc6c603...

[PACKAGE-REFERENCED] nuget-cache
    C:\Users\dev2\.nuget\packages\winui.button
    malicious package WinUI.Button present in NuGet cache

[REVIEW] ioc-string
    D:\src\WinUI3_Home_Assessment\README.md
    mentions campaign account/repo 'stevenleedig-ux'

Overall: COMPROMISE-INDICATOR
```

## 🩹 If something is found

1. 🔌 **Isolate the machine** and keep evidence (do not just delete files).
2. 🔑 From a clean device, **rotate** GitHub, cloud, email, NuGet and npm tokens; revoke browser sessions; check recent commits, releases and publishes.
3. 💰 **Move wallet funds** to a new wallet created on a clean device; do not reuse the old seed.
4. 🧱 **Rebuild** the machine from a trusted image.
5. 🛡️ **Prevent a repeat:** open take-home tests only in a throwaway VM, review `.csproj` / `.targets` changes, use NuGet package source mapping and lock-file restore.

Full detail, hunt queries (TRIDENT, Sentinel, QRadar, LogPoint, CrowdStrike) and IOCs are in the Vairav advisory.

## 🧪 Testing

```bash
python3 nuget_fake_assessment_check.py tests/fixtures/src/proj1          # PACKAGE-REFERENCED, exit 1
python3 nuget_fake_assessment_check.py tests/fixtures/src/proj2          # CLEAN, exit 0 (class named StyledComponent is not flagged)
python3 nuget_fake_assessment_check.py tests/fixtures/src/proj3          # npm package, exit 1
python3 nuget_fake_assessment_check.py --users-root tests/fixtures/users # loader artefacts + cache, exit 1
python3 nuget_fake_assessment_check.py --logs tests/fixtures/logs        # Telegram hit, exit 2
```

The Python tool was tested on these fixtures. The **PowerShell script has not been executed** (no PowerShell in our environment): run it on a test machine first.

## ⚠️ Limits

- 🔭 It only sees what it scans. Other machines, CI agents, deleted files and removed caches are not covered. A clean result is not proof that nothing ran.
- 🏷️ Names come from a news summary of Socket's research; Socket's full report (hashes, versions) was not available. Attackers may re-upload under new names, as they did on 4 Nov 2026 (`HappyOne.*`).
- 🧬 Package references found in lock files show a package was **resolved**, not that the build ran.
- 🧪 `updater.exe` and `msedgewebview2.exe` checks can flag legitimate software; verify the publisher.
- 🌐 It does not query NuGet.org, GitHub or Telegram, and does not check whether accounts are still live.

## 🛡️ Safety

Read-only: it reads files, computes SHA-256 and (PowerShell) lists processes and the DNS cache. It executes nothing, changes nothing and sends nothing over the network. Use only on systems you are authorised to assess.

## 📜 License

MIT, see [LICENSE](LICENSE). Verify results before acting.
