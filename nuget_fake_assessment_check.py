#!/usr/bin/env python3
"""
nuget_fake_assessment_check.py - read-only triage for the fake .NET job-assessment campaign
(13 malicious NuGet packages, fake axios npm/GitHub repos, osk.exe DLL sideloading), as reported by Socket / The Hacker News
on 26 Nov 2026.  Vairav advisory VTS-SA-2026-1126-NUGET-FAKE-ASSESSMENT.  Author: Astra (3tternp) / Vairav CSOC.

Modes (combine freely)
  PATH...                     scan folders (source trees, build servers, mounted images) for package references,
                              campaign file names, IOC repo/account strings and the fake assessment repo
  --host                      check THIS machine's user profile for loader artefacts and NuGet cache entries
  --users-root C:\\Users       like --host but for every profile under that folder (triage of a server or mounted disk)
  --logs FILE_OR_DIR          grep proxy/DNS/firewall/text logs for IOC domains and GitHub repo paths
  --json FILE                 save results

Verdicts
  COMPROMISE-INDICATOR  loader artefacts present (OskSupport.dll, osk.exe copy, Launcher.exe ...): treat the machine as compromised
  PACKAGE-REFERENCED    one of the 13 NuGet / 6 npm packages is referenced in a project, lock file or package cache
  REVIEW                campaign repo / account names or assessment folder found, or Telegram / IOC log hits
  CLEAN                 nothing found in what was scanned

Exit codes: 0 clean, 1 compromise indicator or package referenced, 2 review items only, 3 usage error.
Read-only: it reads files and computes hashes. It sends nothing, executes nothing. Python 3.6+, standard library only.
"""
import argparse, hashlib, json, os, re, sys, datetime

ADVISORY = "VTS-SA-2026-1126-NUGET-FAKE-ASSESSMENT"
NUGET = ["WinUI.Button", "VS_Builder.MSBuildAnalyzer", "VS_Builder.WinUI3Controls", "HappyOne.MSBuildAnalyzer",
         "HappyOne.WinUI3Controls", "Web3TotalButton", "RevertButtonIcon", "WinUI3IconButton", "WindowsAccentColorName",
         "SetButtonColor", "InitializeCustomButton", "StyledAppButton", "StyledComponent"]
NPM = ["axios-test-one", "telemetry-metrics", "telemetry-axios", "axios-native", "fs-extra-core", "vitest-axios"]
IOC_STRINGS = ["stevenleedig-ux", "figma-share", "ThoSuperstarDev", "jason-code-super", "Carol-White-Super", "James-White-Super",
               "gabsantosbus-star", "Best-Seller-Dev", "WinUI3_Home_Assessment", "axios-http", "jasonsayman"]
IOC_LOG = ["api.telegram.org"] + [s for s in IOC_STRINGS if s not in ("axios-http", "jasonsayman")]
CAMPAIGN_FILES = {  # lower-case file name -> note
    "oskSupport.dll".lower(): "malicious sideloaded DLL (campaign artefact)",
    "msbuildanalyzer.dll": "runs after every build (VS_Builder / HappyOne MSBuildAnalyzer)",
    "vs_builder.msbuildanalyzer.targets": "MSBuild targets that run MSBuildAnalyzer.dll after each build",
    "winui.button.dll": "WinUI.Button package DLL (downloads and runs avast.exe as Launcher.exe)",
    "launcher.exe": "possible downloaded loader (check location: %TEMP%\\Launcher.exe)",
}
PROJ_EXT = (".csproj", ".vbproj", ".fsproj", ".props", ".targets", ".nuspec")
SKIP_DIRS = {"$recycle.bin", "system volume information", "windows", "program files", "program files (x86)", "proc", "sys", "dev"}
USE_COLOR = sys.stdout.isatty()
def col(t, c): return "\033[%sm%s\033[0m" % (c, t) if USE_COLOR else t
COL = {"COMPROMISE-INDICATOR": "1;31", "PACKAGE-REFERENCED": "1;31", "REVIEW": "1;33", "CLEAN": "1;32"}
RANK = {"COMPROMISE-INDICATOR": 3, "PACKAGE-REFERENCED": 2, "REVIEW": 1}

nuget_l = {n.lower(): n for n in NUGET}
npm_l = {n.lower(): n for n in NPM}
nuget_alt = "|".join(re.escape(n) for n in NUGET)
RX_PROJ = re.compile(r'(?:Include|Update|id|Id|Name)\s*=\s*["\'](%s)["\']' % nuget_alt, re.I)
RX_PROJ_ELEM = re.compile(r'<id>\s*(%s)\s*</id>' % nuget_alt, re.I)
RX_LOCK = re.compile(r'"(%s)(?:/[\w.\-+]+)?"\s*:' % nuget_alt, re.I)
RX_NPM = re.compile(r'["\'/@\s](%s)(?:@|["\':/\s,])' % "|".join(re.escape(n) for n in NPM), re.I)
RX_IOC = re.compile("|".join(re.escape(s) for s in IOC_STRINGS), re.I)

def sha256(p):
    h = hashlib.sha256()
    try:
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
        return h.hexdigest()
    except Exception: return "unreadable"

def finfo(p):
    try:
        s = os.stat(p)
        return "%d bytes, modified %s, sha256 %s" % (s.st_size, datetime.datetime.fromtimestamp(s.st_mtime).strftime("%Y-%m-%d %H:%M"), sha256(p))
    except Exception: return "unreadable"

class Result:
    def __init__(self): self.items = []
    def add(self, level, kind, path, detail):
        self.items.append({"level": level, "kind": kind, "path": path, "detail": detail})

def read_text(p, limit=3_000_000):
    try:
        if os.path.getsize(p) > limit: return ""
        with open(p, "r", encoding="utf-8", errors="ignore") as f: return f.read()
    except Exception: return ""

def scan_tree(root, res, max_depth):
    base = os.path.abspath(root).rstrip(os.sep).count(os.sep)
    for d, dirs, files in os.walk(root, onerror=lambda e: None):
        depth = os.path.abspath(d).count(os.sep) - base
        dirs[:] = [x for x in dirs if x.lower() not in SKIP_DIRS and not (x == ".git" and False)] if depth < max_depth else []
        name = os.path.basename(d)
        if name.lower() == "winui3_home_assessment":
            res.add("REVIEW", "assessment-folder", d, "folder named like the fake take-home repository (stevenleedig-ux/WinUI3_Home_Assessment)")
        if os.path.dirname(d).lower().replace("\\", "/").endswith("/.nuget/packages") or os.path.dirname(d).lower().replace("\\", "/").endswith("/nuget/packages"):
            if name.lower() in nuget_l:
                res.add("PACKAGE-REFERENCED", "nuget-cache", d, "package %s restored into a NuGet cache (versions: %s)" % (nuget_l[name.lower()], ", ".join(sorted(os.listdir(d))[:5])))
        for fn in files:
            p = os.path.join(d, fn); fl = fn.lower()
            if fl in CAMPAIGN_FILES:
                lvl = "COMPROMISE-INDICATOR" if fl in ("osksupport.dll",) else "REVIEW"
                if fl in ("msbuildanalyzer.dll", "vs_builder.msbuildanalyzer.targets", "winui.button.dll"): lvl = "PACKAGE-REFERENCED"
                if fl == "launcher.exe" and "temp" in d.lower(): lvl = "COMPROMISE-INDICATOR"
                res.add(lvl, "campaign-file", p, CAMPAIGN_FILES[fl] + " | " + finfo(p))
            elif fl == "osk.exe" and not re.search(r"[\\/]windows[\\/](system32|syswow64|winsxs)[\\/]", p.lower()):
                res.add("COMPROMISE-INDICATOR", "osk-copy", p, "osk.exe outside System32 (sideloading host) | " + finfo(p))
            elif fl == "axios.csproj" and p.lower().replace("\\", "/").endswith("lib/env/axios.csproj"):
                res.add("COMPROMISE-INDICATOR", "campaign-file", p, "Windows executable served by the fake axios repos | " + finfo(p))
            if fl.endswith(PROJ_EXT) or fl in ("packages.config", "packages.lock.json", "project.assets.json", "directory.packages.props"):
                t = read_text(p)
                hits = set(m.group(1).lower() for m in RX_PROJ.finditer(t)) | set(m.group(1).lower() for m in RX_PROJ_ELEM.finditer(t)) | set(m.group(1).lower() for m in RX_LOCK.finditer(t))
                for h in sorted(hits): res.add("PACKAGE-REFERENCED", "nuget-reference", p, "references malicious NuGet package " + nuget_l.get(h, h))
            elif fl in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"):
                t = read_text(p)
                for m in set(x.group(1).lower() for x in RX_NPM.finditer(t)):
                    res.add("PACKAGE-REFERENCED", "npm-reference", p, "references npm package " + npm_l.get(m, m))
            if fl in ("config", "readme.md", "readme", "package.json", "gitmodules", ".gitmodules") or fl.endswith((".csproj", ".props", ".targets", ".md", ".json", ".yml", ".yaml", ".ps1", ".sh", ".bat", ".cmd")):
                if d.replace("\\", "/").endswith("/.git") or fl != "config":
                    t = read_text(p, 500_000)
                    m = RX_IOC.search(t)
                    if m and not (fl.endswith(".json") and "lock" in fl):
                        ln = next((l.strip() for l in t.splitlines() if m.group(0).lower() in l.lower()), "")[:160]
                        res.add("REVIEW", "ioc-string", p, "mentions campaign account/repo '%s': %s" % (m.group(0), ln))

def host_checks(profile, res, max_depth):
    local = os.path.join(profile, "AppData", "Local")
    osk = os.path.join(local, "osk")
    if os.path.isdir(osk):
        for fn in os.listdir(osk):
            res.add("COMPROMISE-INDICATOR", "loader-artefact", os.path.join(osk, fn), "file inside %LOCALAPPDATA%\\osk (sideload folder) | " + finfo(os.path.join(osk, fn)))
    for rel in (("AppData", "Local", "Temp", "Launcher.exe"), ("AppData", "Local", "osk", "OskSupport.dll")):
        p = os.path.join(profile, *rel)
        if os.path.isfile(p): res.add("COMPROMISE-INDICATOR", "loader-artefact", p, "campaign loader file | " + finfo(p))
    for rel in ((".nuget", "packages"), ("AppData", "Local", "NuGet", "v3-cache")):
        c = os.path.join(profile, *rel)
        if os.path.isdir(c):
            for n in os.listdir(c):
                if n.lower() in nuget_l:
                    res.add("PACKAGE-REFERENCED", "nuget-cache", os.path.join(c, n), "malicious package %s present in NuGet cache" % nuget_l[n.lower()])
    for sub in (("AppData", "Local"), ("AppData", "Roaming"), ("AppData", "Local", "Temp"), ("Downloads",)):
        scan_names(os.path.join(profile, *sub), res, 3)

def scan_names(root, res, depth):
    if not os.path.isdir(root): return
    base = root.rstrip(os.sep).count(os.sep)
    for d, dirs, files in os.walk(root, onerror=lambda e: None):
        if d.count(os.sep) - base >= depth: dirs[:] = []
        for fn in files:
            fl = fn.lower(); p = os.path.join(d, fn)
            if fl == "osk.exe": res.add("COMPROMISE-INDICATOR", "osk-copy", p, "osk.exe copy in a user folder (should only be in System32) | " + finfo(p))
            elif fl in ("osksupport.dll", "msbuildanalyzer.dll"): res.add("COMPROMISE-INDICATOR", "loader-artefact", p, CAMPAIGN_FILES[fl] + " | " + finfo(p))
            elif fl == "msedgewebview2.exe" and "microsoft" not in p.lower() and "edge" not in p.lower():
                res.add("REVIEW", "masquerade", p, "msedgewebview2.exe outside Edge folders (name used by the loader) | " + finfo(p))
            elif fl == "updater.exe" and "appdata" in p.lower() and not re.search(r"(google|microsoft|mozilla|brave|opera|slack|teams|zoom|discord)", p.lower()):
                res.add("REVIEW", "masquerade", p, "updater.exe in AppData (name used by the loader); verify publisher | " + finfo(p))

def scan_logs(target, res):
    files = []
    if os.path.isdir(target):
        for d, _, fs in os.walk(target):
            files += [os.path.join(d, f) for f in fs if f.lower().endswith((".log", ".txt", ".csv", ".json", ".gz.txt"))]
    elif os.path.isfile(target): files = [target]
    rx = re.compile("|".join(re.escape(s) for s in IOC_LOG), re.I); n = 0
    for p in files:
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for i, line in enumerate(f, 1):
                    m = rx.search(line)
                    if m:
                        n += 1
                        if n <= 200: res.add("REVIEW", "log-hit", "%s:%d" % (p, i), "matched '%s': %s" % (m.group(0), line.strip()[:200]))
        except Exception: pass
    return len(files), n

def main():
    ap = argparse.ArgumentParser(description="Triage for the fake .NET job-assessment / malicious NuGet campaign (read-only).")
    ap.add_argument("paths", nargs="*", help="folders to scan (source trees, build servers, mounted disks)")
    ap.add_argument("--host", action="store_true", help="check the current user profile")
    ap.add_argument("--users-root", metavar="DIR", help="check every profile under DIR (for example C:\\Users)")
    ap.add_argument("--logs", metavar="PATH", help="proxy/DNS/firewall log file or folder")
    ap.add_argument("--max-depth", type=int, default=12)
    ap.add_argument("--json", metavar="FILE")
    a = ap.parse_args()
    if not (a.paths or a.host or a.users_root or a.logs): ap.print_usage(); sys.exit(3)
    res = Result(); scanned = []
    print("\nFake .NET assessment / malicious NuGet check | Vairav %s\n" % ADVISORY)
    for p in a.paths:
        if not os.path.isdir(p): print("warning: not a folder: %s" % p); continue
        scan_tree(p, res, a.max_depth); scanned.append(p)
    profiles = []
    if a.host: profiles.append(os.path.expanduser("~"))
    if a.users_root and os.path.isdir(a.users_root):
        profiles += [os.path.join(a.users_root, u) for u in sorted(os.listdir(a.users_root)) if os.path.isdir(os.path.join(a.users_root, u))]
    for pr in profiles:
        host_checks(pr, res, a.max_depth); scan_tree(pr, res, 6); scanned.append(pr)
    lg = None
    if a.logs: lg = scan_logs(a.logs, res)
    # de-duplicate: one entry per path and kind-family, highest severity wins
    best = {}
    for i in res.items:
        k = (i["path"], i["kind"] if i["kind"] in ("nuget-reference", "npm-reference", "log-hit", "ioc-string") else "file", i["detail"][:50] if i["kind"] in ("nuget-reference", "npm-reference") else "")
        if k not in best or RANK[i["level"]] > RANK[best[k]["level"]]: best[k] = i
    items = list(best.values())
    items.sort(key=lambda i: -RANK[i["level"]])
    overall = items[0]["level"] if items else "CLEAN"
    for i in items:
        print("%s %s" % (col("[%s]" % i["level"], COL[i["level"]]), i["kind"])); print("    %s" % i["path"]); print("    %s\n" % i["detail"])
    if lg: print("Logs: %d file(s) read, %d matching line(s)%s\n" % (lg[0], lg[1], " (first 200 shown)" if lg[1] > 200 else ""))
    print("Scanned: %s" % (", ".join(scanned) or "logs only"))
    print("Overall: %s" % col(overall, COL[overall]))
    if overall == "CLEAN": print("CLEAN means nothing was found in what was scanned. Other machines, deleted files and unscanned paths are not covered.")
    if overall in ("COMPROMISE-INDICATOR", "PACKAGE-REFERENCED"):
        print("Next: isolate the machine, keep evidence, rotate browser/GitHub/cloud/NuGet/npm secrets from a clean device, move wallet funds (see the advisory).")
    if a.json: json.dump({"advisory": ADVISORY, "overall": overall, "items": items}, open(a.json, "w"), indent=2)
    sys.exit(1 if overall in ("COMPROMISE-INDICATOR", "PACKAGE-REFERENCED") else (2 if overall == "REVIEW" else 0))

if __name__ == "__main__":
    main()
