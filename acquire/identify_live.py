"""증거 어댑터 위에서 하는 서비스 식별(docs/UI_v2_설계.md 4장).

공용 진입점 identify(fs)는 맨 아래에 있고, fs.platform 으로 나누어 identify_windows 또는 identify_android 를 부른다.
이 파일은 구획으로 나뉜다. 각 작업자는 자기 구획만 고친다.
  - Windows 부분(U1): identify_windows 와 그 도우미
  - Android 부분(U2): identify_android 와 그 도우미
  - 공용 진입점

규칙
- 읽기만 한다. 어댑터(EvidenceFS)의 stat·list·glob·open 과, 라이브 어댑터의 run 만 쓴다.
- 계정 UUID·이메일 같은 식별자와 파일 안의 값은 결과에 싣지 않는다(위치와 개수, 값의 종류만).
"""
from __future__ import annotations

import json
import os
import re

from acquire.identify import _describe, _expect_ok, json_path_values, load_catalogs
from evidence.base import EvidenceFS, Profile, resolve_vars

# =====================================================================================
# Windows 부분 (U1) 시작
# =====================================================================================
FULL_READ_LIMIT = 2 << 20     # 이 크기 이하면 전체, 넘으면 마지막 2MB 만 본다
JSON_READ_LIMIT = 4 << 20     # JSON 키 확인은 이 크기까지(그 위는 건너뛴다)
MAX_FILES_PER_ARTIFACT = 40
MAX_HITS_PER_INDICATOR = 10
_TEXT_EXTS = (".log", ".txt", ".jsonl", ".json")
_VER = re.compile(r"^\d+(?:\.\d+)+")
# WindowsApps 폴더 이름: <이름>_<판>_<아키텍처>_<리소스ID>_<게시자ID>
_APPX_DIR = re.compile(r"^(.+?)_(\d+(?:\.\d+)+)_([^_]+)_([^_]*)_([a-z0-9]+)$", re.I)

# 제품별 확인 대상. (볼륨/라이브 경로, 수집본 경로, 설명)
_W_PRODUCTS = {
    "claude": {
        "app": "Claude Desktop",
        # MSIX 패키지 이름이 배포 경로에 따라 다르다: 실험 VM(4.x)은 AnthropicPBC.Claude_fnn82j28hfe8t,
        # 2026-11 현재 배포판(5.x)은 Claude_pzs8sxrjxfjjc. 폴더 패턴은 둘을 함께 잡는 *Claude_* 를 쓴다
        "appx_names": ("AnthropicPBC.Claude", "Claude"),
        "windowsapps": "*Claude_*",
        "pkg": ("%LOCALAPPDATA%/Packages/*Claude_*", "pkg_*Claude_*"),
        "data": [
            ("%USERPROFILE%/.claude", "dot_claude", ".claude 폴더"),
            ("%LOCALAPPDATA%/Claude-Data", "localappdata_claude-data", "Claude-Data 폴더"),
            ("%LOCALAPPDATA%/Claude", "localappdata_claude", "Claude 로그 폴더"),
        ],
    },
    "codex": {
        # Windows 데스크톱 앱 이름은 ChatGPT 이다(MSIX 패키지 OpenAI.Codex, DisplayName ChatGPT, app\\ChatGPT.exe).
        # Codex(codex.exe, 앱 서버)는 그 안에 번들되어 있다
        "app": "ChatGPT",
        "appx_names": ("OpenAI.Codex",),
        "windowsapps": "OpenAI.Codex_*",
        "pkg": ("%LOCALAPPDATA%/Packages/OpenAI.Codex_*", "pkg_OpenAI.Codex_*"),
        "data": [
            ("%USERPROFILE%/.codex", "dot_codex", ".codex 폴더"),
            ("%APPDATA%/Codex", "appdata_codex", "AppData/Roaming/Codex 폴더"),
            ("%LOCALAPPDATA%/Codex", "localappdata_codex", "AppData/Local/Codex 폴더"),
        ],
    },
}


def _vkey(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def _safe(fn, default=None):
    try:
        return fn()
    except (OSError, ValueError, KeyError, NotImplementedError):
        return default


def _glob(fs: EvidenceFS, pat: str):
    return _safe(lambda: fs.glob(pat), [])


def _read_json(fs: EvidenceFS, path: str, limit=JSON_READ_LIMIT):
    st = _safe(lambda: fs.stat(path))
    if not st or st.is_dir or (st.size or 0) > limit:
        return None
    try:
        return json.loads(fs.read_bytes(path).decode("utf-8-sig", "replace"))
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- 설치 정보(컴퓨터 단위)
# Windows.ApplicationModel.PackageSignatureKind: 0 None, 1 Developer, 2 Enterprise, 3 Store, 4 System
_SIG_KIND = {0: "None", 1: "Developer", 2: "Enterprise", 3: "Store", 4: "System"}


def _channel(name: str, sig) -> dict:
    """설치 경로. 서명 종류가 있으면 그것으로 정하고(확인), 없으면 패키지 이름으로 추정한다.
    Claude Desktop: Microsoft Store 판은 AnthropicPBC.Claude(Store 서명), Anthropic 홈페이지 설치본은 Claude(Developer 서명)."""
    kind = _SIG_KIND.get(sig, sig) if sig is not None and sig != "" else None
    if kind == "Store":
        return {"channel": "store", "label": "Microsoft Store", "basis": "서명 종류 Store", "confirmed": True}
    if kind in ("Developer", "Enterprise", "None"):
        lab = "Anthropic 홈페이지 설치본" if name == "Claude" else "Store 밖에서 설치(사이드로드)"
        return {"channel": "sideload", "label": lab, "basis": f"서명 종류 {kind}", "confirmed": True}
    if name == "AnthropicPBC.Claude":
        return {"channel": "store", "label": "Microsoft Store(추정)", "basis": "패키지 이름 AnthropicPBC.Claude", "confirmed": False}
    if name == "Claude":
        return {"channel": "sideload", "label": "Anthropic 홈페이지 설치본(추정)", "basis": "패키지 이름 Claude", "confirmed": False}
    return {}


def _appx_candidates(fs: EvidenceFS, collection: bool, live: bool) -> dict:
    """{제품: {"app": [(출처, 판, 경로|None)], "runtime": [...]}}. 출처: live_appx, windowsapps, context."""
    out = {p: {"app": [], "runtime": [], "notes": [], "channels": {}} for p in _W_PRODUCTS}

    def add(src, name, ver, path, sig=None):
        for prod, spec in _W_PRODUCTS.items():
            if name in spec["appx_names"]:
                out[prod]["app"].append((src, ver, path))
                ch = _channel(name, sig)
                if ch:
                    out[prod]["channels"][ver] = dict(ch, package=name)
            elif prod == "codex" and name.startswith("OpenAI.CodexPrimaryRuntime"):
                out[prod]["runtime"].append((src, ver, path))

    if live and fs.supports_commands:
        script = ("Get-AppxPackage | Where-Object { $_.Name -like 'AnthropicPBC.Claude*' -or $_.Name -eq 'Claude' -or $_.Name -like 'OpenAI.Codex*' } | "
                  "Select-Object Name,Version,PackageFamilyName,PublisherId,@{n='SignatureKind';e={[int]$_.SignatureKind}} | ConvertTo-Json -Compress")
        try:
            r = fs.run([script])
            rows = json.loads(r.stdout.decode("utf-8", "replace").strip() or "[]") if r.returncode == 0 else []
        except (OSError, ValueError, NotImplementedError):
            rows = []
        if isinstance(rows, dict):
            rows = [rows]
        for row in rows:
            if isinstance(row, dict) and row.get("Name") and row.get("Version"):
                add("live_appx", row["Name"], str(row["Version"]), None, row.get("SignatureKind"))

    if collection:
        ctx = getattr(fs, "context", {}) or {}
        for row in ctx.get("appx_packages") or []:
            if isinstance(row, dict) and row.get("Name") and row.get("Version"):
                add("context", row["Name"], str(row["Version"]), "context.json:appx_packages", row.get("SignatureKind"))
    else:
        for it in _glob(fs, "Program Files/WindowsApps/*"):
            m = _APPX_DIR.match(it.path.rsplit("/", 1)[-1])
            if m:
                add("windowsapps", m.group(1), m.group(2), it.path)
    return out


def _pick_version(cands: list, notes: list, label: str):
    """우선순위: live_appx > windowsapps > context. 같은 출처 안에 여러 판이 있으면 가장 높은 판."""
    if not cands:
        return None, None
    for src in ("live_appx", "windowsapps", "context"):
        vs = [c for c in cands if c[0] == src]
        if vs:
            best = max(vs, key=lambda c: _vkey(c[1]))
            if len({c[1] for c in vs}) > 1:
                notes.append(f"{label}: {src} 에 여러 버전이 있습니다({', '.join(sorted({c[1] for c in vs}))}). 가장 높은 버전을 골랐습니다.")
            others = {c[1] for c in cands if c[0] != src and c[1] != best[1]}
            if others:
                notes.append(f"{label}: 출처마다 버전이 다릅니다({src}={best[1]}, 다른 출처={', '.join(sorted(others))}).")
            return best[1], best
    return None, None


def _collection_proc_versions(fs, names) -> set:
    """수집본 context.json 의 실행 프로세스 경로에서 WindowsApps 폴더 판을 읽는다(appx_packages 와 맞춰 보는 용도)."""
    out = set()
    for row in (getattr(fs, "context", {}) or {}).get("procs") or []:
        cl = str((row or {}).get("CommandLine") or "")
        for m in re.finditer(r"WindowsApps[\\/]([^\\/\"]+)", cl):
            mm = _APPX_DIR.match(m.group(1))
            if mm and mm.group(1) in names:
                out.add(mm.group(2))
    return out


# ---------------------------------------------------------------- 데스크톱 앱 버전(프로필 기록)
# main.log 의 실행 경로: ...\WindowsApps\Claude_5.1231.2.0_x64__pzs8sxrjxfjjc\app\...
_DESKTOP_PATH_VER = re.compile(rb"WindowsApps[\\/]+(AnthropicPBC\.Claude|Claude)_(\d+(?:\.\d+){1,3})_[A-Za-z0-9]+__([a-z0-9]+)", re.I)
_SENTRY_VER = re.compile(rb'"release"\s*:\s*"Claude@(\d+(?:\.\d+){1,3})"|"app_version"\s*:\s*"(\d+(?:\.\d+){1,3})"')


def _read_tail(fs, it, limit=FULL_READ_LIMIT) -> bytes:
    try:
        size = it.size or 0
        with fs.open(it.path) as f:
            if size > limit:
                f.seek(size - limit)
            return f.read(limit + 1024)
    except OSError:
        return b""


def _claude_desktop_version_from_profile(fs, prof: Profile, collection: bool) -> list:
    """[(버전, 근거 설명, 경로, 패키지 이름|None)]. 명령을 실행할 수 없는 증거(추출 폴더, 수집본, 이미지)에서
    패키지 정보로 버전을 얻지 못할 때 쓴다. 순서: main.log 의 WindowsApps 실행 경로(전체 버전과 패키지 이름),
    Sentry scope_v3.json 의 release·app_version(종료 뒤에도 남음), config.json 의 quit_app_version·app_version."""
    if collection:
        logs = ["localappdata_claude/logs/main.log", "localappdata_claude/Logs/main.log"]
        data = "localappdata_claude-data/*claude_*"
    else:
        logs = [resolve_vars("%LOCALAPPDATA%/Claude/logs/main.log", prof)]
        data = resolve_vars("%LOCALAPPDATA%/Claude-Data/*claude_*", prof)
    out = []
    seen = set()
    for pat in logs:
        for it in _glob(fs, pat):
            if it.is_dir or it.path in seen:
                continue
            seen.add(it.path)
            hits = _DESKTOP_PATH_VER.findall(_read_tail(fs, it))
            if hits:
                name, ver, _pub = hits[-1]          # 가장 최근 실행 경로
                out.append((ver.decode(), "main.log 의 WindowsApps 실행 경로(가장 최근)", it.path, name.decode()))
    for it in _glob(fs, data + "/sentry/scope_v3.json"):
        m = _SENTRY_VER.search(_read_tail(fs, it, 1 << 20))
        if m:
            out.append(((m.group(1) or m.group(2)).decode(), "Sentry scope_v3.json 의 release·app_version", it.path, None))
    for it in _glob(fs, data + "/config.json"):
        m = re.search(rb'"(quit_)?app_version"\s*:\s*"(\d+(?:\.\d+){1,3})"', _read_tail(fs, it, 1 << 20))
        if m:
            what = "config.json 의 lastQuitCleanup.quit_app_version(마지막 종료 때 버전)" if m.group(1) else "config.json 의 app_version"
            out.append((m.group(2).decode(), what, it.path, None))
    return out


# ---------------------------------------------------------------- 번들 구성 요소 판
def _claude_code_version(fs, prof: Profile, collection: bool):
    """(판, 출처 설명, 경로). 번들 폴더 이름 > 트랜스크립트 마지막 레코드의 version."""
    pats = (["localappdata_claude-data/*/claude-code/*", "pkg_*Claude_*/LocalCache/Roaming/Claude/claude-code/*"]
            if collection else
            [resolve_vars(p, prof) for p in ("%LOCALAPPDATA%/Claude-Data/*/claude-code/*", "%APPDATA%/Claude/claude-code/*",
                                              "%LOCALAPPDATA%/Packages/*Claude_*/LocalCache/Roaming/Claude/claude-code/*")])
    found = []
    for pat in pats:
        for it in _glob(fs, pat):
            n = it.path.rsplit("/", 1)[-1]
            if it.is_dir and _VER.match(n):
                found.append((n, it.path))
    from_dir = max(found, key=lambda x: _vkey(x[0])) if found else None
    tpat = "dot_claude/projects/*/*.jsonl" if collection else resolve_vars("%USERPROFILE%/.claude/projects/*/*.jsonl", prof)
    files = sorted((i for i in _glob(fs, tpat) if not i.is_dir), key=lambda i: (i.mtime_utc, i.path), reverse=True)[:5]
    from_tr = None
    for it in files:
        v = _last_record_version(fs, it)
        if v:
            from_tr = (v, it.path)
            break
    return from_dir, from_tr


def _last_record_version(fs, it) -> str | None:
    try:
        size = it.size or 0
        with fs.open(it.path) as f:
            if size > (256 << 10):
                f.seek(size - (256 << 10))
                f.readline()
            data = f.read()
    except OSError:
        return None
    for line in reversed(data.splitlines()):
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict) and isinstance(o.get("version"), str) and _VER.match(o["version"]):
            return o["version"]
    return None


def _codex_cli_version(fs, prof: Profile, collection: bool):
    """가장 최근 rollout 의 session_meta.cli_version. (판, 경로)"""
    pat = "dot_codex/sessions/**/rollout-*.jsonl" if collection else resolve_vars("%USERPROFILE%/.codex/sessions/**/rollout-*.jsonl", prof)
    files = sorted((i for i in _glob(fs, pat) if not i.is_dir), key=lambda i: (i.mtime_utc, i.path), reverse=True)[:5]
    rx = re.compile(rb'"cli_version"\s*:\s*"([^"]+)"')
    for it in files:
        try:
            m = rx.search(fs.read_bytes(it.path, 256 << 10))
        except OSError:
            continue
        if m:
            return m.group(1).decode("ascii", "replace"), it.path
    return None, None


# ---------------------------------------------------------------- 원격 제어 지표
def _expand_files(fs, pat: str, want_dirs_as_files: bool):
    """패턴에 맞는 파일 목록(최신순, 상한). 디렉터리가 맞으면 그 아래 텍스트 파일을 모은다."""
    hits = _glob(fs, pat)
    files = []
    for it in hits:
        if not it.is_dir:
            files.append(it)
        elif want_dirs_as_files:
            n = 0
            for sub in fs.walk(it.path, max_depth=5):
                n += 1
                if n > 5000:
                    break
                if not sub.is_dir and sub.path.lower().endswith(_TEXT_EXTS):
                    files.append(sub)
    files.sort(key=lambda i: (i.mtime_utc, i.path), reverse=True)
    return files[:MAX_FILES_PER_ARTIFACT], hits


def _scan_regex(fs, it, rx):
    """(적중 개수, 첫 적중 위치, 꼬리만 봤는가). 위치는 전체를 읽으면 L<줄>, 꼬리만 읽으면 B<파일 안 바이트 위치>."""
    size = it.size or 0
    tail = size > FULL_READ_LIMIT
    with fs.open(it.path) as f:
        if tail:
            start = size - FULL_READ_LIMIT
            f.seek(start)
        else:
            start = 0
        data = f.read(FULL_READ_LIMIT + 1024) if tail else f.read()
    lines = data.split(b"\n")
    off = start
    count, first = 0, None
    for i, raw in enumerate(lines):
        pos, off = off, off + len(raw) + 1
        if tail and i == 0:
            continue                       # 꼬리의 첫 줄은 잘렸을 수 있다
        if rx.search(raw.decode("utf-8", "replace")):
            count += 1
            if first is None:
                first = f"B{pos}" if tail else f"L{i + 1}"
    return count, first, tail


def _scan_regex_full(fs, it, rx):
    """파일 전체를 줄 단위로 읽는다(큰 rollout·앱 로그용). (적중 수, 첫 적중 줄)."""
    count, first = 0, None
    with fs.open(it.path) as f:
        for i, raw in enumerate(f, 1):
            if rx.search(raw.decode("utf-8", "replace")):
                count += 1
                if first is None:
                    first = f"L{i}"
    return count, first


def _sqlite_count(fs, path, sql):
    """SQLite 파일(-wal·-shm 포함)을 임시 폴더에 복사해 읽기 전용으로 count 조회를 한다. 실패하면 0."""
    import shutil
    import sqlite3
    import tempfile
    tmp = tempfile.mkdtemp(prefix="rcr_ind_")
    try:
        name = path.rsplit("/", 1)[-1]
        for suf in ("", "-wal", "-shm"):
            if fs.exists(path + suf):
                with fs.open(path + suf) as src, open(os.path.join(tmp, name + suf), "wb") as dst:
                    shutil.copyfileobj(src, dst)
        con = sqlite3.connect(f"file:{os.path.join(tmp, name)}?mode=ro", uri=True)
        try:
            return int(con.execute(sql).fetchone()[0] or 0)
        finally:
            con.close()
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _scan_indicators(fs, cats: dict, product: str, prof: Profile, collection: bool) -> list:
    cat = cats.get(product) or {}
    arts = {a["id"]: a for a in cat.get("artifacts", []) if a.get("device") == "W"}
    out = []
    for ind in cat.get("rc_indicators", []):
        art = arts.get(ind.get("artifact"))
        mt = ind.get("match_type")
        if not art or mt not in ("regex", "json_key", "path_exists", "sqlite_count"):
            continue
        if collection:
            cps = art["collection_path"] if isinstance(art["collection_path"], list) else [art["collection_path"]]
            pats = [c.replace("\\", "/") for c in cps if c and not c.startswith("context.json:") and "!" not in c]
        else:
            try:
                pats = [resolve_vars(art["path"], prof)]
            except (KeyError, ValueError):
                continue
        sub = ind.get("file") or ind.get("file_glob")
        if sub:
            # 지표가 아티팩트 폴더 안의 특정 하위 파일을 가리킨다(예: .codex 폴더의 sqlite/codex.db)
            pats = [f"{p.rstrip('/')}/{sub}" for p in pats]
        seen, n = set(), 0
        for pat in pats:
            files, raw_hits = _expand_files(fs, pat, mt == "regex")
            if mt == "path_exists":
                for it in raw_hits:
                    if it.path not in seen and n < MAX_HITS_PER_INDICATOR:
                        seen.add(it.path)
                        n += 1
                        out.append(_hit(ind, it.path, ""))
                continue
            rx = re.compile(ind["match"]) if mt == "regex" else None
            for it in files:
                if it.path in seen or n >= MAX_HITS_PER_INDICATOR:
                    continue
                seen.add(it.path)
                try:
                    if mt == "sqlite_count":
                        cnt = _sqlite_count(fs, it.path, ind["sql"])
                        if cnt:
                            n += 1
                            out.append(_hit(ind, it.path, "sql", count=cnt, detail=f"행 {cnt}개"))
                        continue
                    if mt == "regex" and ind.get("scan") == "full":
                        c, loc = _scan_regex_full(fs, it, rx)
                        if c:
                            n += 1
                            out.append(_hit(ind, it.path, loc, count=c))
                        continue
                    if mt == "regex":
                        c, loc, tail = _scan_regex(fs, it, rx)
                        if c:
                            n += 1
                            h = _hit(ind, it.path, loc, count=c)
                            if tail:
                                h["tail_only"] = True
                            out.append(h)
                    else:
                        obj = _read_json(fs, it.path)
                        if obj is None:
                            continue
                        good = [v for v in json_path_values(obj, ind["match"]) if _expect_ok(v, ind.get("expect"))]
                        if good:
                            n += 1
                            out.append(_hit(ind, it.path, ind["match"], count=len(good), detail=_describe(good[0])))
                except OSError:
                    continue        # 잠긴 파일 등은 건너뛴다
    return out


def _hit(ind: dict, path: str, loc: str, **kw) -> dict:
    h = {"id": ind["id"], "path": path, "loc": loc, "meaning": ind.get("meaning", "")}
    if "verified" in ind:
        h["verified"] = ind["verified"]
    h.update(kw)
    return h


# ---------------------------------------------------------------- 진입
def identify_windows(fs: EvidenceFS, catalogs=None) -> dict:
    """Windows 증거 어댑터에서 Claude Desktop·Codex 의 설치, 판, 데이터, 원격 지표를 식별한다(설계 4장 형식)."""
    cats = catalogs if catalogs is not None else load_catalogs()
    collection = bool(getattr(fs, "acquired", False))
    live = bool(fs.supports_commands)
    profs = fs.profiles()
    appx = _appx_candidates(fs, collection, live)
    services, not_found = [], []

    for prod, spec in _W_PRODUCTS.items():
        notes = list(appx[prod]["notes"])
        ver, best = _pick_version(appx[prod]["app"], notes, spec["app"])
        rt_ver, _ = _pick_version(appx[prod]["runtime"], notes, "Codex 런타임")
        if collection and ver:
            others = _collection_proc_versions(fs, spec["appx_names"]) - {ver}
            if others:
                notes.append(f"수집본의 실행 프로세스 경로 버전({', '.join(sorted(others))})이 appx_packages 버전({ver})과 다릅니다.")
        machine_ev = []
        for src, v, path in appx[prod]["app"]:
            if path:
                machine_ev.append({"what": {"windowsapps": "WindowsApps 폴더", "context": "수집본 context.json 의 appx_packages"}.get(src, src),
                                   "path": path, "version": v})
            else:
                machine_ev.append({"what": "Get-AppxPackage(라이브)", "path": "", "version": v})
        per_profile = []
        for prof in (profs or [Profile(name="", root="", vars={})]):
            ev, data_present, pkg = [], False, False
            pk = spec["pkg"][1] if collection else _safe(lambda: resolve_vars(spec["pkg"][0], prof))
            for it in (_glob(fs, pk) if pk else []):
                pkg = True
                ev.append({"what": "Packages 폴더", "path": it.path})
            for vol, col, what in spec["data"]:
                pat = col if collection else _safe(lambda: resolve_vars(vol, prof))
                for it in (_glob(fs, pat) if pat else []):
                    data_present = True
                    ev.append({"what": what, "path": it.path})
            if pkg or data_present:
                per_profile.append((prof, ev, data_present, pkg))

        installed = bool(ver or appx[prod]["app"]) or any(p[3] for p in per_profile)
        if not installed and not per_profile:
            not_found.append(prod)
            continue
        if not per_profile:                                  # 컴퓨터에는 설치돼 있으나 프로필 데이터는 없다
            per_profile = [(Profile(name="", root="", vars={}), [], False, False)]
        for prof, ev, data_present, _pkg in per_profile:
            comps, pnotes = {}, list(notes)
            svc_ver, svc_channel = ver, appx[prod]["channels"].get(ver) or {}
            if prod == "claude" and not svc_ver and (data_present or installed) and (prof.name != "" or collection):
                pv = _claude_desktop_version_from_profile(fs, prof, collection)
                if pv:
                    # 4자리 버전(main.log 실행 경로)이 있으면 우선한다. 나머지는 같은 버전인지 대조한다
                    best = max(pv, key=lambda x: (len(x[0].split(".")), _vkey(x[0])))
                    svc_ver = best[0]
                    for v_, what, path, pkgname in pv:
                        ev.append({"what": f"데스크톱 앱 버전: {what}", "path": path, "version": v_})
                    short = {".".join(x[0].split(".")[:3]) for x in pv}
                    if len(short) > 1:
                        pnotes.append(f"프로필 기록마다 데스크톱 앱 버전이 다릅니다({', '.join(sorted({x[0] for x in pv}))}). "
                                      f"가장 자세한 {svc_ver}를 씁니다.")
                    pnotes.append("패키지 정보를 읽을 수 없어 프로필 안의 기록(로그·Sentry·설정)으로 버전을 정했습니다.")
                    pk = next((x[3] for x in pv if x[3]), None)
                    if pk and not svc_channel:
                        svc_channel = dict(_channel(pk, None), package=pk)
            if prof.name.lower().startswith("codexsandbox"):
                # Codex 가 명령을 격리 실행하려고 만드는 로컬 계정(예: CodexSandboxOffline). 사람이 쓰는 프로필이 아니다
                pnotes.append(f"{prof.name}은 Codex가 명령을 샌드박스에서 실행하려고 만든 Windows 계정으로 보입니다. "
                              "사용자가 직접 쓰는 프로필이 아닙니다.")
            if prod == "claude":
                if data_present or installed:
                    d, t = _claude_code_version(fs, prof, collection) if prof.name != "" or collection else (None, None)
                    if d:
                        comps["claude_code"] = d[0]
                        ev.append({"what": "번들 Claude Code 폴더", "path": d[1], "version": d[0]})
                    if t:
                        ev.append({"what": "트랜스크립트 마지막 레코드의 version", "path": t[1], "version": t[0]})
                        if not d:
                            comps["claude_code"] = t[0]
                        elif t[0] != d[0]:
                            comps["claude_code_transcript"] = t[0]
                            pnotes.append(f"번들 폴더 버전({d[0]})과 트랜스크립트 마지막 버전({t[0]})이 다릅니다.")
            else:
                cv, cpath = _codex_cli_version(fs, prof, collection) if (data_present and (prof.name != "" or collection)) else (None, None)
                if cv:
                    comps["cli"] = cv
                    ev.append({"what": "rollout session_meta.cli_version(가장 최근 파일)", "path": cpath, "version": cv})
                if rt_ver:
                    comps["runtime"] = rt_ver
            svc = {
                "product": prod, "app": spec["app"], "installed": installed, "version": svc_ver,
                "install_channel": svc_channel,
                "components": comps, "data_present": data_present, "profile": prof.name,
                "rc_indicators": _scan_indicators(fs, cats, prod, prof, collection) if (data_present and (prof.name != "" or collection)) else [],
                "evidence": machine_ev + ev,
            }
            if pnotes:
                svc["notes"] = pnotes
            if collection:
                svc["acquired"] = True
            services.append(svc)

    out = {"platform": "W", "profiles": [p.name for p in profs], "services": services}
    if not_found:
        out["not_found"] = not_found
    if collection:
        out["acquired"] = True
    return out
# =====================================================================================
# Windows 부분 끝
# =====================================================================================

# =====================================================================================
# Android 부분 (U2) 시작 — 다른 작업자가 이 구획에 identify_android(fs) 를 추가한다.
# =====================================================================================

import base64 as _a_b64
import os as _a_os
import xml.etree.ElementTree as _a_ET

_A_TARGETS = {
    "claude": {"pkg": "com.anthropic.claude", "app": "Claude (Android)"},
    "codex": {"pkg": "com.openai.chatgpt", "app": "ChatGPT·Codex (Android)"},
}
_A_READ_LIMIT = 1 << 20          # 지표 확인에서 읽는 파일 크기 상한(1MB)
_A_MAX_HITS_PER_IND = 3


# ---------------------------------------------------------------- ABX(Android 12+ 이진 XML) 읽기
_ABX_MAGIC = b"ABX\x00"
# 토큰 종류(하위 4비트)
_ABX_START_DOC, _ABX_END_DOC, _ABX_START_TAG, _ABX_END_TAG = 0, 1, 2, 3
_ABX_TEXT, _ABX_CDSECT, _ABX_ENTITY, _ABX_IGN_WS, _ABX_PI, _ABX_COMMENT, _ABX_DOCDECL = 4, 5, 6, 7, 8, 9, 10
_ABX_ATTRIBUTE = 15
# 자료형(상위 4비트)
_ABX_NULL, _ABX_STRING, _ABX_STRING_INTERNED, _ABX_BYTES_HEX, _ABX_BYTES_B64 = 0x10, 0x20, 0x30, 0x40, 0x50
_ABX_INT, _ABX_INT_HEX, _ABX_LONG, _ABX_LONG_HEX = 0x60, 0x70, 0x80, 0x90
_ABX_FLOAT, _ABX_DOUBLE, _ABX_TRUE, _ABX_FALSE = 0xA0, 0xB0, 0xC0, 0xD0


def is_abx(data: bytes) -> bool:
    return data[:4] == _ABX_MAGIC


def parse_abx(data: bytes) -> "_a_ET.Element":
    """ABX 이진 XML 을 ElementTree 요소로 읽는다.

    형식: 매직 'ABX\\0' 다음에 토큰 열. 토큰 1바이트 = 하위 4비트 종류 | 상위 4비트 자료형.
    START_TAG(0x32)·END_TAG(0x33)·ATTRIBUTE 이름은 인터닝 문자열(2바이트 부호 있는 번호, -1 이면 새 문자열
    '2바이트 길이+UTF-8' 이 뒤따르고 표에 추가). 속성 값은 자료형에 따라 문자열, 인터닝 문자열, 바이트열
    (2바이트 길이), 정수 4바이트, 장정수 8바이트, 실수 4·8바이트, 불리언(값 없음)이다. 모든 수는 빅엔디언이다.
    """
    if not is_abx(data):
        raise ValueError("ABX 매직('ABX\\0')이 아니다")
    pos = 4
    n = len(data)
    table: list = []
    stack: list = []
    root = None

    def rd(k: int) -> bytes:
        nonlocal pos
        if k < 0 or pos + k > n:
            raise ValueError(f"ABX 가 중간에 끝났다(오프셋 {pos})")
        b = data[pos:pos + k]
        pos += k
        return b

    def u16() -> int:
        return int.from_bytes(rd(2), "big")

    def utf() -> str:
        raw = rd(u16())
        return raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "replace")

    def interned() -> str:
        idx = u16()
        if idx == 0xFFFF:
            s = utf()
            table.append(s)
            return s
        if idx >= len(table):
            raise ValueError(f"ABX 문자열 표 번호가 범위를 벗어났다({idx})")
        return table[idx]

    def value(dt: int) -> str:
        if dt == _ABX_NULL:
            return ""
        if dt == _ABX_STRING:
            return utf()
        if dt == _ABX_STRING_INTERNED:
            return interned()
        if dt == _ABX_BYTES_HEX:
            return rd(u16()).hex()
        if dt == _ABX_BYTES_B64:
            return _a_b64.b64encode(rd(u16())).decode("ascii")
        if dt == _ABX_INT:
            return str(int.from_bytes(rd(4), "big", signed=True))
        if dt == _ABX_INT_HEX:
            return format(int.from_bytes(rd(4), "big"), "x")
        if dt == _ABX_LONG:
            return str(int.from_bytes(rd(8), "big", signed=True))
        if dt == _ABX_LONG_HEX:
            return format(int.from_bytes(rd(8), "big"), "x")
        if dt == _ABX_FLOAT:
            import struct
            return repr(struct.unpack(">f", rd(4))[0])
        if dt == _ABX_DOUBLE:
            import struct
            return repr(struct.unpack(">d", rd(8))[0])
        if dt == _ABX_TRUE:
            return "true"
        if dt == _ABX_FALSE:
            return "false"
        raise ValueError(f"알 수 없는 ABX 자료형 0x{dt:02x}")

    while pos < n:
        tok = rd(1)[0]
        tt, dt = tok & 0x0F, tok & 0xF0
        if tt == _ABX_START_DOC:
            continue
        if tt == _ABX_END_DOC:
            break
        if tt == _ABX_START_TAG:
            el = _a_ET.Element(interned())
            if stack:
                stack[-1].append(el)
            elif root is None:
                root = el
            stack.append(el)
        elif tt == _ABX_END_TAG:
            interned()
            if not stack:
                raise ValueError("ABX 끝 태그가 짝이 없다")
            stack.pop()
        elif tt == _ABX_ATTRIBUTE:
            name = interned()
            v = value(dt)
            if not stack:
                raise ValueError("ABX 속성이 태그 밖에 있다")
            stack[-1].set(name, v)
        elif tt in (_ABX_TEXT, _ABX_CDSECT, _ABX_IGN_WS):
            s = value(dt) if dt else utf()
            if stack:
                stack[-1].text = (stack[-1].text or "") + s
        elif tt in (_ABX_ENTITY, _ABX_PI, _ABX_COMMENT, _ABX_DOCDECL):
            value(dt) if dt else utf()
        else:
            raise ValueError(f"알 수 없는 ABX 토큰 0x{tok:02x}(오프셋 {pos - 1})")
    if root is None:
        raise ValueError("ABX 에 요소가 없다")
    return root


def parse_packages_xml(data: bytes) -> dict:
    """data/system/packages.xml(텍스트 또는 ABX)에서 패키지별 정보를 읽는다.

    돌려주는 값: {패키지: {"versionCode": str, "versionName": str, "uid": str, "codePath": str}} (없는 값은 빈 문자열).
    packages.xml 은 보통 versionName 을 담지 않는다(versionCode 는 'version' 속성).
    """
    root = parse_abx(data) if is_abx(data) else _a_ET.fromstring(data)
    shared = {e.get("name"): e.get("userId") or e.get("sharedUserId") or ""
              for e in root.iter("shared-user") if e.get("name")}
    out = {}
    for e in root.iter("package"):
        name = e.get("name")
        if not name:
            continue
        uid = e.get("userId") or ""
        if not uid and e.get("sharedUserId"):
            uid = shared.get(e.get("sharedUserId"), "")
        out[name] = {"versionCode": e.get("version") or e.get("versionCode") or "",
                     "versionName": e.get("versionName") or "",
                     "uid": uid, "codePath": e.get("codePath") or ""}
    return out


# ---------------------------------------------------------------- 판 해석(dumpsys package 출력, packages_all.txt)
def parse_package_dump(text: str, pkg: str) -> dict:
    """`dumpsys package <패키지>` 출력에서 versionName·versionCode·uid(userId 또는 appId). 없으면 빈 사전."""
    mk = re.search(r"^\s*Package \[" + re.escape(pkg) + r"\]", text, re.M)
    if not mk:
        return {}
    seg = text[mk.start():]
    out = {}
    m = re.search(r"^\s*versionName=(\S+)", seg, re.M)
    if m:
        out["versionName"] = m.group(1)
    m = re.search(r"^\s*versionCode=(\d+)", seg, re.M)
    if m:
        out["versionCode"] = m.group(1)
    m = re.search(r"^\s*(?:userId|appId)=(\d+)", seg, re.M)
    if m:
        out["uid"] = m.group(1)
    return out


def _a_packages_all_line(text: str, pkg: str) -> dict:
    m = re.search(r"^package:" + re.escape(pkg) + r"(\s.*)?$", text, re.M)
    if not m:
        return {}
    out = {}
    rest = m.group(0)
    for key, rx in (("versionCode", r"versionCode:(\d+)"), ("uid", r"\buid:(\d+)")):
        mm = re.search(rx, rest)
        if mm:
            out[key] = mm.group(1)
    return out


# ---------------------------------------------------------------- 원격 지표(Android, 파일 존재와 작은 파일 정규식·JSON 키)
# 정의 파일(catalog)에 아직 없는 Android 지표. 같은 id 가 정의 파일에 생기면 정의 파일 것을 쓴다.
_A_BUILTIN_INDICATORS = [
    {"id": "claude.rc.a_default_session_target", "product": "claude",
     "path": "{pkg}/shared_prefs/*_code_remote.xml", "match_type": "regex",
     "match": r'name="default_session_target"[^>]*>[^<]*(?:&quot;|")kind(?:&quot;|")\s*:\s*(?:&quot;|")bridge',
     "meaning": "앱의 code_remote 설정에 기본 세션 대상(default_session_target)이 PC 브리지 환경(bridge)으로 저장되어 있습니다. 휴대폰이 PC를 원격 세션 대상으로 삼은 흔적입니다.",
     "source": "builtin"},
    {"id": "codex.rc.a_saved_hosts", "product": "codex",
     "path": "{pkg}/files/sessions/*/*/preferences/*_codex_remote_hosts.json", "match_type": "json_key",
     "match": "$.d.saved_hosts", "expect": "nonempty",
     "meaning": "앱의 codex_remote_hosts 설정에 저장된 원격 호스트(saved_hosts)가 있습니다. 휴대폰에 원격 PC가 등록된 흔적입니다.",
     "source": "builtin"},
]


def _a_indicators(cats: dict) -> list:
    """정의 파일에서 Android 지표(대응 아티팩트가 device A 이고 경로가 패키지 폴더 기준인 것)를 모으고 내장 지표를 보탠다."""
    out, ids = [], set()
    for prod, spec in _A_TARGETS.items():
        cat = (cats or {}).get(prod) or {}
        arts = {a.get("id"): a for a in cat.get("artifacts", [])}
        for ind in cat.get("rc_indicators", []):
            art = arts.get(ind.get("artifact"))
            if not art or art.get("device") != "A":
                continue
            path = art.get("path") or ""
            if not path.startswith(spec["pkg"] + "/"):
                continue
            d = dict(ind)
            d["product"], d["path"], d["source"] = prod, path.replace(spec["pkg"], "{pkg}", 1), "catalog"
            out.append(d)
            ids.add(ind["id"])
    for b in _A_BUILTIN_INDICATORS:
        if b["id"] not in ids:
            out.append(dict(b))
    return out


def _a_json_get(obj, path: str):
    cur = obj
    for part in path.lstrip("$").strip(".").split("."):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _a_expect_ok(v, expect) -> bool:
    if expect is None:
        return True
    if expect == "nonempty":
        return bool(v)
    return v == expect


def _a_scan_file(fs: EvidenceFS, path: str, ind: dict):
    """한 파일에서 지표가 맞는 위치를 찾는다. 맞으면 loc 문자열, 아니면 None."""
    mt = ind.get("match_type")
    if mt == "path_exists":
        return ""
    st = fs.stat(path)
    if st is None or st.is_dir or (st.size or 0) > _A_READ_LIMIT:
        return None
    try:
        data = fs.read_bytes(path, _A_READ_LIMIT + 1)
    except (OSError, ValueError):
        return None
    if len(data) > _A_READ_LIMIT:
        return None
    if mt == "regex":
        rx = re.compile(ind["match"])
        for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if rx.search(line):
                return f"L{i}"
    elif mt == "tar_bytes":
        m = re.compile(ind["match"].encode("utf-8")).search(data)
        if m:
            return f"@{m.start()}"
    elif mt == "json_key":
        try:
            obj = json.loads(data.decode("utf-8-sig"))
        except ValueError:
            return None
        ok, v = _a_json_get(obj, ind["match"])
        if ok and _a_expect_ok(v, ind.get("expect")):
            return ind["match"]
    return None


def _a_scan_indicators(fs: EvidenceFS, inds: list, prof: Profile, pkg: str, product: str) -> tuple[list, list]:
    hits, checked = [], []
    root = prof.vars.get("APPDATA_ROOT", prof.root)
    for ind in inds:
        if ind["product"] != product or ind.get("match_type") not in ("path_exists", "regex", "tar_bytes", "json_key"):
            continue
        checked.append(ind["id"])
        pat = f"{root}/" + ind["path"].replace("{pkg}", pkg)
        try:
            files = fs.glob(pat)
        except (OSError, ValueError):
            continue
        n = 0
        for fi in files:
            if fi.is_dir and ind.get("match_type") != "path_exists":
                continue
            loc = _a_scan_file(fs, fi.path, ind)
            if loc is not None:
                hits.append({"id": ind["id"], "path": fi.path, "loc": loc, "meaning": ind.get("meaning", ""),
                             "source": ind.get("source", "")})
                n += 1
                if n >= _A_MAX_HITS_PER_IND:
                    break
    return hits, checked


# ---------------------------------------------------------------- 식별
def _a_find_app_dir(fs: EvidenceFS, pkg: str) -> str:
    """data/app/<무작위>/<패키지>-<무작위>/ 형태의 설치 폴더 경로(없으면 빈 문자열). 두 단계까지만 본다."""
    pre = pkg + "-"
    try:
        for a in fs.list("data/app"):
            if not a.is_dir:
                continue
            if a.path.rsplit("/", 1)[-1].startswith(pre):
                return a.path
            try:
                for b in fs.list(a.path):
                    if b.is_dir and b.path.rsplit("/", 1)[-1].startswith(pre):
                        return b.path
            except (OSError, ValueError):
                continue
    except (OSError, ValueError, NotImplementedError):
        pass
    return ""


def _a_read_text(fs: EvidenceFS, path: str, limit: int = 64 << 20) -> str | None:
    try:
        if fs.stat(path) is None:
            return None
        return fs.read_bytes(path, limit).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def _a_l1_info(l1: EvidenceFS | None, pkg: str) -> dict:
    """L1 수집본(package_<패키지>.txt, packages_all.txt)에서 판 정보. 돌려주는 값에 path 를 함께 싣는다."""
    if l1 is None:
        return {}
    p = f"package_{pkg}.txt"
    txt = _a_read_text(l1, p)
    out = parse_package_dump(txt, pkg) if txt else {}
    if out:
        out["path"] = p
    pa = _a_read_text(l1, "packages_all.txt")
    if pa:
        extra = _a_packages_all_line(pa, pkg)
        for k, v in extra.items():
            out.setdefault(k, v)
        if extra and "path" not in out:
            out["path"] = "packages_all.txt"
        out["listed"] = bool(extra)
    return out


def _a_open_l1(l1) -> EvidenceFS | None:
    if l1 is None or isinstance(l1, EvidenceFS):
        return l1
    from evidence.android import RcreconCollection
    return RcreconCollection(str(l1))


def identify_android(fs: EvidenceFS, catalogs=None, l1=None) -> dict:
    """Android 증거에서 Claude(com.anthropic.claude)·Codex(com.openai.chatgpt)의 설치, 판, 데이터, 원격 지표를 식별한다.

    판의 출처: 라이브는 dumpsys package, 전체 추출본은 data/system/packages.xml(텍스트 또는 ABX; 없으면 data/app 경로만),
    L1 수집본은 package_<패키지>.txt, 앱 폴더 추출본(과 L2 수집본)은 l1(L1 수집본 폴더 경로 또는 어댑터)이 있으면 그 값,
    없으면 unknown.
    """
    cats = catalogs if catalogs is not None else load_catalogs()
    inds = _a_indicators(cats)
    live = bool(fs.supports_commands)
    sub = getattr(fs, "sub_kind", "")
    layout = getattr(fs, "layout", "") if not sub else ("app" if sub == "l2" else "")
    l1fs = _a_open_l1(l1)
    profs = fs.profiles()
    notes: list = []

    root_ok = None
    if live:
        root_ok = bool(getattr(fs, "is_root", lambda: False)())
        if not root_ok:
            notes.append("루트가 없어 앱 데이터 폴더와 원격 지표는 확인하지 못했다(dumpsys 판 정보만).")

    pkgxml: dict | None = None
    if layout == "full":
        raw = None
        try:
            if fs.exists("data/system/packages.xml"):
                raw = fs.read_bytes("data/system/packages.xml", 64 << 20)
        except (OSError, ValueError):
            raw = None
        if raw is not None:
            try:
                pkgxml = parse_packages_xml(raw)
                notes.append("packages.xml 형식: " + ("ABX 이진" if is_abx(raw) else "텍스트"))
            except (ValueError, _a_ET.ParseError) as e:
                notes.append(f"packages.xml을 읽지 못했습니다: {e}")
        else:
            notes.append("data/system/packages.xml 이 없어 판은 unknown 이다(data/app 경로만 확인).")

    services = []
    for prod, spec in _A_TARGETS.items():
        pkg = spec["pkg"]
        entries = []
        for prof in profs:
            root = prof.vars.get("APPDATA_ROOT", prof.root)
            ddir = f"{root}/{pkg}"
            if live:
                data_present = (fs.exists(ddir) if root_ok else "unknown")
            elif sub == "l1":
                data_present = "unknown"
            else:
                data_present = fs.exists(ddir)
            entries.append((prof, ddir, data_present))
        chosen = [e for e in entries if e[2] is True] or entries[:1]

        # 판·설치는 사용자와 무관한 기기 단위 정보이므로 한 번 구한다
        ev: list = []
        info: dict = {}
        installed: object = "unknown"
        if live:
            r = fs.run(["shell", "dumpsys", "package", pkg])
            txt = r.stdout.decode("utf-8", "replace") if r.returncode == 0 else ""
            info = parse_package_dump(txt, pkg)
            installed = bool(info) if r.returncode == 0 else "unknown"
            if info:
                ev.append({"what": "dumpsys package", "path": f"dumpsys package {pkg}"})
        elif sub == "l1":
            info = _a_l1_info(fs, pkg)
            if info.get("path"):
                installed = True
                ev.append({"what": "L1 수집본 패키지 정보", "path": info["path"]})
            elif info.get("listed") is False:
                installed = False
            elif sub == "l1":
                installed = False if fs.exists("packages_all.txt") else "unknown"
        else:
            app_dir = ""
            if layout == "full":
                if pkgxml is not None and pkg in pkgxml:
                    p = pkgxml[pkg]
                    info = {k: p[k] for k in ("versionName", "versionCode", "uid") if p.get(k)}
                    installed = True
                    ev.append({"what": "data/system/packages.xml", "path": "data/system/packages.xml"})
                app_dir = _a_find_app_dir(fs, pkg)
                if app_dir:
                    installed = True
                    ev.append({"what": "설치 폴더(data/app)", "path": app_dir})
                if installed is not True and any(e[2] is True for e in entries):
                    installed = True
                if installed is not True:
                    installed = False if (pkgxml is not None or fs.exists("data/app")) else "unknown"
            else:
                if any(e[2] is True for e in entries):
                    installed = True        # 앱 데이터 폴더가 있으면 설치되어 있던 앱이다
                else:
                    installed = "unknown"
                if l1fs is not None:
                    li = _a_l1_info(l1fs, pkg)
                    if li.get("path"):
                        info = li
                        ev.append({"what": "같은 사건의 L1 수집본 패키지 정보", "path": li["path"]})
        for prof, ddir, present in chosen:
            evp = list(ev)
            if present is True:
                evp.append({"what": "앱 데이터 폴더", "path": ddir})
            hits, checked = ([], [])
            if present is True:
                hits, checked = _a_scan_indicators(fs, inds, prof, pkg, prod)
            comp = {k: info[k] for k in ("versionCode", "uid") if info.get(k)}
            svc = {"product": prod, "app": spec["app"], "installed": installed,
                   "version": info.get("versionName") or "unknown",
                   "components": comp, "data_present": present, "profile": prof.name,
                   "rc_indicators": hits, "rc_checked": checked, "evidence": evp}
            if info.get("versionName") is None and info.get("versionCode"):
                svc["version_note"] = "versionName을 알 수 없습니다(versionCode만 있음)"
            services.append(svc)
    out = {"platform": "A", "profiles": [p.name for p in profs], "services": services}
    if notes:
        out["notes"] = notes
    return out

# =====================================================================================
# Android 부분 끝
# =====================================================================================


# =====================================================================================
# 공용 진입점
# =====================================================================================
def identify(fs: EvidenceFS, catalogs=None) -> dict:
    """fs.platform 으로 나누어 Windows 또는 Android 식별을 부른다."""
    if fs.platform == "W":
        return identify_windows(fs, catalogs)
    if fs.platform == "A":
        fn = globals().get("identify_android")
        if fn is None:
            raise NotImplementedError("이 증거 형태의 Android 식별은 아직 지원하지 않습니다")
        return fn(fs, catalogs) if catalogs is not None else fn(fs)
    raise ValueError(f"알 수 없는 플랫폼: {fs.platform!r}")
