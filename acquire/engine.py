"""정의 파일 기반 수집 엔진(docs/UI_v2_설계.md 3장 U3).

plan(): 정의 파일(catalog/*.json)의 artifacts 가운데 어댑터 플랫폼·제품에 맞는 항목을 경로로 풀어 수집 목록을 만든다.
acquire(): 휘발성 순서로 실행하고 out_dir 아래에 표준 수집본(manifest.csv 등)을 쓴다.

원본은 읽기만 한다. 어댑터(EvidenceFS)에는 쓰기 메서드가 없고, 이 엔진은 out_dir 에만 쓴다.

폴더 배치
  win/        Windows 수집본(dot_claude, dot_codex, pkg_..., localappdata_... 같은 기존 win_full 배치)
  win_evt/    이벤트 로그(evtx), Prefetch, SRUM
  and_l1/     Android 명령 출력
  and_l2/     앱 폴더 tar(<패키지>.tar)

fs.shell(argv) 규약(evidence/base.py): Android 는 기기 안에서 실행할 명령(예: ["dumpsys", "package", "com.x"])을 argv 로 넘긴다
(adb shell 로 감싸는 일은 어댑터가 한다). Windows 라이브는 호스트에서 실행할 argv 를 그대로 넘긴다.
"""
from __future__ import annotations

import csv
import fnmatch
import hashlib
import io
import json
import os
import re
import shlex
import tarfile
import tempfile
import time
from pathlib import Path

from evidence.base import EvidenceFS, FileInfo, Profile, norm, resolve_vars, utcnow

TOOL_ROOT = Path(__file__).resolve().parent.parent
CATALOG_DIR = TOOL_ROOT / "catalog"
MANIFEST_COLS = ["rel_path", "is_dir", "size", "ctime_utc", "mtime_utc", "atime_utc", "sha256", "copied", "meta_src"]
HASH_MAX_MB = 64                 # 복사하지 않는 대상(list_hash)의 해시 상한. 넘으면 SKIPPED_LARGE
CHUNK = 1 << 20
PRODUCT_PACKAGES = {"claude": "com.anthropic.claude", "codex": "com.openai.chatgpt"}
NO_EXCLUDE_TARGETS = ("dot_claude", "work")      # 증거 본체이므로 제외 폴더 규칙을 적용하지 않는다
CODEX_EXTRA_EXCLUDES = [".plugin-appserver", "codex-windows-runtime-framework-*", "node_modules"]
EVT_PREFIXES = ("evtx\\", "prefetch\\", "srum\\")
# Windows 변수 가운데 어댑터가 주지 않을 수 있는 시스템 변수의 기본값(볼륨 루트 기준)
SYS_VARS = {"SystemRoot": "Windows", "SYSTEMROOT": "Windows", "ProgramData": "ProgramData",
            "PROGRAMDATA": "ProgramData", "SystemDrive": ""}
# 이벤트 로그(evtx)는 수집하지 않는다(2026-11-26 연구자 결정). 이미 받은 수집본의 evtx 는 그대로 읽는다
EVTX_IDS = ("os.evtx_security", "os.evtx_system", "os.evtx_application", "os.evtx_sysmon", "os.evtx_powershell")
SKIP_IDS = {**{k: "이벤트 로그(evtx)는 수집하지 않습니다" for k in EVTX_IDS},
            "os.excluded_dirs": "복사 대상 안의 제외 폴더 규칙(별도 수집 동작 없음)",
            "os.extra_paths": "조사자가 직접 지정하는 추가 경로(자동 수집 대상 아님)",
            "os.work_dir": "에이전트 작업 폴더 경로는 조사자가 직접 지정합니다",
            "os.bundle_manifest": "수집 결과의 manifest는 수집 엔진이 만듭니다",
            "os.recycle_bin": "사용자 SID가 필요해 자동으로 수집하지 않습니다",
            "os.clock_ntp": "시계는 별도 모듈로 측정합니다", "os.clock_host": "시계는 별도 모듈로 측정합니다",
            "os_android.clock_device": "시계는 별도 모듈로 측정합니다",
            "os_android.bugreport": "adb bugreport는 PC에서 실행하는 명령이라 여기서 실행하지 않습니다",
            "os_android.app_version": "패키지 정보에서 자동으로 뽑습니다"}


class Cancelled(Exception):
    pass


# ====================================================================== 공용 도우미
def _lp(path) -> str:
    """Windows 긴 경로 접두사."""
    p = os.path.abspath(str(path))
    if os.name == "nt" and len(p) > 240 and not p.startswith("\\\\?\\"):
        return "\\\\?\\" + p
    return p


def _csv_text(rows: list, cols: list) -> bytes:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(cols)
    for r in rows:
        w.writerow([r.get(c, "") for c in cols])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


def _w(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(_lp(path), "wb") as f:
        f.write(data)


def _parse_utc(s: str):
    try:
        m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z", s or "")
        if not m:
            return None
        import calendar
        base = calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0))
        return base + (int((m.group(7) or "0")[:6].ljust(6, "0")) / 1e6)
    except (ValueError, OverflowError):
        return None


def load_catalogs(catalog_dir=None) -> dict:
    """catalog/*.json 을 {파일 이름(확장자 제외): 사전} 으로 읽는다."""
    d = Path(catalog_dir) if catalog_dir else CATALOG_DIR
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob("*.json"))}


def _iter_catalogs(catalogs):
    if isinstance(catalogs, dict):
        if "artifacts" in catalogs:
            yield catalogs
        else:
            yield from catalogs.values()
    else:
        yield from catalogs


def _ci_eq(a: str, b: str) -> bool:
    return a.lower() == b.lower()


# ====================================================================== 계획
def _wild_re(pattern_seg_list: list[str]) -> re.Pattern:
    parts = []
    for seg in pattern_seg_list:
        parts.append("".join("(.*?)" if ch == "*" else "(.)" if ch == "?" else re.escape(ch) for ch in seg))
    return re.compile("^" + "/".join(parts) + "$", re.I)


def _dest_for(coll: str, src_pattern: str, match_path: str, alt_leaf: str | None = None) -> str:
    """수집본 안의 배치 경로. 정의 파일 collection_path 의 '*' 를 원본 패턴이 잡은 값으로 채운다."""
    if "*" not in coll:
        return coll
    n_coll = coll.count("*")
    pat = src_pattern.replace("\\", "/")
    caps: list[str] = []
    try:
        m = _wild_re(pat.split("/")).match(match_path)
        if m:
            caps = [g for g in m.groups() if g is not None]
    except re.error:
        caps = []
    if len(caps) == n_coll:
        out, i = [], 0
        for ch in coll:
            if ch == "*":
                out.append(caps[i])
                i += 1
            else:
                out.append(ch)
        return "".join(out)
    leaf = match_path.rsplit("/", 1)[-1]
    out = coll
    # 패턴이 다르면 일치한 이름 전체를 마지막 '*' 에 넣는다(예: programdata_* <- ProgramData 아래 폴더 이름)
    idx = out.rfind("*")
    prefix = out[:idx]
    if "\\" in prefix.rsplit("*", 1)[-1] or n_coll == 1:
        return out[:idx] + leaf + out[idx + 1:]
    return out.replace("*", leaf)


def _expand_alternatives(path: str) -> list[str]:
    """'%ProgramData%\\*A*|*B*' 처럼 마지막 단계가 '|' 로 갈린 패턴을 펼친다."""
    if "|" not in path or "(" in path:
        return [path]
    head, _, last = path.replace("/", "\\").rpartition("\\")
    return [f"{head}\\{alt}" if head else alt for alt in last.split("|")]


def _glob_ci(fs: EvidenceFS, pattern: str) -> list[FileInfo]:
    try:
        return fs.glob(pattern)
    except (OSError, ValueError, NotImplementedError):
        return []


def _measure(fs: EvidenceFS, fi: FileInfo, excludes: list, skip_src: set) -> tuple[int, int]:
    """대상 하나의 (복사할 파일 수, 바이트). 제외 폴더와 다른 방식 대상은 뺀다."""
    if not fi.is_dir:
        return (0, 0) if fi.path.lower() in skip_src else (1, fi.size or 0)
    n = b = 0
    stack = [fi.path]
    while stack:
        d = stack.pop()
        try:
            items = fs.list(d)
        except (OSError, NotImplementedError):
            continue
        for it in items:
            name = it.path.rsplit("/", 1)[-1]
            if it.path.lower() in skip_src:
                continue
            if it.is_dir:
                if any(fnmatch.fnmatch(name.lower(), x.lower()) for x in excludes):
                    continue
                stack.append(it.path)
            else:
                n += 1
                b += it.size or 0
    return n, b


def _folder_of(device: str, method: str, coll: str, aid: str) -> str:
    if device == "W":
        c = coll.lower()
        return "win_evt" if c.startswith(EVT_PREFIXES) else "win"
    if coll.endswith(".tar"):
        return "and_l2"
    return "and_l1"


def _android_pkg_root(fs: EvidenceFS, profile: Profile, pkg: str) -> str | None:
    for cand in (f"{profile.root}/{pkg}", f"data/data/{pkg}", f"data/user/0/{pkg}", pkg):
        try:
            st = fs.stat(cand)
        except (OSError, ValueError):
            st = None
        if st is not None and st.is_dir:
            return norm(cand)
    return None


def _evt_copy_source(path_text: str) -> str | None:
    """'wevtutil epl Microsoft-Windows-Sysmon/Operational' -> 이벤트 로그 파일 경로."""
    m = re.match(r"wevtutil\s+epl\s+(\S+)", path_text)
    if not m:
        return None
    return "Windows/System32/winevt/Logs/" + m.group(1).replace("/", "%4") + ".evtx"


def _drive_of(fs: EvidenceFS) -> str:
    """원본 배치에서 쓸 드라이브 문자. 이 PC 라이브는 시스템 드라이브, 그 밖에는 알 수 없으므로 '_'."""
    from evidence.windows import LocalLive
    if isinstance(fs, LocalLive):
        return (os.environ.get("SystemDrive") or "C:").rstrip(":\\/") or "C"
    return "_"


def plan(fs: EvidenceFS, catalogs, products: list, profile: Profile | None = None,
         credential_mode: str = "hash_only", selective: bool = False, layout: str = "legacy") -> list[dict]:
    """수집 목록. 항목 키: id, name, src, collection_path, method, volatility, exists, files, bytes + 실행 정보.

    child_of: 상위 항목이 함께 복사되는 경우(같은 copy)는 목록에서 뺀다. 다른 방식(hash_only, list_hash)인
    자식은 남기고, 상위 복사에서 그 원본 경로를 제외한다.
    credential_mode: "hash_only"(정의 파일 그대로) 또는 "mask"(자격 증명 파일을 마스킹 사본으로).
    selective: True 이면 폴더 전체를 복사하는 넓은 항목(정의 파일 broad=true)을 빼고 분석에 쓰는 좁은 항목만 수집한다.
    layout: "original" 이면 수집본 안에 원본 경로를 그대로 둔다(<드라이브>\\Users\\...). "legacy" 는 정의 파일 이름.
    """
    if layout not in ("legacy", "original"):
        raise ValueError("layout 은 legacy 또는 original")
    if credential_mode not in ("hash_only", "mask"):
        raise ValueError("credential_mode 는 hash_only 또는 mask")
    if profile is None:
        ps = fs.profiles()
        if not ps:
            raise ValueError("프로필이 없습니다. 수집 계획에 프로필을 지정하세요")
        profile = ps[0]
    pvars = dict(SYS_VARS) if fs.platform == "W" else {}
    pvars.update(profile.vars)
    prof = Profile(profile.name, profile.root, pvars)

    arts, excludes = [], []
    for cat in _iter_catalogs(catalogs):
        cprod = cat.get("product", "")
        if not (cprod in products or cprod.startswith("os")):
            continue
        for a in cat.get("artifacts", []):
            if a.get("device") != fs.platform:
                continue
            arts.append((cprod, a))
            if a["id"] == "os.excluded_dirs":
                excludes = list(a.get("exclude_names", []))
                if "codex" in products:
                    excludes += a.get("exclude_names_codex_extra", []) + CODEX_EXTRA_EXCLUDES
    by_id = {a["id"]: (c, a) for c, a in arts}
    drive = _drive_of(fs) if layout == "original" else ""

    def ancestors(a):
        out, cur = [], a
        while cur.get("child_of") and cur["child_of"] in by_id:
            cur = by_id[cur["child_of"]][1]
            if selective and cur.get("broad"):
                continue    # 넓은 상위는 수집하지 않으므로 자식이 대신 수집된다
            out.append(cur)
        return out

    items: list[dict] = []
    for cprod, a in arts:
        aid, method = a["id"], a["method"]
        if aid in SKIP_IDS:
            continue
        if selective and a.get("broad"):
            continue
        # 같은 방식의 상위가 있으면 중복 수집하지 않는다
        if method == "copy" and ancestors(a):
            continue
        if method == "hash_only" and credential_mode == "mask":
            method = "mask"
        colls = a["collection_path"] if isinstance(a["collection_path"], list) else [a["collection_path"]]
        coll = colls[0]
        it = {"id": aid, "name": a.get("name") or aid, "product": cprod, "device": fs.platform,
              "src": a.get("path") or a.get("adb") or "", "collection_path": coll, "method": method,
              "volatility": a.get("volatility", 9), "exists": False, "files": 0, "bytes": 0,
              "matches": [], "folder": "", "required": bool(a.get("required")), "child_of": a.get("child_of", ""),
              "note": "", "skip_reason": "", "layout": layout}
        _fill_item(fs, prof, a, it, excludes, products)
        if layout == "original" and fs.platform == "W" and it.get("kind") == "path":
            # 원본 배치: 수집본 안 위치를 원본 경로로(프로필 폴더 증거는 Users\<프로필> 을 앞에 붙인다)
            from core.layout import orig_rel_of
            pre = "" if prof.root else f"Users/{prof.name}/"
            for m in it["matches"]:
                m["dest"] = orig_rel_of(drive, pre + m["src"])
        items.append(it)

    # 다른 방식 자식의 원본 경로는 상위 복사에서 뺀다
    for it in items:
        if it["method"] in ("hash_only", "mask", "list_hash") and it["child_of"]:
            for m in it["matches"]:
                for other in items:
                    if other["method"] == "copy" and other["id"] != it["id"] and \
                            any(m["src"].lower().startswith(o["src"].lower() + "/") for o in other["matches"]):
                        other.setdefault("exclude_src", []).append(m["src"])
    for it in items:
        if it["method"] == "copy":
            skip = {x.lower() for x in it.get("exclude_src", [])}
            n = b = 0
            for m in it["matches"]:
                fi = FileInfo(m["src"], m["is_dir"], m["size"])
                nn, bb = _measure(fs, fi, it.get("excludes", []), skip)
                m["files"], m["bytes"] = nn, bb
                n += nn
                b += bb
            it["files"], it["bytes"] = n, b
    items.sort(key=lambda x: (x["volatility"], x["id"]))
    return items


def _fill_item(fs, prof: Profile, a: dict, it: dict, excludes: list, products: list):
    method, aid = it["method"], a["id"]
    coll = it["collection_path"]
    it["folder"] = _folder_of(fs.platform, method, coll, aid)
    text = a.get("adb") or a.get("path") or ""
    # ---- 명령형
    if method == "command" or (fs.platform == "A" and a.get("adb")):
        it["kind"] = "command"
        if fs.platform == "A":
            argv = _android_argv(text)
            it["argv"] = argv
            it["ctx_key"] = _ctx_key(a["collection_path"])
            it["exists"] = bool(fs.supports_commands and argv)
            if not fs.supports_commands:
                it["skip_reason"] = "라이브 연결이 아니어서 명령을 실행할 수 없습니다"
            return
        # Windows 명령
        src = _evt_copy_source(text)
        if src:
            it["ctx_key"] = ""
            if fs.supports_commands:
                it["kind"] = "evtx_live"
                it["argv_log"] = text.split()[2]
                it["exists"] = True
            else:
                st = _safe_stat(fs, src)
                it["kind"] = "copy"
                it["method"] = "copy"
                it["src"] = src
                it["matches"] = [{"src": src, "dest": coll, "is_dir": False, "size": st.size if st else 0}] if st else []
                it["exists"] = bool(st)
                it["files"], it["bytes"] = (1, st.size or 0) if st else (0, 0)
            return
        it["kind"] = "ctx"
        it["ctx_key"] = _ctx_key(a["collection_path"])
        it["exists"] = True if (fs.supports_commands or aid in _OFFLINE_CTX) else False
        if not it["exists"]:
            it["skip_reason"] = "라이브 연결이 아니어서 명령을 실행할 수 없습니다"
        elif aid in _OFFLINE_CTX and not fs.supports_commands:
            it["kind"] = "ctx_offline"
        it["text"] = text
        return
    # ---- 경로형
    if fs.platform == "A":
        if coll.endswith(".tar"):
            pkg = coll[:-4]
            root = _android_pkg_root(fs, prof, pkg)
            it["kind"] = "tar"
            it["pkg"] = pkg
            it["src"] = root or f"{prof.root}/{pkg}"
            it["exists"] = root is not None
            if root:
                it["matches"] = [{"src": root, "dest": coll, "is_dir": True, "size": None}]
                n = b = 0
                for f in fs.walk(root):
                    if not f.is_dir:
                        n += 1
                        b += f.size or 0
                it["files"], it["bytes"] = n, b
            elif not root:
                it["skip_reason"] = "앱 폴더가 없습니다"
            return
        it["skip_reason"] = "해석할 수 없는 Android 경로"
        return
    if "<" in text or "-ExtraPaths" in text or "#" in text or text.startswith(("Get-", "fsutil", "w32tm")):
        if "#" in text and "%" in text:
            it["kind"] = "ctx_offline"
            it["ctx_key"] = _ctx_key(a["collection_path"])
            it["text"] = text
            it["exists"] = True
            return
        it["skip_reason"] = "경로로 풀 수 없는 정의"
        return
    if isinstance(a["collection_path"], str) and a["collection_path"].startswith("context.json:"):
        # list_hash 로 context.json 에 남기는 항목(실행 파일 등)
        it["kind"] = "ctx_file"
        it["ctx_key"] = _ctx_key(a["collection_path"])
    else:
        it["kind"] = "path"
    pats = []
    for alt in _expand_alternatives(text):
        try:
            pats.append(resolve_vars(alt, prof))
        except KeyError as e:
            it["skip_reason"] = f"경로 변수를 풀 수 없습니다: {e}"
            return
    if "**" in coll and it["kind"] == "path" and method == "copy" and "*" in coll:
        pass
    seen = set()
    for pat in pats:
        for fi in _glob_ci(fs, pat):
            if fi.path in seen:
                continue
            seen.add(fi.path)
            it["matches"].append({"src": fi.path, "dest": _dest_for(coll, pat, fi.path), "is_dir": fi.is_dir,
                                  "size": fi.size, "pat": pat})
    it["src"] = pats[0] if len(pats) == 1 else "|".join(pats)
    it["exists"] = bool(it["matches"])
    if method == "copy":
        # 복사할 때 제외 폴더 규칙: 정의 파일의 이름 목록(증거 본체 대상은 제외)
        it["excludes"] = [] if coll.split("\\")[0] in NO_EXCLUDE_TARGETS else list(excludes)
    elif method in ("list_hash", "hash_only", "mask"):
        n = b = 0
        for m in it["matches"]:
            if m["is_dir"]:
                for f in fs.walk(m["src"]):
                    if not f.is_dir:
                        n += 1
                        b += f.size or 0
            else:
                n += 1
                b += m["size"] or 0
        it["files"], it["bytes"] = n, b


def _safe_stat(fs, path):
    try:
        return fs.stat(path)
    except (OSError, ValueError):
        return None


def _ctx_key(coll) -> str:
    c = coll[0] if isinstance(coll, list) else coll
    return c.split("$.", 1)[1].split("[", 1)[0] if isinstance(c, str) and c.startswith("context.json:$.") else ""


def _android_argv(text: str) -> list:
    t = re.sub(r"\s*\(.*?\)\s*$", "", text.strip())        # "(전체 버퍼; ...)" 같은 설명 제거
    if not t or t.startswith(("bugreport", "L2")) or "<" in t:
        return []
    try:
        return shlex.split(t)
    except ValueError:
        return t.split()


_OFFLINE_CTX = {"claude.installed_versions", "claude.permission_mode"}

_PS = "powershell"


def _ps(script: str) -> list:
    return [_PS, "-NoProfile", "-NonInteractive", "-Command", script]


def _win_ctx_argv(it: dict) -> list | None:
    aid, text = it["id"], it.get("text", "")
    pats = re.search(r"\((.*)\)", text)
    plist = [p.strip() for p in re.split(r"[|,]", pats.group(1))] if pats else []
    if aid.endswith("appx_packages"):
        cond = " -or ".join(f"$_.Name -like '{p}'" for p in plist if p.replace("*", "").strip("%"))
        return _ps("Get-AppxPackage | Where-Object { " + cond + " } | Select-Object Name,PackageFamilyName,Version,"
                   "Architecture,SignatureKind,InstallLocation | ConvertTo-Json -Depth 3")
    if aid.endswith("procs"):
        cond = " OR ".join(f"Name LIKE '{p.strip('%')}%'" for p in plist)
        return _ps("Get-CimInstance Win32_Process -Filter \"" + cond + "\" | Select-Object ProcessId,Name,CommandLine"
                   " | ConvertTo-Json -Depth 3")
    if aid == "os.services":
        rx = "|".join(plist)
        return _ps(f"Get-Service | Where-Object {{ $_.Name -match '{rx}' }} | Select-Object Name,Status,StartType"
                   " | ConvertTo-Json -Depth 3")
    if aid == "os.ipv4":
        return _ps("Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } |"
                   " Select-Object -ExpandProperty IPAddress | ConvertTo-Json")
    if aid == "os.w32tm_status":
        return ["w32tm.exe", "/query", "/status"]
    if aid == "os.usn_journal":
        return ["fsutil.exe", "usn", "queryjournal", "C:"]
    if aid == "os.os_build_tz":
        return _ps("[pscustomobject]@{os_build=(Get-CimInstance Win32_OperatingSystem).BuildNumber;"
                   "tz=(Get-TimeZone).Id} | ConvertTo-Json")
    if aid == "os.env_disable_updates":
        return _ps("[Environment]::GetEnvironmentVariable('DISABLE_UPDATES','User')")
    if aid.endswith("version_cmd"):
        return ["claude", "--version"]
    return None


# ====================================================================== 수집
class _Out:
    """하위 폴더 하나의 쓰기 상태."""

    def __init__(self, base: Path, name: str):
        self.dir = base / name
        self.name = name
        self.rows: list[dict] = []
        self.locked: list[dict] = []
        self.log: list[dict] = []
        self.ctx: dict = {}
        self.exit_rows: list[dict] = []
        self.extra_files: set = set()

    def logev(self, event: str, **kw):
        self.log.append({"ts_utc": utcnow(), "event": event, **kw})


def _check_out_dir(fs: EvidenceFS, out_dir: Path):
    out = Path(os.path.abspath(out_dir))
    cands = [fs.source, getattr(fs, "root", None), getattr(fs, "mount_path", None), getattr(fs, "path", None)]
    for c in cands:
        if not c or not isinstance(c, (str, os.PathLike)):
            continue
        try:
            if not os.path.isdir(str(c)):
                continue
            s = os.path.normcase(os.path.abspath(str(c)))
            o = os.path.normcase(str(out))
            if os.path.commonpath([s, o]) == s:
                raise ValueError(f"수집 폴더가 증거 원본 안에 있습니다. 원본에는 쓰지 않습니다: {out} (원본 {c})")
        except ValueError as e:
            if "증거 원본" in str(e):
                raise


def _sha_of(fs: EvidenceFS, path: str, limit_mb: int | None = None):
    h = hashlib.sha256()
    n = 0
    with fs.open(path) as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            h.update(b)
            n += len(b)
    return h.hexdigest().upper(), n


def _fi_row(fi: FileInfo, rel: str, sha: str, copied: int, size=None, meta="") -> dict:
    return {"rel_path": rel, "is_dir": "1" if fi.is_dir else "0",
            "size": "" if fi.is_dir else (fi.size if size is None else size),
            "ctime_utc": fi.ctime_utc, "mtime_utc": fi.mtime_utc, "atime_utc": fi.atime_utc,
            "sha256": sha, "copied": str(copied), "meta_src": meta or fi.meta_src or ("dir" if fi.is_dir else "adapter")}


def acquire(fs: EvidenceFS, plan: list, out_dir, progress=None, cancel=None, context: dict | None = None) -> dict:
    """plan 을 휘발성 순서로 실행해 out_dir 아래에 수집본을 쓴다.

    progress(완료 수, 전체 수, 현재 대상), cancel() -> True 이면 중단(그때까지의 결과는 manifest 로 남긴다).
    context: context.json 에 넣을 추가 값(label, product, profile 등).
    반환: {out_dir, started_utc, ended_utc, cancelled, items[], folders[], files, bytes, locked[], errors[]}
    """
    out_base = Path(out_dir)
    _check_out_dir(fs, out_base)
    out_base.mkdir(parents=True, exist_ok=True)
    ctx = dict(context or {})
    if any(p.get("layout") == "original" for p in plan):
        ctx["layout"] = "original"   # 원본 경로 배치(core/layout.py). 분석은 legacy 가상 경로로 읽는다
    outs: dict[str, _Out] = {}
    result = {"out_dir": str(out_base), "started_utc": utcnow(), "cancelled": False, "items": [], "files": 0,
              "bytes": 0, "locked": [], "errors": []}

    def out(name: str) -> _Out:
        if name not in outs:
            outs[name] = _Out(out_base, name)
        return outs[name]

    todo = sorted(plan, key=lambda x: (x["volatility"], x["id"]))
    total = len(todo)
    ctx_products = sorted({p["product"] for p in todo if not p["product"].startswith("os")})
    fs.note("acquire_start", out_dir=str(out_base), items=total)
    fs_log_start = len(fs.log)
    done = 0
    try:
        for it in todo:
            if cancel and cancel():
                raise Cancelled()
            if progress:
                progress(done, total, it["id"])
            o = out(it["folder"] or "win")
            st = {"id": it["id"], "status": "", "files": 0, "bytes": 0, "locked": 0}
            o.logev("item_start", id=it["id"], method=it["method"], src=it.get("src", ""))
            try:
                if not it.get("exists"):
                    st["status"] = "skipped"
                    st["reason"] = it.get("skip_reason") or "원본이 없습니다"
                else:
                    _run_item(fs, it, o, st, ctx, result, cancel)
                    st.setdefault("status", "ok")
            except Cancelled:
                st["status"] = "cancelled"
                o.logev("item_end", **st)
                result["items"].append(st)
                raise
            except Exception as e:  # 한 항목의 실패가 전체를 멈추지 않는다
                st["status"] = "error"
                st["reason"] = f"{type(e).__name__}: {e}"
                result["errors"].append({"id": it["id"], "error": st["reason"]})
            o.logev("item_end", **st)
            result["items"].append(st)
            done += 1
        if progress:
            progress(done, total, "")
    except Cancelled:
        result["cancelled"] = True
    finally:
        fs.note("acquire_end", cancelled=result["cancelled"])
        result["ended_utc"] = utcnow()
        fs_events = list(fs.log)
        result["folders"] = _finish(outs, ctx, fs, fs_events, result, ctx_products)
        for o in outs.values():
            result["locked"].extend(x["rel_path"] for x in o.locked)
    return result


def _run_item(fs, it, o: _Out, st: dict, ctx: dict, result: dict, cancel):
    kind, method = it.get("kind", "path"), it["method"]
    if kind == "command":
        _run_command(fs, it, o, st)
    elif kind == "evtx_live":
        _run_evtx_live(fs, it, o, st)
    elif kind in ("ctx", "ctx_offline"):
        _run_ctx(fs, it, o, st)
    elif kind == "tar":
        _run_tar(fs, it, o, st, cancel)
    elif kind == "ctx_file":
        for m in it["matches"]:
            sha, n = _sha_of(fs, m["src"]) if not m["is_dir"] else ("", 0)
            o.ctx[it["ctx_key"]] = {"path": m["src"], "size": n, "sha256": sha}
            st["files"] += 1
    else:  # path / copy
        for m in it["matches"]:
            if cancel and cancel():
                raise Cancelled()
            if method == "copy":
                _copy_match(fs, it, m, o, st, cancel)
            elif method in ("list_hash", "hash_only"):
                _hash_match(fs, m, o, st, copied=0, meta=method)
            elif method == "mask":
                _mask_match(fs, m, o, st)
            else:
                raise ValueError(f"알 수 없는 method: {method}")
    result["files"] += st["files"]
    result["bytes"] += st["bytes"]


def _mark_locked(o: _Out, rel: str, src: str, reason: str, st: dict, fi: FileInfo | None = None):
    o.locked.append({"rel_path": rel, "src_path": src, "reason": reason})
    row = _fi_row(fi or FileInfo(src, False, None), rel, "ERROR:" + reason[:200], 0, meta="locked")
    o.rows.append(row)
    st["locked"] += 1
    o.logev("locked", rel_path=rel, src=src, reason=reason[:200])


def _copy_file(fs, fi: FileInfo, rel: str, o: _Out, st: dict, cancel, mtime_from: FileInfo | None = None):
    """파일 하나를 복사하며 SHA-256 을 계산한다. 열 수 없으면 locked 로 남긴다."""
    dest = o.dir / rel.replace("\\", "/")
    try:
        src = fs.open(fi.path)
    except OSError as e:     # PermissionError 포함(공유 위반, 접근 거부)
        _mark_locked(o, rel, fi.path, str(e) or type(e).__name__, st, fi)
        return
    h = hashlib.sha256()
    n = 0
    try:
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            out_f = open(_lp(dest), "wb")
        except OSError as e:
            o.rows.append(_fi_row(fi, rel, "ERROR:대상 쓰기 실패 " + str(e)[:150], 0, meta="write_error"))
            st["status"] = "partial"
            o.logev("write_error", rel_path=rel, error=str(e)[:200])
            return
        try:
            with out_f:
                while True:
                    b = src.read(CHUNK)
                    if not b:
                        break
                    h.update(b)
                    out_f.write(b)
                    n += len(b)
                    if cancel and cancel():
                        raise Cancelled()
        except OSError as e:
            try:
                os.remove(_lp(dest))
            except OSError:
                pass
            _mark_locked(o, rel, fi.path, "읽는 도중 실패: " + str(e), st, fi)
            return
        except Cancelled:
            try:
                os.remove(_lp(dest))
            except OSError:
                pass
            raise
    finally:
        try:
            src.close()
        except Exception:
            pass
    t = _parse_utc(fi.mtime_utc)
    if t:
        try:
            os.utime(_lp(dest), (_parse_utc(fi.atime_utc) or t, t))
        except OSError:
            pass
    o.rows.append(_fi_row(fi, rel, h.hexdigest().upper(), 1, size=n))
    st["files"] += 1
    st["bytes"] += n


def _copy_match(fs, it, m, o: _Out, st, cancel):
    dest_root = m["dest"]
    skip = {x.lower() for x in it.get("exclude_src", [])}
    excludes = it.get("excludes", [])
    top = fs.stat(m["src"]) or FileInfo(m["src"], m["is_dir"], m["size"])
    if not top.is_dir:
        if top.path.lower() in skip:
            return
        _copy_file(fs, top, dest_root, o, st, cancel)
        return
    o.rows.append(_fi_row(top, dest_root, "", 1))
    stack = [top.path]
    while stack:
        d = stack.pop()
        try:
            items = fs.list(d)
        except OSError as e:
            _mark_locked(o, dest_root + "\\" + d[len(top.path):].lstrip("/").replace("/", "\\"), d,
                         "폴더 목록 실패: " + str(e), st)
            continue
        for fi in sorted(items, key=lambda x: x.path, reverse=True):
            rel = dest_root + "\\" + fi.path[len(top.path):].lstrip("/").replace("/", "\\")
            name = fi.path.rsplit("/", 1)[-1]
            if fi.path.lower() in skip:
                continue            # 다른 방식(해시만 등)으로 따로 처리되는 원본
            if fi.is_dir:
                if any(fnmatch.fnmatch(name.lower(), x.lower()) for x in excludes):
                    _list_excluded(fs, fi, rel, o)     # 복사하지 않고 목록·해시만(copied=0)
                    continue
                o.rows.append(_fi_row(fi, rel, "", 1))
                stack.append(fi.path)
            else:
                if cancel and cancel():
                    raise Cancelled()
                _copy_file(fs, fi, rel, o, st, cancel)


def _list_excluded(fs, fi: FileInfo, rel: str, o: _Out):
    o.rows.append(_fi_row(fi, rel, "", 0, meta="excluded"))
    stack = [(fi.path, rel)]
    while stack:
        d, r = stack.pop()
        try:
            items = fs.list(d)
        except OSError:
            continue
        for x in items:
            xr = r + "\\" + x.path.rsplit("/", 1)[-1]
            if x.is_dir:
                o.rows.append(_fi_row(x, xr, "", 0, meta="excluded"))
                stack.append((x.path, xr))
            else:
                o.rows.append(_fi_row(x, xr, _hash_or_flag(fs, x), 0, meta="excluded"))


def _hash_or_flag(fs, fi: FileInfo) -> str:
    if (fi.size or 0) > HASH_MAX_MB * (1 << 20):
        return "SKIPPED_LARGE"
    try:
        return _sha_of(fs, fi.path)[0]
    except OSError as e:
        return "ERROR:" + str(e)[:150]


def _hash_match(fs, m, o: _Out, st, copied: int, meta: str):
    top = fs.stat(m["src"]) or FileInfo(m["src"], m["is_dir"], m["size"])
    stack = [(top, m["dest"])]
    while stack:
        fi, rel = stack.pop()
        if fi.is_dir:
            o.rows.append(_fi_row(fi, rel, "", copied, meta=meta))
            try:
                for x in fs.list(fi.path):
                    stack.append((x, rel + "\\" + x.path.rsplit("/", 1)[-1]))
            except OSError as e:
                o.logev("list_error", path=fi.path, error=str(e)[:200])
        else:
            o.rows.append(_fi_row(fi, rel, _hash_or_flag(fs, fi), copied, meta=meta))
            st["files"] += 1
            st["bytes"] += fi.size or 0


def _mask_value(v):
    if isinstance(v, dict):
        return {k: _mask_value(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_mask_value(x) for x in v]
    return "***"


def _mask_match(fs, m, o: _Out, st):
    top = fs.stat(m["src"]) or FileInfo(m["src"], False, m["size"])
    rel = m["dest"]
    try:
        raw = fs.read_bytes(top.path)
    except OSError as e:
        _mark_locked(o, rel, top.path, str(e), st, top)
        return
    orig = hashlib.sha256(raw).hexdigest().upper()
    try:
        masked = (json.dumps(_mask_value(json.loads(raw.decode("utf-8-sig"))), ensure_ascii=False, indent=2) + "\n").encode()
    except ValueError:
        masked = b"***\n"
    _w(o.dir / rel.replace("\\", "/"), masked)
    row = _fi_row(top, rel, hashlib.sha256(masked).hexdigest().upper(), 1, size=len(masked), meta="masked")
    o.rows.append(row)
    o.logev("masked", rel_path=rel, original_sha256=orig, original_size=len(raw))
    st["files"] += 1
    st["bytes"] += len(masked)


def _run_command(fs, it, o: _Out, st):
    argv = it["argv"]
    if not fs.supports_commands:
        st["status"], st["reason"] = "skipped", "명령 실행 불가"
        return
    r = fs.shell(argv)   # 기기 안에서 실행(Android 는 adb shell, evidence/base.py 계약)
    o.logev("command", argv=argv, returncode=r.returncode, started_utc=r.started_utc, ended_utc=r.ended_utc)
    o.exit_rows.append({"item": it["collection_path"] if isinstance(it["collection_path"], str) else it["id"],
                        "exit_code": r.returncode, "args": " ".join(argv)})
    key = it.get("ctx_key")
    if key:
        o.ctx[key] = r.stdout.decode("utf-8", "replace").strip()
    else:
        name = it["collection_path"] if isinstance(it["collection_path"], str) else it["collection_path"][0]
        _w(o.dir / name.replace("\\", "/"), r.stdout)
        o.extra_files.add(name)
        if r.stderr:
            e = re.sub(r"\.[^.\\/]+$", "", name) + ".stderr.txt"
            _w(o.dir / e, r.stderr)
            o.extra_files.add(e)
    if r.returncode != 0:
        st["status"], st["reason"] = "error", f"종료 코드 {r.returncode}"
    st["files"] += 1
    st["bytes"] += len(r.stdout)


def _run_evtx_live(fs, it, o: _Out, st):
    name = it["collection_path"]
    dest = o.dir / name.replace("\\", "/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()
    argv = ["wevtutil.exe", "epl", it["argv_log"], str(dest)]
    r = fs.run(argv)
    o.logev("command", argv=argv, returncode=r.returncode, started_utc=r.started_utc, ended_utc=r.ended_utc)
    if r.returncode != 0 or not dest.exists():
        st["status"], st["reason"] = "error", f"wevtutil 종료 코드 {r.returncode}"
        return
    fi = FileInfo(it["argv_log"], False, dest.stat().st_size, meta_src="wevtutil")
    sha = hashlib.sha256(dest.read_bytes()).hexdigest().upper()
    o.rows.append(_fi_row(fi, name, sha, 1, meta="wevtutil"))
    st["files"] += 1
    st["bytes"] += fi.size


def _run_ctx(fs, it, o: _Out, st):
    aid = it["id"]
    if aid.endswith("installed_versions"):
        return _ctx_installed_versions(fs, it, o, st)
    if aid.endswith("permission_mode"):
        return _ctx_permission_mode(fs, it, o, st)
    argv = _win_ctx_argv(it)
    if not argv:
        st["status"], st["reason"] = "skipped", "실행할 명령이 정의되지 않았습니다"
        return
    r = fs.run(argv)
    o.logev("command", argv=argv, returncode=r.returncode, started_utc=r.started_utc, ended_utc=r.ended_utc)
    text = r.stdout.decode("utf-8", "replace").strip()
    try:
        val = json.loads(text) if text[:1] in "[{" else text
    except ValueError:
        val = text
    if it["id"] == "os.os_build_tz" and isinstance(val, dict):
        o.ctx.update(val)
    else:
        o.ctx[it["ctx_key"] or aid] = val
    if r.returncode != 0:
        st["status"], st["reason"] = "error", f"종료 코드 {r.returncode}"
    st["files"] += 1


def _user_path(fs, text: str) -> str | None:
    prof = fs.profiles()[0] if fs.profiles() else None
    if not prof:
        return None
    try:
        return resolve_vars(text.split("#")[0], prof)
    except KeyError:
        return None


def _ctx_installed_versions(fs, it, o, st):
    p = _user_path(fs, it["src"] if "%" in it.get("src", "") else it.get("text", ""))
    names = []
    if p and fs.exists(p):
        names = [x.path.rsplit("/", 1)[-1] for x in fs.list(p)]
    o.ctx[it["ctx_key"] or "installed_versions"] = names
    st["files"] += 1


def _ctx_permission_mode(fs, it, o, st):
    p = _user_path(fs, it.get("text") or it["src"])
    val = None
    if p and fs.exists(p):
        try:
            d = json.loads(fs.read_bytes(p, 1 << 20).decode("utf-8-sig"))
            for k in (it.get("text") or it["src"]).split("#", 1)[1].split("."):
                d = d[k]
            val = d
        except (ValueError, KeyError, TypeError, OSError):
            val = None
    o.ctx[it["ctx_key"] or "permission_mode"] = val
    st["files"] += 1


def _run_tar(fs, it, o: _Out, st, cancel):
    """앱 폴더를 <패키지>.tar 로 묶는다. 안의 파일별 해시는 <패키지>.members.csv 에 남긴다."""
    pkg, root = it["pkg"], it["matches"][0]["src"]
    tar_path = o.dir / f"{pkg}.tar"
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    members = []
    try:
        with tarfile.open(_lp(tar_path), "w", format=tarfile.GNU_FORMAT) as tf:
            top = fs.stat(root)
            ti = tarfile.TarInfo(pkg)
            ti.type, ti.mode, ti.mtime = tarfile.DIRTYPE, 0o755, _parse_utc(top.mtime_utc) if top else 0
            tf.addfile(ti)
            for fi in fs.walk(root):
                if cancel and cancel():
                    raise Cancelled()
                rel = pkg + fi.path[len(root):]
                ti = tarfile.TarInfo(rel)
                ti.mtime = _parse_utc(fi.mtime_utc) or 0
                if fi.is_dir:
                    ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                    tf.addfile(ti)
                    continue
                try:
                    src = fs.open(fi.path)
                except OSError as e:
                    _mark_locked(o, f"{pkg}.tar!{rel}", fi.path, str(e), st, fi)
                    o.rows.pop()      # tar 안의 파일은 manifest 행으로 남기지 않는다
                    continue
                with src:
                    ti.mode = 0o644
                    size = fi.size if fi.size is not None else None
                    if size is None:
                        data = src.read()
                        size = len(data)
                        src = io.BytesIO(data)
                    ti.size = size
                    h = hashlib.sha256()
                    wrapper = _HashLimited(src, size, h)
                    tf.addfile(ti, wrapper)
                    if wrapper.short:
                        o.logev("size_changed", path=fi.path, expected=size, read=wrapper.read_n)
                members.append({"rel_path": rel, "size": size, "sha256": h.hexdigest().upper()})
                st["files"] += 1
                st["bytes"] += size
    except Cancelled:
        raise
    sha = hashlib.sha256()
    with open(_lp(tar_path), "rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            sha.update(b)
    tstat = os.stat(_lp(tar_path))
    o.rows.append({"rel_path": f"{pkg}.tar", "is_dir": "0", "size": tstat.st_size,
                   "ctime_utc": "", "mtime_utc": "", "atime_utc": "", "sha256": sha.hexdigest().upper(),
                   "copied": "1", "meta_src": "tar"})
    mem = o.dir / f"{pkg}.members.csv"
    _w(mem, _csv_text(members, ["rel_path", "size", "sha256"]))
    o.extra_files.add(mem.name)


class _HashLimited:
    """정확히 size 바이트만 읽어 준다(원본이 줄거나 늘어도 tar 형식을 깨지 않는다)."""

    def __init__(self, f, size, h):
        self.f, self.left, self.h, self.read_n, self.short = f, size, h, 0, False

    def read(self, n=-1):
        if self.left <= 0:
            return b""
        n = self.left if n is None or n < 0 else min(n, self.left)
        b = self.f.read(n)
        if not b:
            b = b"\0" * n
            self.short = True
        else:
            self.read_n += len(b)
        self.left -= len(b)
        self.h.update(b)
        return b


# ---------------------------------------------------------------------- 마무리
def _finish(outs: dict, ctx: dict, fs, fs_events: list, result: dict, products: list) -> list:
    folders = []
    try:
        from core import VERSION as tool_ver
    except ImportError:
        tool_ver = ""
    for name, o in outs.items():
        o.dir.mkdir(parents=True, exist_ok=True)
        # 목록 마지막에 manifest 에 없는 부가 파일(명령 출력, stderr)도 넣는다
        known = {r["rel_path"] for r in o.rows}
        for rel in sorted(o.extra_files):
            if rel in known:
                continue
            p = o.dir / rel.replace("\\", "/")
            if p.is_file():
                s = p.stat()
                o.rows.append({"rel_path": rel.replace("/", "\\"), "is_dir": "0", "size": s.st_size,
                               "ctime_utc": "", "mtime_utc": _fmt_time(s.st_mtime), "atime_utc": "",
                               "sha256": hashlib.sha256(p.read_bytes()).hexdigest().upper(),
                               "copied": "1", "meta_src": "command_output"})
        if o.exit_rows:
            _w(o.dir / "adb_exitcodes.csv", _csv_text(o.exit_rows, ["item", "exit_code", "args"]))
            p = o.dir / "adb_exitcodes.csv"
            o.rows.append({"rel_path": "adb_exitcodes.csv", "is_dir": "0", "size": p.stat().st_size,
                           "ctime_utc": "", "mtime_utc": _fmt_time(p.stat().st_mtime), "atime_utc": "",
                           "sha256": hashlib.sha256(p.read_bytes()).hexdigest().upper(), "copied": "1",
                           "meta_src": "command_output"})
        context = {"label": ctx.get("label", ""), "product": (products[0] if len(products) == 1 else "multi"),
                   "products": products, "collected_utc": result["started_utc"], "finished_utc": result["ended_utc"],
                   "tool": "rcrecon", "tool_version": tool_ver, "evidence_source": fs.source,
                   "evidence_label": fs.label, "evidence_kind": fs.kind, "platform": fs.platform,
                   "profile": ctx.get("profile", ""), "folder": name}
        for k, v in ctx.items():
            context.setdefault(k, v)
        context.update(o.ctx)
        if name == "and_l1":
            _android_app_versions(o, context)
        _w(o.dir / "context.json", b"\xef\xbb\xbf" + (json.dumps(context, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        _w(o.dir / "locked_files.csv", _csv_text(o.locked, ["rel_path", "src_path", "reason"]))
        for fn in ("context.json", "locked_files.csv"):    # 기존 수집본처럼 부산물도 manifest 에 넣는다(로그 제외)
            p = o.dir / fn
            o.rows.append({"rel_path": fn, "is_dir": "0", "size": p.stat().st_size, "ctime_utc": "",
                           "mtime_utc": _fmt_time(p.stat().st_mtime), "atime_utc": "",
                           "sha256": hashlib.sha256(p.read_bytes()).hexdigest().upper(), "copied": "1",
                           "meta_src": "tool_output"})
        o.rows.sort(key=lambda r: r["rel_path"].lower())
        mbytes = _csv_text(o.rows, MANIFEST_COLS)
        _w(o.dir / "manifest.csv", mbytes)
        _w(o.dir / "manifest.sha256", (hashlib.sha256(mbytes).hexdigest().upper() + "\r\n").encode("ascii"))
        o.logev("folder_done", rows=len(o.rows), locked=len(o.locked))
        lines = [{"ts_utc": result["started_utc"], "event": "acquire_start", "folder": name}] + o.log
        lines += [{"event": "fs_log", **e} for e in fs_events]
        lines.append({"ts_utc": result["ended_utc"], "event": "acquire_end", "folder": name,
                      "cancelled": result["cancelled"]})
        _w(o.dir / "acquisition_log.jsonl",
           "".join(json.dumps(x, ensure_ascii=False, default=str) + "\n" for x in lines).encode("utf-8"))
        folders.append(name)
    return folders


def _fmt_time(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"


def _android_app_versions(o: _Out, context: dict):
    vers = {}
    for p in o.dir.glob("package_*.txt"):
        pkg = p.stem[len("package_"):]
        try:
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if "versionName=" in ln:
                    vers[pkg] = ln.strip()
                    break
        except OSError:
            pass
    if vers:
        context["app_version"] = vers
