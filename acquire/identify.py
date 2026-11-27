"""서비스 식별(설계서 4.2절): 이미 확보한 수집본에 대한 오프라인 식별.

입력: 수집본 폴더 목록(windows, android, android_l2 수집본)과 아티팩트 정의 파일(catalog/*.json).
출력: service_profile 형식의 사전. 서비스마다 installed, used, rc_traces (true / false / "unknown")와 근거 목록.

읽기만 한다. 수집본 안의 파일을 열어 읽고(텍스트, JSON, tar 의 경로 목록과 DB·WAL 바이트), 아무것도 쓰지 않는다.

판정 규칙
- true   : 정의 파일의 표지(signature) 또는 원격 제어 지표(rc_indicator)가 수집본에서 하나라도 일치한다.
- false  : 일치가 없고, 수집본이 그 질문에 답할 수 있는 범위를 갖추었다(아래 "범위").
- unknown: 일치가 없고, 수집본이 그 질문에 답할 범위를 갖추지 못했다.
범위(기기별)
- installed(W): context.json 의 product 가 그 제품이고 appx_packages·services 를 담고 있다.
- installed(A): packages_all.txt 가 있다.
- used(W)     : context.json 의 product 가 그 제품이다(수집기가 그 제품의 데이터 폴더를 있을 때 복사했다).
- used(A)     : 없음(usagestats 는 보존 기간이 짧아 부재가 미사용의 근거가 되지 못한다). 일치가 없으면 unknown.
- rc_traces   : 정의 파일에서 verified 가 false 가 아니고 대응 아티팩트가 required 인 지표가 모두 검사되었다(대응 파일이 수집본에 있었다).
"""
from __future__ import annotations

import csv
import fnmatch
import hashlib
import json
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

PROFILE_VERSION = 1
MAX_LINE_EVIDENCE = 3      # 파일·지표마다 싣는 일치 줄 수
MAX_FILE_EVIDENCE = 10     # 지표마다 싣는 파일 수
LINE_CUT = 240
UNKNOWN = "unknown"

_LOG_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
_USAGE_TS = re.compile(r'time="([^"]+)"')


# ---------------------------------------------------------------- 정의 파일
def load_catalogs(path=None) -> dict:
    """catalog 폴더의 *.json 을 {product: 사전}으로 읽는다."""
    base = Path(path) if path else Path(__file__).resolve().parent.parent / "catalog"
    out = {}
    for p in sorted(base.glob("*.json")):
        c = json.loads(p.read_text(encoding="utf-8"))
        out[c["product"]] = c
    return out


def catalog_digest(c: dict) -> str:
    return hashlib.sha256(json.dumps(c, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def _norm_catalogs(catalogs) -> dict:
    if catalogs is None or isinstance(catalogs, (str, Path)):
        return load_catalogs(catalogs)
    if isinstance(catalogs, dict) and "product" not in catalogs:
        return {(v.get("product") or k): v for k, v in catalogs.items()}
    if isinstance(catalogs, dict):
        return {catalogs["product"]: catalogs}
    return {c["product"]: c for c in catalogs}


# ---------------------------------------------------------------- 경로 패턴
_GLOB_CACHE: dict = {}


def glob_re(pat: str):
    r = _GLOB_CACHE.get(pat)
    if r is None:
        s, i, out = pat.replace("/", "\\"), 0, []
        while i < len(s):
            if s.startswith("**\\", i):
                out.append(r"(?:.*\\)?")
                i += 3
            elif s.startswith("**", i):
                out.append(r".*")
                i += 2
            elif s[i] == "*":
                out.append(r"[^\\]*")
                i += 1
            elif s[i] == "?":
                out.append(r"[^\\]")
                i += 1
            else:
                out.append(re.escape(s[i]))
                i += 1
        r = _GLOB_CACHE[pat] = re.compile("^" + "".join(out) + "$", re.I)
    return r


def _as_list(cp):
    return cp if isinstance(cp, list) else [cp]


# ---------------------------------------------------------------- JSON 경로
def json_path_values(obj, path: str):
    """'$.a.b.*.c' 와 '[*]' 만 지원한다. 일치한 값의 목록을 돌려준다."""
    toks = [t for t in re.split(r"\.|(?=\[\*\])", path.lstrip("$")) if t]
    cur = [obj]
    for t in toks:
        nxt = []
        for o in cur:
            if t == "[*]":
                if isinstance(o, list):
                    nxt.extend(o)
            elif t == "*":
                if isinstance(o, dict):
                    nxt.extend(o.values())
                elif isinstance(o, list):
                    nxt.extend(o)
            elif isinstance(o, dict) and t in o:
                nxt.append(o[t])
        cur = nxt
    return cur


def _expect_ok(v, expect) -> bool:
    if expect in (None, "nonempty"):
        return v not in (None, "", [], {}, False, 0)
    if expect is True:
        return v is True
    return v == expect


def _describe(v) -> str:
    """값 자체는 싣지 않는다(식별자 보호). 종류와 크기만 적는다."""
    if isinstance(v, list):
        return f"list({len(v)})"
    if isinstance(v, dict):
        return f"object({len(v)})"
    if isinstance(v, (bool, int, float)) or v is None:
        return repr(v)
    return f"str({len(str(v))})"


# ---------------------------------------------------------------- 수집본 한 폴더
class Collection:
    def __init__(self, path):
        self.path = Path(path)
        self.name = self.path.name
        self.manifest = {}
        mp = self.path / "manifest.csv"
        self.manifest_sha256 = None
        if mp.exists():
            self.manifest_sha256 = hashlib.sha256(mp.read_bytes()).hexdigest()
            with open(mp, encoding="utf-8-sig", newline="") as f:
                for row in csv.DictReader(f):
                    self.manifest[row["rel_path"].replace("/", "\\")] = row
        self.context = None
        cp = self.path / "context.json"
        if cp.exists():
            try:
                self.context = json.loads(cp.read_text(encoding="utf-8-sig"))
            except Exception:
                self.context = None
        self.kind, self.device = self._detect()
        self._tars = None

    def _detect(self):
        rels = {k.lower() for k in self.manifest}
        names = {p.name.lower() for p in self.path.iterdir()} if self.path.is_dir() else set()
        ctx = self.context or {}
        if "appx_packages" in ctx or "dot_claude" in names or "dot_codex" in names:
            return "windows", "W"
        if "evtx" in names or "prefetch" in names:
            return "windows_events", "W"
        if "packages_all.txt" in names or "getprop.txt" in names:
            return "android_l1", "A"
        if any(n.endswith(".tar") for n in names) or any(r.endswith(".tar") for r in rels):
            return "android_l2", "A"
        return "unknown", "?"

    # ---- manifest 검색
    def find(self, pattern, files_only=False):
        rx = glob_re(pattern)
        return [(rel, row) for rel, row in self.manifest.items()
                if rx.match(rel) and (not files_only or row.get("is_dir") != "1")]

    def find_dir(self, pattern):
        """폴더가 있는가. 폴더 행이 맞거나, 맞는 폴더 아래의 항목이 있으면 폴더가 있는 것으로 본다."""
        rx = glob_re(pattern)
        out = {}
        for rel, row in self.manifest.items():
            if row.get("is_dir") == "1" and rx.match(rel):
                out[rel] = row
            elif "\\" in rel:
                par = rel.rsplit("\\", 1)[0]
                if par not in out and rx.match(par):
                    out[par] = self.manifest.get(par, row)
        return list(out.items())

    def mtimes(self, rows):
        ts = sorted(r.get("mtime_utc") for _rel, r in rows if r.get("mtime_utc"))
        return (ts[0], ts[-1]) if ts else (None, None)

    # ---- tar
    def tars(self):
        """{manifest 의 tar 상대 경로: [(멤버 이름, 크기, mtime_utc)]}. tarfile 로 목록만 읽는다."""
        if self._tars is None:
            self._tars = {}
            for rel, _row in self.find("*.tar", files_only=True):
                p = self.path / rel.replace("\\", "/")
                try:
                    with tarfile.open(p, "r:*") as t:
                        self._tars[rel] = [
                            (m.name, m.size, datetime.fromtimestamp(m.mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
                            for m in t.getmembers() if m.isfile()]
                except Exception as e:  # noqa: BLE001
                    self._tars[rel] = [("<오류 " + str(e)[:80] + ">", 0, None)]
        return self._tars

    def tar_bytes(self, tar_rel, member):
        p = self.path / tar_rel.replace("\\", "/")
        with tarfile.open(p, "r:*") as t:
            f = t.extractfile(member)
            return f.read() if f else b""

    def read_lines(self, rel):
        p = self.path / rel.replace("\\", "/")
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                yield n, line.rstrip("\r\n")

    def read_json(self, rel):
        p = self.path / rel.replace("\\", "/")
        try:
            return json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
        except Exception:
            return None


# ---------------------------------------------------------------- 근거 만들기
def _cut(s):
    return s if len(s) <= LINE_CUT else s[:LINE_CUT] + "…"


def _ev(kind, ident, col, rel, **kw):
    d = {"kind": kind, "id": ident, "collection": col.name, "device": col.device, "rel_path": rel}
    d.update({k: v for k, v in kw.items() if v is not None})
    return d


def _line_time(line):
    m = _LOG_TS.match(line) or _USAGE_TS.search(line)
    return m.group(1) if m else None


def _json_line_time(line):
    if line.startswith("{"):
        m = re.search(r'"timestamp"\s*:\s*"([^"]+)"', line)
        if m:
            return m.group(1)
    return None


def _scan_regex(col, rel, rx):
    """파일의 줄을 훑어 (일치 수, 예시 줄, 첫 시각, 마지막 시각)."""
    count, samples, t0, t1 = 0, [], None, None
    for n, line in col.read_lines(rel):
        if not rx.search(line):
            continue
        count += 1
        ts = _line_time(line) or _json_line_time(line)
        if ts:
            t0 = t0 or ts
            t1 = ts
        if len(samples) < MAX_LINE_EVIDENCE:
            samples.append({"line": n, "text": _cut(line)})
    return count, samples, t0, t1


def _time_range(col, rows, t0, t1, tz_note=True):
    if t0:
        d = {"basis": "log_line_raw", "first": t0, "last": t1}
        if tz_note:
            d["note"] = "원문 시각(시간대 표기가 없으면 수집 기기의 현지 시각)"
        return d
    a, b = col.mtimes(rows)
    return {"basis": "manifest_mtime_utc", "first": a, "last": b} if a else None


# ---------------------------------------------------------------- 표지(signature)
def eval_signature(col: Collection, sig: dict):
    """일치하면 근거 사전, 아니면 None. 상태: (근거 | None)."""
    kind, value = sig["kind"], sig["value"]
    cps = [c for c in _as_list(sig["collection_path"]) if c]
    for cp in cps:
        if cp.startswith("context.json:"):
            if not col.context:
                continue
            hit = _ctx_hit(col.context, cp.split(":", 1)[1], value, kind)
            if hit:
                return _ev("signature", sig["id"], col, "context.json", role=sig.get("role"), matched=hit,
                           verified=sig.get("verified"))
            continue
        if "!" in cp:  # tar 안의 경로
            tpat = cp.split("!", 1)[1]
            rx = glob_re(tpat.replace("/", "\\"))
            for trel, members in col.tars().items():
                m = [x for x in members if rx.match(x[0].replace("/", "\\"))]
                if m:
                    return _ev("signature", sig["id"], col, trel, role=sig.get("role"), matched=m[0][0],
                               count=len(m), time_range={"basis": "tar_member_mtime_utc", "first": min(x[2] for x in m), "last": max(x[2] for x in m)},
                               verified=sig.get("verified"))
            continue
        rows = col.find(cp, files_only=True) if kind != "path_exists" else col.find_dir(cp)
        if not rows:
            continue
        rows.sort(key=lambda r: r[0])
        lr = sig.get("line_regex")
        if lr:
            rx = re.compile(lr.replace("{value}", re.escape(value)))
            for rel, _r in rows:
                if col.device == "A" or rel.lower().endswith((".txt", ".log")):
                    c, samples, t0, t1 = _scan_regex(col, rel, rx)
                    if c:
                        return _ev("signature", sig["id"], col, rel, role=sig.get("role"), count=c, lines=samples,
                                   time_range=_time_range(col, [(rel, col.manifest[rel])], t0, t1, tz_note=False),
                                   verified=sig.get("verified"))
            continue
        return _ev("signature", sig["id"], col, rows[0][0], role=sig.get("role"), count=len(rows),
                   time_range=_time_range(col, rows, None, None), verified=sig.get("verified"))
    return None


def _ctx_hit(ctx, path, value, kind):
    vals = json_path_values(ctx, path)
    if kind == "file_exists" and path.startswith("$.claude_exe"):
        return "claude_exe 정보 있음" if vals and vals[0] else None
    for v in vals:
        if isinstance(v, str) and fnmatch.fnmatchcase(v.lower(), value.lower()):
            return v
    return None


# ---------------------------------------------------------------- 지표(rc_indicator)
def eval_indicator(col: Collection, ind: dict, art: dict):
    """(검사했는가, 근거 목록). 검사 = 대응 아티팩트가 수집본에 있어 지표를 평가했다."""
    cps = [c for c in _as_list(art["collection_path"]) if c and not c.startswith("context.json:")]
    mt = ind["match_type"]
    out, examined = [], False
    if mt in ("regex", "json_key", "path_exists"):
        for cp in cps:
            if "!" in cp:
                continue
            rows = col.find(cp, files_only=True)
            for rel, _row in sorted(rows):
                examined = True
                if mt == "path_exists":
                    out.append(_ev("indicator", ind["id"], col, rel, verified=ind.get("verified")))
                elif mt == "regex":
                    c, samples, t0, t1 = _scan_regex(col, rel, re.compile(ind["match"]))
                    if c:
                        out.append(_ev("indicator", ind["id"], col, rel, count=c, lines=samples,
                                       time_range=_time_range(col, [(rel, col.manifest[rel])], t0, t1),
                                       verified=ind.get("verified")))
                else:
                    obj = col.read_json(rel)
                    if obj is None:
                        continue
                    vals = json_path_values(obj, ind["match"])
                    good = [v for v in vals if _expect_ok(v, ind.get("expect"))]
                    if good:
                        out.append(_ev("indicator", ind["id"], col, rel, matched=f'{ind["match"]} = {_describe(good[0])}',
                                       count=len(good),
                                       time_range=_time_range(col, [(rel, col.manifest[rel])], None, None),
                                       verified=ind.get("verified")))
    elif mt == "tar_bytes":
        rx = re.compile(ind["match"].encode("ascii"))
        for cp in cps:
            if "!" not in cp:
                continue
            rxm = glob_re(cp.split("!", 1)[1].replace("/", "\\"))
            for trel, members in col.tars().items():
                sel = [m for m in members if rxm.match(m[0].replace("/", "\\"))]
                if sel:
                    examined = True
                found = []
                for name, size, mtime in sel:
                    if size == 0:
                        continue
                    ids = set(rx.findall(col.tar_bytes(trel, name)))
                    if ids:
                        found.append((name, len(ids), mtime))
                if found:
                    out.append(_ev("indicator", ind["id"], col, trel, verified=ind.get("verified"),
                                   members=[{"member": n, "distinct_matches": k, "member_mtime_utc": t} for n, k, t in found],
                                   matched=f'{ind["match"]} (값은 싣지 않음; 표 {ind.get("table", "")})',
                                   time_range={"basis": "tar_member_mtime_utc", "first": min(f[2] for f in found), "last": max(f[2] for f in found)}))
    # sqlite_* 은 오프라인 식별에서 평가하지 않는다(내용 해석은 파서 몫).
    return examined, out[:MAX_FILE_EVIDENCE]


# ---------------------------------------------------------------- 합치기
def _tri(true_any, complete):
    if true_any:
        return True
    return False if complete else UNKNOWN


def _transcripts(cols, cat, aid_suffix):
    art = next((a for a in cat["artifacts"] if a["id"].endswith("." + aid_suffix)), None)
    if not art:
        return None
    rows, per = [], []
    for col in cols:
        for cp in _as_list(art["collection_path"]):
            rs = col.find(cp, files_only=True)
            rows += rs
            if rs:
                per.append(col.name)
    if not rows:
        return {"artifact": art["id"], "count": 0, "first_mtime_utc": None, "last_mtime_utc": None, "collections": []}
    a, b = _mt_all(rows)
    return {"artifact": art["id"], "count": len(rows), "first_mtime_utc": a, "last_mtime_utc": b, "collections": sorted(set(per))}


def _mt_all(rows):
    ts = sorted(r.get("mtime_utc") for _rel, r in rows if r.get("mtime_utc"))
    return (ts[0], ts[-1]) if ts else (None, None)


def identify_offline(collection_dirs, catalogs=None) -> dict:
    cats = _norm_catalogs(catalogs)
    cols = [Collection(d) for d in collection_dirs]
    products = [p for p in cats if not p.startswith("os_")]
    result = {
        "profile_version": PROFILE_VERSION,
        "tool": "rcrecon identify offline",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "read_only": True,
        "catalogs": {p: {"catalog_version": c.get("catalog_version"), "sha256": catalog_digest(c)} for p, c in cats.items()},
        "inputs": [{"dir": str(c.path), "name": c.name, "kind": c.kind, "device": c.device,
                    "manifest_sha256": c.manifest_sha256,
                    "label": (c.context or {}).get("label"), "context_product": (c.context or {}).get("product"),
                    "collected_utc": (c.context or {}).get("collected_utc")} for c in cols],
        "services": {},
        "environment": {},
    }
    devices = sorted({c.device for c in cols if c.device in ("W", "A")})
    for prod in products:
        cat = cats[prod]
        arts = {a["id"]: a for a in cat["artifacts"]}
        # os 정의 파일의 아티팩트도 지표가 가리킬 수 있게 모은다
        for oc in cats.values():
            for a in oc["artifacts"]:
                arts.setdefault(a["id"], a)
        by_dev = {}
        for dev in devices:
            dcols = [c for c in cols if c.device == dev]
            ev = {"installed": [], "used": [], "rc_traces": []}
            # 표지
            for sig in cat["signatures"]:
                if sig["device"] != dev:
                    continue
                for c in dcols:
                    e = eval_signature(c, sig)
                    if e:
                        ev["installed" if sig.get("role") == "installed" else "used"].append(e)
            # 지표
            need, done = set(), set()
            for ind in cat["rc_indicators"]:
                art = arts.get(ind["artifact"])
                if not art or art["device"] != dev:
                    continue
                req = art.get("required") and ind.get("verified") is not False
                if req:
                    need.add(ind["id"])
                for c in dcols:
                    ex, es = eval_indicator(c, ind, art)
                    if ex and req:
                        done.add(ind["id"])
                    ev["rc_traces"] += es
            # 범위
            if dev == "W":
                matched_prod = [c for c in dcols if (c.context or {}).get("product") == prod]
                inst_complete = any("appx_packages" in (c.context or {}) and "services" in (c.context or {}) for c in matched_prod)
                used_complete = bool(matched_prod)
            else:
                inst_complete = any("packages_all.txt" in {k.lower() for k in c.manifest} for c in dcols)
                used_complete = False
            rc_complete = bool(need) and need <= done
            by_dev[dev] = {
                "installed": _tri(bool(ev["installed"]), inst_complete),
                "used": _tri(bool(ev["used"]), used_complete),
                "rc_traces": _tri(bool(ev["rc_traces"]), rc_complete),
                "evidence": ev,
                "scope": {"installed_complete": inst_complete, "used_complete": used_complete,
                          "rc_indicators_required": sorted(need), "rc_indicators_examined": sorted(done)},
            }
        svc = {}
        for q in ("installed", "used", "rc_traces"):
            vals = [by_dev[d][q] for d in by_dev]
            svc[q] = True if any(v is True for v in vals) else (False if vals and all(v is False for v in vals) else UNKNOWN)
        svc["evidence"] = {q: [e for d in by_dev for e in by_dev[d]["evidence"][q]] for q in ("installed", "used", "rc_traces")}
        svc["by_device"] = {d: {q: by_dev[d][q] for q in ("installed", "used", "rc_traces")} | {"scope": by_dev[d]["scope"]} for d in by_dev}
        wcols = [c for c in cols if c.device == "W"]
        t = _transcripts(wcols, cat, "transcripts") or _transcripts(wcols, cat, "rollouts")
        if t:
            sub = _transcripts(wcols, cat, "subagent_transcripts")
            svc["transcripts"] = t | ({"subagent_count": sub["count"]} if sub else {})
        result["services"][prod] = svc
    # 환경(os 정의 파일 표지)
    for oname in (n for n in cats if n.startswith("os_")):
        res = []
        for sig in cats[oname]["signatures"]:
            for c in cols:
                if c.device == sig["device"]:
                    e = eval_signature(c, sig)
                    if e:
                        res.append(e)
        result["environment"][oname] = [{"id": e["id"], "collection": e["collection"], "rel_path": e["rel_path"],
                                         "matched": e.get("matched"), "count": e.get("count")} for e in res]
    return result
