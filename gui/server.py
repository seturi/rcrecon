"""rcrecon 로컬 웹 GUI 서버 2판(http.server 기반, docs/UI_v2_설계.md 5장).

보안 원칙(1판과 동일)
- 127.0.0.1 에만 바인드. 시작할 때 만든 토큰을 모든 /api 요청의 X-Token 헤더로 확인한다(상수시간 비교).
- Host 헤더가 127.0.0.1/localhost 가 아니면 거부(DNS 재바인딩 방지). Origin 이 있으면 같은 출처만 허용.
- CSP, nosniff, no-store. POST 본문 1MB 제한. 정적 파일은 허용 목록만.
- 아티팩트 원본 보기는 사건 1판 파일(analysis/<제품>/case_v1.json)에 등록된 수집본 안의 파일만 읽는다(읽기 전용).
- 오래 걸리는 작업은 job(스레드)으로 실행하고, 사건당 동시 1개이다. 변경 동작은 모두 Case2.audit 으로 감사 로그에 남긴다.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import secrets
import string
import subprocess
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

TOOL_DIR = Path(__file__).resolve().parent.parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import evidence.android  # noqa: E402,F401  (어댑터 등록)
import evidence.windows  # noqa: E402,F401
from acquire import engine, identify_live  # noqa: E402
from acquire.workspace import DEFAULT_WORKSPACES, Case2, Workspace, sha256_file  # noqa: E402
from evidence.base import ADAPTERS, KINDS, PLATFORMS  # noqa: E402

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    # 제품 로고: 설치된 앱에 든 그림을 그대로 옮긴 것(Claude 5.1231.2.0 assets 아이콘,
    # Codex 26.1117.4957.0 app.asar 의 webview/assets/codex-app-ga-logo.png)
    "/img/claude.png": ("img/claude.png", "image/png"),
    "/img/codex.png": ("img/codex.png", "image/png"),
}
MAX_BODY = 1 << 20
PRODUCTS = ("claude", "codex")
RC_FILES = {"levels": "levels.json", "verdicts": "verdicts.json", "matrix": "matrix.json", "sessions": "sessions.json",
            "host_pairs": "host_pairs.json", "lifecycle": "lifecycle.json", "crossdev": "crossdev.json",
            "mobile_only": "mobile_only.json", "behaviors": "behaviors.json", "combo_compare": "combo_compare.json", "mode_info": "mode.json"}
ADAPTER_TEXT = {
    ("W", "image", "vhd"): ("이미지 파일(VHD·VHDX)", "읽기 전용으로 마운트해서 읽습니다. E01, raw, VMDK는 외부 도구로 연 볼륨을 '추출 폴더'로 넣으세요.", "이미지 파일 경로"),
    ("W", "folder", "volume"): ("추출 폴더: 볼륨 루트", "Users 폴더가 있는 볼륨 루트(마운트된 드라이브 포함).", "볼륨 루트 폴더 경로"),
    ("W", "folder", "profile"): ("추출 폴더: 사용자 프로필", "사용자 프로필 폴더 하나(.claude, AppData 가 바로 아래에 있는 폴더).", "프로필 폴더 경로"),
    ("W", "live", "local"): ("라이브 연결: 이 PC", "이 도구를 실행 중인 PC를 직접 읽습니다. 다른 사용자 프로필은 관리자 권한으로 실행했을 때만 읽을 수 있습니다.", "입력 없음"),
    ("W", "collection", "rcrecon"): ("기존 수집본", "collect_win.ps1이나 rcrecon으로 이미 만든 수집본 폴더입니다. 수집 단계를 건너뜁니다.", "수집본 폴더 경로"),
    ("A", "image", "archive"): ("이미지 파일(tar·zip)", "파일 시스템 추출본 또는 앱 폴더 추출본(tar, tar.gz, zip).", "압축 파일 경로"),
    ("A", "folder", "extracted"): ("추출 폴더", "압축을 푼 추출본 폴더(전체 추출본 또는 앱 폴더 추출본).", "추출 폴더 경로"),
    ("A", "live", "adb"): ("라이브 연결: adb", "USB로 연결한 기기입니다. 루트 권한이 있으면 앱 폴더를 받고, 없으면 dumpsys 출력만 받습니다.", "연결된 기기 선택"),
    ("A", "collection", "rcrecon"): ("기존 수집본", "L1(명령 출력) 수집본 폴더, L2 수집본 폴더(manifest와 앱 폴더 tar), 또는 앱 폴더 tar 파일 하나입니다. 수집 단계를 건너뜁니다.", "수집본 폴더 또는 tar 파일 경로"),
}
PLAN_KEYS = ("id", "name", "product", "src", "collection_path", "method", "volatility", "exists", "files", "bytes",
             "note", "skip_reason", "folder", "required")



EV_LABEL = {"live": "라이브 연결", "image": "이미지 파일", "folder": "추출 폴더", "collection": "기존 수집본"}


def evidence_readiness(c):
    """분석에 쓸 수 있는 증거(기존 수집본 또는 수집을 마친 증거)와 아직 수집하지 않은 증거를 나눈다."""
    ready, pending = [], []
    for e in c.evidence():
        if e.get("kind") == "collection" or e.get("acquired"):
            ready.append(e)
        else:
            pending.append(e)
    return ready, pending

class ApiError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status, self.msg = status, msg


# ---------------------------------------------------------------- 표준출력 분배
class _ThreadStdout:
    """작업 스레드의 print 를 작업별 로그로 보내고, 그 밖의 스레드는 원래 stdout 으로 보낸다."""

    def __init__(self, orig):
        self.orig = orig
        self.sinks = {}

    def write(self, s):
        sink = self.sinks.get(threading.get_ident())
        if sink is None:
            return self.orig.write(s)
        sink.write(s)
        return len(s)

    def flush(self):
        try:
            self.orig.flush()
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self.orig, name)


class Job:
    def __init__(self, case_id, action, eid=""):
        self.id = uuid.uuid4().hex[:12]
        self.case_id, self.action, self.eid = case_id, action, eid
        self.status = "running"       # running, done, error, cancelled
        self.log: list[str] = []
        self.error = ""
        self.result = None
        self.progress = {"done": 0, "total": 0, "current": ""}
        self.cancel = threading.Event()
        self.started = time.time()
        self.finished = None
        self.lock = threading.Lock()
        self._buf = ""

    def write(self, s):
        self._buf += s
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            self.say(line.rstrip("\r"))

    def say(self, line):
        with self.lock:
            self.log.append(str(line))

    def flush_rest(self):
        if self._buf:
            self.say(self._buf)
            self._buf = ""

    def set_progress(self, done, total, current=""):
        self.progress = {"done": done, "total": total, "current": current}


def _js(obj):
    return json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")


def _read_json(p: Path):
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8-sig"))


# ---------------------------------------------------------------- 앱 상태
class App:
    def __init__(self, ws_root, token):
        self.ws = Workspace(ws_root)
        self.token = token
        self.jobs: dict[str, Job] = {}
        self.running: dict[str, str] = {}
        self.jobs_lock = threading.Lock()
        self.router = None
        self._cases: dict[str, Case2] = {}
        self._cache = {}                 # 읽기 캐시: 키 -> (stamp, 값)
        self._cache_lock = threading.Lock()
        self.catalogs = None

    # ----- 사건
    def case(self, cid) -> Case2:
        try:
            self.ws.case_dir(cid)
        except ValueError as e:
            raise ApiError(400, str(e))
        c = self._cases.get(cid)
        if c is None:
            try:
                c = self.ws.open_case(cid)
            except FileNotFoundError:
                raise ApiError(404, f"사건 없음: {cid}")
            except ValueError as e:
                raise ApiError(500, str(e))
            self._cases[cid] = c
        return c

    def cat(self):
        if self.catalogs is None:
            self.catalogs = engine.load_catalogs()
        return self.catalogs

    def _stamp(self, *paths):
        out = []
        for p in paths:
            try:
                st = Path(p).stat()
                out.append((st.st_mtime_ns, st.st_size))
            except OSError:
                out.append(None)
        return tuple(out)

    def cached(self, key, paths, loader):
        stamp = self._stamp(*paths)
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit and hit[0] == stamp:
                return hit[1]
        val = loader()
        with self._cache_lock:
            self._cache[key] = (stamp, val)
        return val

    def api_cases(self):
        rows = self.ws.list_cases()
        for r in rows:
            r["running"] = self.running.get(r["case_id"])
        return {"cases": rows, "workspace": str(self.ws.root)}

    def api_create_case(self, body):
        cid = str(body.get("case_id", "")).strip()
        try:
            c = self.ws.create_case(cid, str(body.get("title", "")), str(body.get("examiner", "")))
        except FileExistsError as e:
            raise ApiError(409, str(e))
        except ValueError as e:
            raise ApiError(400, str(e))
        self._cases[c.case_id] = c
        return {"case_id": c.case_id}

    def api_v1cases(self):
        """가져올 수 있는 1판 사건 파일 목록(cases 폴더). display_name 을 함께 준다."""
        out = []
        for p in sorted((TOOL_DIR / "cases").glob("*.json")):
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(raw, dict):
                out.append({"file": p.name, "case_id": raw.get("case_id") or p.stem, "product": raw.get("product", ""),
                            "display_name": raw.get("display_name") or ""})
        return {"cases": out}

    def api_import_v1(self, cid, body):
        raw = str(body.get("path", "")).strip()
        if not raw or not raw.lower().endswith(".json"):
            raise ApiError(400, "가져올 사건 파일(.json)의 경로를 입력하세요")
        p = Path(raw)
        if not p.is_absolute():
            p = TOOL_DIR / "cases" / raw if len(p.parts) == 1 else TOOL_DIR / raw
        if not p.is_file():
            raise ApiError(404, f"파일을 찾을 수 없습니다: {p}")
        try:
            dn = ""
            try:
                dn = str((json.loads(p.read_text(encoding="utf-8")) or {}).get("display_name") or "")
            except (OSError, ValueError, AttributeError):
                pass
            c = self.ws.import_v1(p, cid or body.get("case_id") or None, title=dn, examiner=str(body.get("examiner", "")))
        except FileExistsError as e:
            raise ApiError(409, str(e))
        except (ValueError, KeyError, OSError) as e:
            raise ApiError(400, f"사건 파일을 가져오지 못했습니다: {e}")
        self._cases[c.case_id] = c
        return {"case_id": c.case_id}

    def api_case(self, cid):
        c = self.case(cid)
        ident = c.load_identify()
        ev = c.data.get("evidence", [])
        live_ev = [e for e in ev if not e.get("removed")]
        analysis = {}
        for prod in PRODUCTS:
            d = c.analysis_dir(prod)
            if not d.is_dir():
                continue
            mode = (_read_json(d / "mode.json") or {}).get("mode")
            analysis[prod] = {"has_events": (d / "events.jsonl").is_file(), "mode": mode,
                              "has_rc": (d / "levels.json").is_file() or (d / "mobile_only.json").is_file(),
                              "has_report": (d / "report.html").is_file(),
                              "has_index": (d / "artifact_index.json").is_file()}
        acquired_all = bool(live_ev) and all(e.get("acquired") or e.get("collections") for e in live_ev)
        stages = {"s1": bool(live_ev),
                  "s2": bool(live_ev) and acquired_all and all(e["id"] in ident for e in live_ev),
                  "s3": any(a["has_events"] for a in analysis.values()),
                  "s4": any(a["has_rc"] for a in analysis.values()),
                  "s5": any(a["has_report"] for a in analysis.values())}
        return {"case": c.data, "identify": ident, "analysis": analysis, "stages": stages,
                "running": self.running.get(cid), "dir": str(c.dir)}

    def api_set_examiner(self, cid, body):
        c = self.case(cid)
        c.set_examiner(str(body.get("name", "")).strip())
        return {"ok": True}

    def api_open_folder(self, cid):
        """사건 폴더를 파일 탐색기로 연다. 열 수 있는 경로는 작업 루트 아래의 그 사건 폴더뿐이다."""
        c = self.case(cid)
        d = c.dir.resolve()
        if not d.is_dir() or self.ws.root.resolve() not in d.parents:
            raise ApiError(404, "사건 폴더가 없습니다")
        if os.name == "nt":
            os.startfile(str(d))                     # noqa: S606  탐색기로 폴더를 연다
        else:
            subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(d)])
        c.audit("open_folder", path=str(d))
        return {"path": str(d)}

    def api_audit(self, cid):
        return {"audit": self.case(cid).read_audit()}

    # ----- 증거 로드
    def api_adapters(self):
        out = {}
        for (plat, kind, name), cls in ADAPTERS.items():
            label, desc, inputs = ADAPTER_TEXT.get((plat, kind, name), (f"{kind}/{name}", (cls.__doc__ or "").strip(), ""))
            out.setdefault(plat, []).append({"kind": kind, "adapter": name, "label": label, "description": desc,
                                             "inputs": inputs, "live": bool(cls.supports_commands)})
        order = {k: i for i, k in enumerate(KINDS)}
        for plat in out:
            out[plat].sort(key=lambda a: order.get(a["kind"], 9))
        return {"platforms": out, "kinds": list(KINDS)}

    def api_devices(self):
        from evidence.android import list_devices
        d = list_devices()
        return {"devices": list(d), "message": d.message}

    def api_pick(self, body):
        """Windows 기본 열기 창으로 폴더 또는 파일을 고른다. 취소하면 path 가 빈 문자열."""
        from gui import native_pick
        if not native_pick.supported():
            return {"supported": False, "path": ""}
        kind = str(body.get("kind") or "folder")
        filters = body.get("filters") or []
        if not isinstance(filters, list) or not all(isinstance(x, str) for x in filters):
            raise ApiError(400, "filters 는 [이름, 패턴, ...] 문자열 목록")
        start = str(body.get("start") or "")
        if start and not os.path.isdir(start):
            start = os.path.dirname(start) if os.path.isdir(os.path.dirname(start)) else ""
        try:
            path = native_pick.pick(kind == "folder", start, str(body.get("title") or ""), filters)
        except (ValueError, subprocess.TimeoutExpired) as e:
            raise ApiError(500, str(e))
        return {"supported": True, "path": path}

    def api_browse(self, body):
        path = str(body.get("path", "") or "")
        want_files = bool(body.get("files", False))
        drives = []
        if os.name == "nt":
            drives = [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]
        else:
            drives = ["/"]
        if not path:
            return {"path": "", "parent": None, "drives": drives, "entries": [{"name": d, "path": d, "is_dir": True, "size": None} for d in drives]}
        p = Path(path)
        if not p.is_dir():
            raise ApiError(400, f"폴더가 아니다: {path}")
        entries, truncated = [], False
        try:
            with os.scandir(p) as it:
                for e in it:
                    try:
                        isd = e.is_dir()
                        if not isd and not want_files:
                            continue
                        size = None if isd else e.stat().st_size
                    except OSError:
                        continue
                    entries.append({"name": e.name, "path": str(Path(e.path)), "is_dir": isd, "size": size})
                    if len(entries) >= 3000:
                        truncated = True
                        break
        except OSError as e:
            raise ApiError(403, f"폴더를 읽을 수 없습니다: {e}")
        entries.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
        parent = str(p.parent) if p.parent != p else ""
        return {"path": str(p), "parent": parent, "drives": drives, "entries": entries, "truncated": truncated}

    @staticmethod
    def _opts(body):
        o = body.get("options") or {}
        if not isinstance(o, dict):
            raise ApiError(400, "options 는 객체")
        return {str(k): v for k, v in o.items() if isinstance(v, (str, int, float, bool)) and k not in ("source", "label")}

    def api_add_evidence(self, cid, body):
        c = self.case(cid)
        plat, kind, name = str(body.get("platform", "")), str(body.get("kind", "")), str(body.get("adapter", ""))
        cls = ADAPTERS.get((plat, kind, name))
        if cls is None or plat not in PLATFORMS or kind not in KINDS:
            raise ApiError(400, f"지원하지 않는 증거 형태: {plat}/{kind}/{name}")
        source = str(body.get("source", "")).strip()
        if kind == "live" and plat == "W" and not source:
            source = "local"
        if not source:
            raise ApiError(400, "원본 경로나 기기를 입력하세요")
        opts = self._opts(body)
        try:
            if kind == "live" and plat == "W":
                fs = cls("", **opts)
            else:
                fs = cls(source, **opts)
        except ValueError as e:
            raise ApiError(400, str(e))
        except OSError as e:
            raise ApiError(400, f"열 수 없습니다: {e}")
        try:
            try:
                desc = fs.describe()
            except TypeError:
                desc = fs.describe()
            extra = {"profiles": list(desc.get("profiles") or []), "options": opts}
            cols = None
            if kind == "collection":
                key = str(opts.get("collection_key") or "")
                if plat == "W":
                    if not key:
                        key = self._guess_w_collection(source)
                    cols = {key: source}
                else:
                    sub = getattr(fs, "sub_kind", "l1")
                    cols = {"and_l2": [source]} if sub == "l2" else {"and_l1": source}
                extra["collections"] = cols
            eid = c.add_evidence(plat, kind, name, source, profile=str(opts.get("profile") or ""),
                                 notes=str(body.get("notes", "")), compute_hash=False, **extra)
        finally:
            try:
                fs.close()
            except Exception:
                pass
        hash_job = None
        if kind == "image" and Path(source).is_file():
            try:
                hash_job = self._start(cid, "hash", eid, self._job_hash, eid, source)
            except ApiError:
                hash_job = None
        return {"evidence_id": eid, "describe": desc, "hash_job": hash_job}

    @staticmethod
    def _guess_w_collection(source):
        p = Path(source)
        try:
            names = {x.name.lower() for x in p.iterdir()}
        except OSError:
            return "win_full"
        if "evtx" in names or "prefetch" in names:
            return "win_evt"
        if names and all(n.endswith((".jsonl", ".csv", ".json", ".sha256")) for n in names) and any(n.endswith(".jsonl") for n in names) \
                and "context.json" not in names:
            return "win_evtjson"
        return "win_full"

    def api_remove_evidence(self, cid, eid, body):
        c = self.case(cid)
        try:
            c.remove_evidence(eid, str(body.get("reason", "화면에서 제거")))
        except KeyError as e:
            raise ApiError(404, str(e))
        return {"ok": True}

    def api_set_profile(self, cid, eid, body):
        c = self.case(cid)
        try:
            e = c.get_evidence(eid)
        except KeyError as ex:
            raise ApiError(404, str(ex))
        with c._lock:
            e["profile"] = str(body.get("profile", ""))
            c.save()
        c.audit("set_profile", evidence=eid, profile=e["profile"])
        return {"ok": True}

    # ----- fs 열기
    def open_fs(self, ev):
        plat, kind, name = ev["platform"], ev["kind"], ev["adapter"]
        cls = ADAPTERS.get((plat, kind, name))
        if cls is None:
            raise ApiError(400, f"어댑터 없음: {plat}/{kind}/{name}")
        opts = dict(ev.get("options") or {})
        l1 = None
        try:
            if kind == "collection" and ev.get("collections"):
                cols = ev["collections"]
                if plat == "W":
                    path = cols.get("win_full") or next(iter(cols.values()))
                    path = path[0] if isinstance(path, list) else path
                    fs = cls(path)
                else:
                    l2, l1p = cols.get("and_l2"), cols.get("and_l1")
                    if l2:
                        fs, l1 = cls(l2[0]), l1p
                    else:
                        fs = cls(l1p or next(iter(cols.values())))
            elif kind == "live" and plat == "W":
                fs = cls("", **opts)
            else:
                fs = cls(ev["source"], **opts)
        except (ValueError, OSError) as e:
            raise ApiError(400, str(e))
        return fs, l1

    def _pick_profile(self, fs, name):
        ps = fs.profiles()
        if not ps:
            return None
        for p in ps:
            if p.name == name:
                return p
        return ps[0]

    # ----- 식별
    def api_plan(self, cid, body):
        c = self.case(cid)
        ev = self._ev(c, body)
        products = self._products(body, c)
        fs, _ = self.open_fs(ev)
        try:
            if getattr(fs, "acquired", False) or ev["kind"] == "collection":
                return {"skipped": True, "reason": "기존 수집본이므로 수집 계획이 없습니다(수집 건너뛰기)", "items": []}
            prof = self._pick_profile(fs, str(body.get("profile") or ev.get("profile") or ""))
            try:
                # 기본: 분석에 쓰는 아티팩트만(selective), 수집본 안에 원본 경로 그대로(original). broad=true 면 예전처럼 폴더 전체
                items = engine.plan(fs, self.cat(), products, prof, str(body.get("credential_mode", "hash_only")),
                                    selective=not body.get("broad"), layout="original")
            except (ValueError, KeyError) as e:
                raise ApiError(400, str(e))
            c.audit("plan", evidence=ev["id"], products=products, profile=getattr(prof, "name", ""), items=len(items))
            rows = [{k: it.get(k) for k in PLAN_KEYS} for it in items]
            return {"skipped": False, "profile": getattr(prof, "name", ""), "items": rows,
                    "total_bytes": sum(int(r.get("bytes") or 0) for r in rows)}
        finally:
            fs.close()

    @staticmethod
    def _ev(c, body):
        eid = str(body.get("eid", ""))
        try:
            ev = c.get_evidence(eid)
        except KeyError:
            raise ApiError(404, f"증거 없음: {eid}")
        if ev.get("removed"):
            raise ApiError(400, "제거된 증거")
        return ev

    @staticmethod
    def _products(body, c):
        p = body.get("products")
        if p is None:
            p = c.data.get("products") or list(PRODUCTS)
        if not isinstance(p, list) or not all(x in PRODUCTS for x in p) or not p:
            raise ApiError(400, f"products 는 {list(PRODUCTS)} 의 부분 목록")
        return p

    # ----- job 공통
    def _start(self, cid, action, eid, fn, *args):
        c = self.case(cid)
        job = Job(cid, action, eid)
        with self.jobs_lock:
            if cid in self.running:
                raise ApiError(409, f"이미 실행 중인 작업이 있습니다: {self.running[cid]}")
            self.running[cid] = job.id
            self.jobs[job.id] = job
        c.audit("job_start", job=job.id, job_action=action, evidence=eid)
        threading.Thread(target=self._run_job, args=(job, c, fn, args), daemon=True).start()
        return job.id

    def _run_job(self, job, c, fn, args):
        router, tid = self.router, threading.get_ident()
        if router:
            router.sinks[tid] = job
        status = "done"
        try:
            job.result = fn(job, c, *args)
            if job.cancel.is_set():
                status = "cancelled"
        except BaseException as e:      # noqa: BLE001
            job.error = f"{type(e).__name__}: {e}"
            job.say("오류: " + job.error)
            if not isinstance(e, (ValueError, ApiError, OSError)):
                job.say(traceback.format_exc(limit=4))
            status = "error"
        finally:
            job.flush_rest()
            if router:
                router.sinks.pop(tid, None)
            with self.jobs_lock:
                job.status = status
                job.finished = time.time()
                self.running.pop(job.case_id, None)
            try:
                c.audit("job_end", result=status, job=job.id, job_action=job.action, evidence=job.eid, error=job.error)
            except Exception:
                pass

    def api_job(self, job_id, q):
        job = self.jobs.get(job_id)
        if not job:
            raise ApiError(404, "작업 없음")
        since = int((q.get("since") or ["0"])[0] or 0)
        with job.lock:
            lines, total = list(job.log[since:]), len(job.log)
        return {"job_id": job.id, "case_id": job.case_id, "action": job.action, "evidence": job.eid,
                "status": job.status, "error": job.error, "log": lines, "log_total": total,
                "progress": job.progress, "result": job.result if job.status != "running" else None,
                "elapsed": round((job.finished or time.time()) - job.started, 1)}

    def api_job_cancel(self, job_id):
        job = self.jobs.get(job_id)
        if not job:
            raise ApiError(404, "작업 없음")
        job.cancel.set()
        self.case(job.case_id).audit("job_cancel", job=job_id, job_action=job.action)
        return {"ok": True}

    # ----- job 본문
    def _job_hash(self, job, c, eid, source):
        total = os.path.getsize(source)
        done = [0]
        job.set_progress(0, total, "SHA-256 계산")

        def cb(n):
            done[0] += n
            job.set_progress(done[0], total, "SHA-256 계산")
            if job.cancel.is_set():
                raise InterruptedError("취소됨")

        h = sha256_file(source, progress=cb)
        with c._lock:
            c.get_evidence(eid)["source_sha256"] = h
            c.save()
        c.audit("hash_evidence", evidence=eid, source=source, sha256=h)
        job.say(f"SHA-256 {h}")
        return {"sha256": h}

    def api_identify(self, cid, body):
        c = self.case(cid)
        ev = self._ev(c, body)
        return {"job_id": self._start(cid, "identify", ev["id"], self._job_identify, ev["id"])}

    def _job_identify(self, job, c, eid):
        ev = c.get_evidence(eid)
        job.say(f"식별 시작: {eid} ({ev['kind']}/{ev['adapter']})")
        fs, l1 = self.open_fs(ev)
        try:
            if fs.platform == "A" and l1 is not None:
                res = identify_live.identify_android(fs, self.cat(), l1=l1)
            else:
                res = identify_live.identify(fs, self.cat())
        finally:
            fs.close()
        c.save_identify(eid, res)
        found = sorted({s["product"] for s in res.get("services", [])
                        if s.get("installed") is True or s.get("data_present") is True})
        if found and not c.data.get("products"):
            c.set_products(found)
        job.say(f"서비스 {len(res.get('services', []))}건, 확인된 서비스: {', '.join(found) or '없음'}")
        return {"services": len(res.get("services", [])), "products": found}

    def api_acquire(self, cid, body):
        c = self.case(cid)
        ev = self._ev(c, body)
        products = self._products(body, c)
        if ev["kind"] == "collection":
            c.mark_acquired(ev["id"], products, folders=[], result_summary={"skipped": "기존 수집본(수집 생략)"})
            return {"skipped": True, "message": "기존 수집본이므로 수집을 건너뛰고 완료로 표시했습니다."}
        if ev["kind"] == "live" and ev["platform"] == "A" and not body.get("confirmed"):
            raise ApiError(400, "라이브 Android 수집은 휴대폰 상태를 바꿀 수 있어 확인(confirmed=true)이 필요합니다.")
        if ev["kind"] == "live" and ev["platform"] == "A":
            c.audit("confirm_live_android", evidence=ev["id"], examiner=c.examiner)
        items = body.get("items")
        if items is not None and (not isinstance(items, list) or not all(isinstance(x, str) for x in items)):
            raise ApiError(400, "items 는 항목 ID 목록")
        profile = str(body.get("profile") or ev.get("profile") or "")
        return {"job_id": self._start(cid, "acquire", ev["id"], self._job_acquire, ev["id"], products, profile, items,
                                      bool(body.get("broad")))}

    def _job_acquire(self, job, c, eid, products, profile, items, broad=False):
        ev = c.get_evidence(eid)
        fs, _ = self.open_fs(ev)
        try:
            prof = self._pick_profile(fs, profile)
            plan = engine.plan(fs, self.cat(), products, prof, selective=not broad, layout="original")
            if items is not None:
                keep = set(items)
                plan = [p for p in plan if p["id"] in keep]
            job.say(f"수집 항목 {len(plan)}건 (프로필 {getattr(prof, 'name', '-')})")
            out_dir = c.evidence_dir(eid)

            def progress(done, total, cur):
                job.set_progress(done, total, cur)
                if cur:
                    job.say(f"[{done + 1}/{total}] {cur}")

            res = engine.acquire(fs, plan, out_dir, progress=progress, cancel=job.cancel.is_set,
                                 context={"label": f"{c.case_id}/{eid}", "profile": getattr(prof, "name", "")})
            cmds = [e.get("argv") for e in fs.log if e.get("argv")]
        finally:
            fs.close()
        for m in res.get("locked", [])[:50]:
            job.say(f"잠김·접근 불가: {m}")
        for e in res.get("errors", [])[:50]:
            job.say(f"오류: {e['id']}: {e['error']}")
        converted = self._convert_evtx(job, c, eid, out_dir)
        verify = self._verify_folders(job, out_dir, res.get("folders", []))
        summary = {"files": res.get("files"), "bytes": res.get("bytes"), "locked": len(res.get("locked", [])),
                   "errors": len(res.get("errors", [])), "cancelled": res.get("cancelled"), "evtx_converted": converted,
                   "verify_ok": all(v["ok"] for v in verify) if verify else None, "commands": len(cmds)}
        c.mark_acquired(eid, products, folders=res.get("folders", []), result_summary=summary)
        if cmds:
            c.audit("acquire_commands", evidence=eid, argv=[" ".join(map(str, a)) for a in cmds[:30]])
        job.say("수집 완료" + (" (취소됨)" if res.get("cancelled") else ""))
        return {"summary": summary, "locked": res.get("locked", [])[:200], "errors": res.get("errors", []),
                "folders": res.get("folders", []), "verify": verify,
                "items": [{k: i.get(k) for k in ("id", "status", "files", "bytes", "reason")} for i in res.get("items", [])]}

    def _convert_evtx(self, job, c, eid, out_dir):
        evtx = Path(out_dir) / "win_evt" / "evtx"
        if not evtx.is_dir() or not any(evtx.glob("*.evtx")):
            return False
        script = TOOL_DIR / "win" / "evtx_to_jsonl.ps1"
        dest = c.derived_dir(eid)
        job.say(f"evtx 변환: {evtx} -> {dest}")
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
               "-EvtxDir", str(evtx), "-OutDir", str(dest)]
        flags = 0x08000000 if os.name == "nt" else 0
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=1800, creationflags=flags)
        except (OSError, subprocess.SubprocessError) as e:
            job.say(f"evtx 변환 실패: {e}")
            c.audit("evtx_convert", result="error", evidence=eid, error=str(e))
            return False
        ok = r.returncode == 0
        for ln in (r.stdout or b"").decode("utf-8", "replace").splitlines()[-20:]:
            job.say(ln)
        if not ok:
            job.say("evtx 변환 오류: " + (r.stderr or b"").decode("utf-8", "replace")[:300])
        c.audit("evtx_convert", result="ok" if ok else "error", evidence=eid, returncode=r.returncode)
        return ok

    def _verify_folders(self, job, out_dir, folders):
        res = []
        for f in folders:
            d = Path(out_dir) / f
            m = d / "manifest.csv"
            checked = bad = missing = 0
            if m.is_file():
                with open(m, encoding="utf-8-sig", newline="") as fh:
                    for row in csv.DictReader(fh):
                        if row.get("is_dir") == "1" or row.get("copied") != "1" or not row.get("sha256"):
                            continue
                        p = d / row["rel_path"].replace("\\", "/")
                        if not p.is_file():
                            missing += 1
                            continue
                        checked += 1
                        try:
                            if sha256_file(p) != row["sha256"].upper():
                                bad += 1
                        except OSError:
                            missing += 1
            ok = bad == 0 and missing == 0
            res.append({"folder": f, "checked": checked, "mismatch": bad, "missing": missing, "ok": ok})
            job.say(f"해시 검증 {f}: 확인 {checked}, 불일치 {bad}, 누락 {missing}")
        return res

    # ----- 분석
    def api_analyze(self, cid, body):
        c = self.case(cid)
        prods = body.get("products")
        if prods is None:
            prods = c.data.get("products") or []
        if not isinstance(prods, list) or not prods or not all(x in PRODUCTS for x in prods):
            raise ApiError(400, "분석할 에이전트가 없습니다. 먼저 서비스를 식별하거나 에이전트를 고르세요")
        ready, pending = evidence_readiness(c)
        if not ready:
            names = ", ".join(f"{e['id']}({EV_LABEL.get(e.get('kind'), e.get('kind'))})" for e in pending) or "없음"
            c.audit("analyze_blocked", result="no_ready_evidence", pending=[e["id"] for e in pending])
            raise ApiError(409, f"분석할 수 있는 원본이 없습니다. 수집하지 않은 증거: {names}. "
                                "라이브·이미지·폴더 증거는 ② 서비스 식별·수집 단계에서 '수집 실행'을 먼저 해야 분석할 수 있습니다. "
                                "기존 수집본은 바로 분석할 수 있습니다.")
        return {"job_id": self._start(cid, "analyze", "", self._job_analyze, list(prods), bool(body.get("reparse", False))),
                "excluded_evidence": [e["id"] for e in pending]}

    def _job_analyze(self, job, c, prods, reparse):
        from analysis import pipeline
        results = {}
        _, pending = evidence_readiness(c)
        for e in pending:
            job.say(f"주의: {e['id']}({EV_LABEL.get(e.get('kind'), e.get('kind'))})는 아직 수집하지 않아 이번 분석에서 제외합니다")
        job.set_progress(0, len(prods), "")
        for i, prod in enumerate(prods):
            if job.cancel.is_set():
                break
            job.set_progress(i, len(prods), prod)
            job.say(f"== {prod} 분석 ==")
            c.to_v1(prod)
            d = c.analysis_dir(prod)
            try:
                results[prod] = pipeline.run(d / "case_v1.json", d, reparse=reparse, log=job.say)
            except (ValueError, KeyError) as e:
                results[prod] = {"error": str(e)}
                job.say(f"{prod}: {e}")
            c.audit("analyze", product=prod, result=json.dumps(results[prod], ensure_ascii=False, default=str)[:200])
            if "error" not in results[prod] and not job.cancel.is_set():
                # ③ 아티팩트 분석 화면이 기다리지 않도록 파일 색인을 분석 작업 안에서 미리 만든다
                job.say(f"{prod}: 아티팩트 파일 색인을 만드는 중")
                try:
                    _, idx = self._artifact_index(c.case_id, prod)
                    job.say(f"{prod}: 파일 {len(idx)}개 색인 완료")
                except Exception as e:      # noqa: BLE001
                    job.say(f"{prod}: 파일 색인 실패({e}). ③ 화면을 열 때 다시 만듭니다")
        job.set_progress(len(prods), len(prods), "")
        if results and all("error" in r for r in results.values()):
            # 모든 제품이 실패하면 작업을 오류로 끝내 화면이 원인을 보여 주게 한다
            raise RuntimeError("; ".join(f"{p}: {r['error']}" for p, r in results.items()))
        return results

    def api_readiness(self, cid):
        ready, pending = evidence_readiness(self.case(cid))
        return {"ready": [e["id"] for e in ready], "pending": [{"id": e["id"], "platform": e.get("platform"),
                "kind": e.get("kind"), "label": EV_LABEL.get(e.get("kind"), e.get("kind"))} for e in pending]}

    def _prod_dir(self, c, prod):
        if prod not in PRODUCTS:
            raise ApiError(404, f"알 수 없는 에이전트: {prod}")
        return c.analysis_dir(prod)

    def api_rc(self, cid, prod):
        c = self.case(cid)
        d = self._prod_dir(c, prod)
        data = {"case_id": cid, "product": prod, "available": False}
        for k, fn in RC_FILES.items():
            data[k] = _read_json(d / fn)
        if data.get("sessions"):
            # 세션 요약(제목 우선순위, 세션별 명령 목록)은 사건 파일에서 다시 계산해 쓴다. 예전에 분석한 사건도
            # 다시 분석하지 않고 최신 규칙이 적용된다(파일은 고치지 않고, 결과는 사건 파일 시각 기준으로 캐시)
            data["sessions"] = self._sessions_fallback(d) or data["sessions"]
        mode = (data.pop("mode_info") or {}).get("mode")
        data["mode"] = mode
        data["available"] = bool(data["levels"] or data["mobile_only"])
        data["has_report"] = (d / "report.html").is_file()
        data["summary"] = self._summary(data)
        data["rules"] = self._rule_brief(prod)
        return data

    @staticmethod
    def _rule_brief(prod):
        out = []
        for p in sorted((TOOL_DIR / "rules").glob("*.json")):
            try:
                rs = json.loads(p.read_text(encoding="utf-8-sig"))
            except ValueError:
                continue
            if rs.get("ruleset") != prod:
                continue
            for r in rs.get("rules", []):
                out.append({"id": r.get("id"), "short": r.get("short") or "", "level": r.get("level"),
                            "candidate": bool(r.get("candidate"))})
        return out

    @staticmethod
    def _summary(data):
        lv = (data.get("levels") or {}).get("levels") or []
        vs = (data.get("verdicts") or {}).get("verdicts") or []
        by = {x["level"]: x for x in lv}
        remote = [v for v in vs if v.get("source") == "remote"]
        attributed = [v for v in remote if (v.get("attribution") or {}).get("device")]
        devs = sorted({v["attribution"]["device"] for v in attributed})
        return {"mode": data.get("mode"),
                "capable": (by.get(1) or {}).get("status") == "established",
                "exercised": (by.get(2) or {}).get("status") == "established" or bool(remote),
                "remote_inputs": len(remote), "total_inputs": sum(v.get("source") != "system" for v in vs), "attributed_inputs": len(attributed),
                "controlling_devices": devs,
                "max_level": (data.get("levels") or {}).get("max_established"),
                "max_level_host_only": (data.get("levels") or {}).get("max_established_host_only")}

    def _sessions_fallback(self, d):
        ep, cp = d / "events.jsonl", d / "commands.json"
        if not ep.is_file() or not cp.is_file():
            return None

        def load():
            from types import SimpleNamespace
            from core.event import read_events
            from core.linker import build_groups, session_summaries
            events = read_events(ep)
            groups, index = build_groups(events)
            cmds = [SimpleNamespace(cid=c.get("cid"), cli_session=c.get("cli_session") or "") for c in (_read_json(cp) or [])]
            return session_summaries(groups, index, events, cmds)
        return self.cached(("sess", str(d)), [ep, cp], load)

    def _events(self, p):
        def load():
            out = []
            with open(p, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        out.append(json.loads(line))
            return out
        return self.cached(("ev", str(p)), [p], load)

    def api_events(self, cid, prod, q):
        c = self.case(cid)
        p = self._prod_dir(c, prod) / "events.jsonl"
        if not p.is_file():
            raise ApiError(404, "events.jsonl 없음(먼저 분석)")
        g = lambda k: (q.get(k) or [""])[0]            # noqa: E731
        devices = {x for x in g("device").split(",") if x}
        events = {x for x in g("event").split(",") if x}
        needle = g("q").lower()
        t_from, t_to = g("from"), g("to")
        try:
            offset = max(0, int(g("offset") or 0))
            limit = min(5000, max(1, int(g("limit") or 500)))
        except ValueError:
            raise ApiError(400, "offset/limit 은 정수")
        base = self._events(p)
        types = {}
        for e in base:
            types[e["event"]] = types.get(e["event"], 0) + 1
        sel = []
        for e in base:
            if devices and e["device"] not in devices:
                continue
            if events and e["event"] not in events:
                continue
            ts = e.get("ts_utc") or ""
            if (t_from or t_to) and not ts:
                continue
            if t_from and ts < t_from or t_to and ts > t_to:
                continue
            if needle and needle not in (e["event"] + " " + e["source_ref"]["path"] + " " + e["source_ref"].get("loc", "") + " "
                                         + json.dumps(e.get("attrs"), ensure_ascii=False) + " "
                                         + json.dumps(e.get("keys"), ensure_ascii=False)).lower():
                continue
            sel.append(e)
        return {"case_id": cid, "product": prod, "total": len(sel), "base_total": len(base), "offset": offset,
                "limit": limit, "event_types": types, "events": sel[offset:offset + limit]}

    # ----- 아티팩트
    def _acase(self, cid, prod):
        from core.case import load_case
        c = self.case(cid)
        d = self._prod_dir(c, prod)
        cp, ep = d / "case_v1.json", d / "events.jsonl"
        if not cp.is_file() or not ep.is_file():
            raise ApiError(404, "분석 결과가 없습니다. 먼저 '분석 실행'을 누르세요")
        try:
            case = self.cached(("case", str(cp)), [cp], lambda: load_case(cp))
        except Exception as e:      # noqa: BLE001
            raise ApiError(500, f"1판 사건 파일을 읽지 못함: {e}")
        return c, d, case, ep

    def _artifact_index(self, cid, prod, refresh=False):
        """파일 색인(artifact_index.json). events.jsonl 보다 새 파일이 있으면 그대로 읽는다."""
        from analysis import artifacts
        c, d, case, ep = self._acase(cid, prod)
        idxp = d / "artifact_index.json"
        if idxp.is_file() and not refresh and idxp.stat().st_mtime >= ep.stat().st_mtime:
            return d, _read_json(idxp)
        idx = artifacts.build_index(case, ep, None)
        from acquire.workspace import atomic_write_text
        atomic_write_text(idxp, json.dumps(idx, ensure_ascii=False, default=str))
        c.audit("build_artifact_index", product=prod, entries=len(idx))
        return d, idx

    def api_rc_indicators(self, cid, prod):
        """④ '원격 지표 위치': 정의 파일 원격 지표가 적중한 위치와 원격 관련 사건의 위치(파일·줄·의미)."""
        from analysis import artifacts
        c, d, case, ep = self._acase(cid, prod)
        d2, idx = self._artifact_index(cid, prod)

        def load():
            rows = []
            for e in idx:
                if e.get("product") in PRODUCTS and e.get("product") != prod:
                    continue
                if not (e.get("rc_hits") or e.get("rc_event_count")):
                    continue
                try:
                    hl = artifacts.rc_highlights(case, ep, e["tag"], e["rel"], None)
                except (ValueError, OSError):
                    continue
                for x in hl:
                    rows.append({"tag": e["tag"], "rel": e["rel"], "orig": e.get("orig", ""), "category": e.get("category", ""),
                                 "device": e.get("device", ""), "id": x.get("id"), "section": x.get("section"),
                                 "meaning": x.get("meaning", ""), "loc": x.get("loc", ""), "candidate": bool(x.get("candidate")),
                                 "text": str(x.get("text") or "")[:200]})
            return rows
        rows = self.cached(("rcind", str(d)), [ep, d / "artifact_index.json"], load)
        return {"product": prod, "count": len(rows), "rows": rows[:3000]}

    def api_conversation(self, cid, prod, q):
        """세션·스레드 본문을 대화창 형태로(원본 대화 파일을 읽기만 한다)."""
        from analysis import conversation
        c, d, case, ep = self._acase(cid, prod)
        g = lambda k, dflt="": (q.get(k) or [dflt])[0]          # noqa: E731
        sess = g("session")
        if not sess:
            raise ApiError(400, "session 이 필요합니다")
        try:
            fi = int(g("file", "0") or 0)
        except ValueError:
            fi = 0
        cmds = _read_json(d / "commands.json") or []
        vs = (_read_json(d / "verdicts.json") or {}).get("verdicts") or []
        try:
            if g("source") == "phone":
                res = conversation.build_phone(case, self._events(ep), cmds, vs, sess)
            else:
                res = conversation.build(case, self._events(ep), cmds, vs, sess, fi)
        except ValueError as e:
            raise ApiError(404, str(e))
        c.audit("view_conversation", product=prod, session=sess, source=g("source") or "pc", file=res["file"]["rel"])
        return res

    def api_conv_image(self, cid, prod, q):
        from analysis import conversation
        c, d, case, ep = self._acase(cid, prod)
        g = lambda k, dflt="": (q.get(k) or [dflt])[0]          # noqa: E731
        try:
            return {"data_url": conversation.image(case, g("tag"), g("rel"), int(g("line", "0")), int(g("i", "0")))}
        except ValueError as e:
            raise ApiError(404, str(e))

    def api_artifacts(self, cid, prod, q):
        d, idx = self._artifact_index(cid, prod, (q.get("refresh") or [""])[0] in ("1", "true"))
        # 수집본에는 다른 제품의 파일도 있다. 고른 제품의 파일과 제품 공통(운영체제·미상) 파일만 돌려준다
        other = [e for e in idx if e.get("product") in PRODUCTS and e.get("product") != prod]
        idx = [e for e in idx if not (e.get("product") in PRODUCTS and e.get("product") != prod)]
        return {"product": prod, "count": len(idx), "entries": idx, "other_product_files": len(other),
                "mode": (_read_json(d / "mode.json") or {}).get("mode")}

    def api_artifact_raw(self, cid, prod, q):
        from analysis import artifacts
        c, d, case, ep = self._acase(cid, prod)
        g = lambda k, dflt="": (q.get(k) or [dflt])[0]          # noqa: E731
        tag, rel = g("tag"), g("rel")
        if not tag or not rel:
            raise ApiError(400, "tag와 rel이 필요합니다")
        opts = {}
        for k in ("table", "version", "line"):
            if g(k) != "":
                opts[k] = g(k)
        try:
            return artifacts.view_raw(case, tag, rel, g("mode", "auto"), int(g("offset", "0") or 0),
                                      int(g("limit", "200") or 200), **opts)
        except ValueError as e:
            raise ApiError(400, str(e))
        except (KeyError, FileNotFoundError) as e:
            raise ApiError(404, f"원본을 찾지 못함: {e}")

    def api_artifact_parsed(self, cid, prod, q):
        from analysis import artifacts
        c, d, case, ep = self._acase(cid, prod)
        tag, rel = (q.get("tag") or [""])[0], (q.get("rel") or [""])[0]
        try:
            return artifacts.view_parsed(case, ep, tag, rel)
        except ValueError as e:
            raise ApiError(400, str(e))

    def api_artifact_highlights(self, cid, prod, q):
        from analysis import artifacts
        c, d, case, ep = self._acase(cid, prod)
        tag, rel = (q.get("tag") or [""])[0], (q.get("rel") or [""])[0]
        try:
            return {"tag": tag, "rel": rel, "highlights": artifacts.rc_highlights(case, ep, tag, rel, None)}
        except ValueError as e:
            raise ApiError(400, str(e))

    # ----- 보고
    def report_bytes(self, cid, prod):
        c = self.case(cid)
        p = self._prod_dir(c, prod) / "report.html"
        if not p.is_file():
            raise ApiError(404, "보고서가 없습니다. 원격제어 분석을 먼저 실행하세요")
        c.audit("download_report", product=prod)
        return p.read_bytes()

    def csv_bytes(self, cid, prod):
        c = self.case(cid)
        d = self._prod_dir(c, prod)
        vs = (_read_json(d / "verdicts.json") or {}).get("verdicts")
        if vs is None:
            raise ApiError(404, "판정표가 없습니다")
        mx = {m["cid"]: m for m in (_read_json(d / "matrix.json") or [])}

        def safe(v):
            s = "" if v is None else str(v)
            return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["label", "cid", "enqueue_utc", "source", "device", "top_level", "host_source", "host_level",
                    "agreement", "device_type", "attribution_device", "attribution_unit", "rules", "content_head"])
        for v in vs:
            m = mx.get(v["cid"], {})
            w.writerow([safe(x) for x in (v.get("label"), v.get("cid"), m.get("enqueue_utc"), v.get("source"),
                                          v.get("device"), v.get("top_level"), v.get("host_source"), v.get("host_level"),
                                          v.get("agreement"), v.get("device_type"),
                                          (v.get("attribution") or {}).get("device"), (v.get("attribution") or {}).get("unit"),
                                          ",".join(f"{f['rule']}:{f['conclusion']}" for f in v.get("findings", [])),
                                          m.get("content_head"))])
        c.audit("export_csv", product=prod, rows=len(vs))
        return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")

    def api_indicators(self):
        inds = []
        for stem, cat in self.cat().items():
            for i in cat.get("rc_indicators", []):
                ver = i.get("verified")
                inds.append({"id": i.get("id"), "product": cat.get("product", stem), "meaning": i.get("meaning", ""),
                             "basis": i.get("basis", []), "verified": ver, "candidate": ver is False or bool(i.get("candidate")),
                             "level": i.get("level"), "match_type": i.get("match_type"), "match": i.get("match", "")})
        rules = []
        for p in sorted((TOOL_DIR / "rules").glob("*.json")):
            try:
                rs = json.loads(p.read_text(encoding="utf-8-sig"))
            except ValueError:
                continue
            for r in rs.get("rules", []):
                rules.append({"id": r.get("id"), "ruleset": rs.get("ruleset"), "version": rs.get("version"),
                              "meaning": r.get("desc", ""), "basis": r.get("basis", ""), "level": r.get("level"),
                              "scope": r.get("scope"), "candidate": bool(r.get("candidate")),
                              "verified": r.get("verified")})
        return {"indicators": inds, "rules": rules}


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "rcrecon-gui"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    @property
    def app(self):
        return self.server.app

    def _send(self, status, body, ctype="application/json; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, obj):
        self._send(status, _js(obj))

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        name = host.rsplit(":", 1)[0] if not host.startswith("[") else host
        if name not in ("127.0.0.1", "localhost"):
            return False
        origin = self.headers.get("Origin")
        if origin:
            o = urlsplit(origin)
            if (o.hostname or "").lower() not in ("127.0.0.1", "localhost") or o.port != self.server.server_address[1]:
                return False
        return True

    def _dispatch(self, method):
        try:
            if not self._host_ok():
                return self._json(403, {"error": "허용되지 않는 Host/Origin"})
            u = urlsplit(self.path)
            path = u.path
            if not path.startswith("/api/"):
                if method != "GET" or path not in STATIC_FILES:
                    return self._json(404, {"error": "없음"})
                name, ctype = STATIC_FILES[path]
                return self._send(200, (STATIC_DIR / name).read_bytes(), ctype)
            tok = self.headers.get("X-Token") or ""
            if not secrets.compare_digest(tok.encode("utf-8"), self.app.token.encode("utf-8")):
                return self._json(403, {"error": "토큰이 없거나 틀림"})
            q = parse_qs(u.query, keep_blank_values=True)
            body = {}
            if method == "POST":
                n = int(self.headers.get("Content-Length") or 0)
                if n > MAX_BODY:
                    raise ApiError(413, "요청이 너무 큼")
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    raise ApiError(400, "JSON 형식 오류")
                if not isinstance(body, dict):
                    raise ApiError(400, "본문은 JSON 객체")
            res = self._route(method, path, q, body)
            if isinstance(res, tuple):          # (ctype, bytes, extra headers)
                return self._send(200, res[1], res[0], res[2])
            return self._json(200, res)
        except ApiError as e:
            return self._json(e.status, {"error": e.msg})
        except Exception as e:      # noqa: BLE001
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})

    def _route(self, method, path, q, body):
        a = self.app
        parts = [x for x in path.split("/") if x][1:]          # 'api' 제거
        n = len(parts)
        if method == "GET":
            if parts == ["cases"]:
                return a.api_cases()
            if parts == ["v1cases"]:
                return a.api_v1cases()
            if parts == ["adapters"]:
                return a.api_adapters()
            if parts == ["android", "devices"]:
                return a.api_devices()
            if parts == ["indicators"]:
                return a.api_indicators()
            if n == 2 and parts[0] == "jobs":
                return a.api_job(parts[1], q)
            if n >= 2 and parts[0] == "case":
                cid, rest = parts[1], parts[2:]
                if not rest:
                    return a.api_case(cid)
                if rest == ["audit"]:
                    return a.api_audit(cid)
                if rest == ["readiness"]:
                    return a.api_readiness(cid)
                if len(rest) == 2:
                    k, prod = rest
                    if k == "rc":
                        return a.api_rc(cid, prod)
                    if k == "events":
                        return a.api_events(cid, prod, q)
                    if k == "artifacts":
                        return a.api_artifacts(cid, prod, q)
                    if k == "rc_indicators":
                        return a.api_rc_indicators(cid, prod)
                    if k == "conversation":
                        return a.api_conversation(cid, prod, q)
                    if k == "conv_image":
                        return a.api_conv_image(cid, prod, q)
                    if k == "report":
                        return ("text/html; charset=utf-8", a.report_bytes(cid, prod),
                                {"Content-Disposition": f'attachment; filename="rcrecon_{prod}_report.html"'})
                    if k == "export" and prod.endswith(".csv"):
                        p2 = prod[:-4]
                        return ("text/csv; charset=utf-8", a.csv_bytes(cid, p2),
                                {"Content-Disposition": f'attachment; filename="rcrecon_{p2}_verdicts.csv"'})
                if len(rest) == 3 and rest[0] == "artifact":
                    fn = {"raw": a.api_artifact_raw, "parsed": a.api_artifact_parsed,
                          "highlights": a.api_artifact_highlights}.get(rest[2])
                    if fn:
                        return fn(cid, rest[1], q)
        elif method == "POST":
            if parts == ["cases"]:
                return a.api_create_case(body)
            if parts == ["pick"]:
                return a.api_pick(body)
            if parts == ["browse"]:
                return a.api_browse(body)
            if n == 3 and parts[0] == "jobs" and parts[2] == "cancel":
                return a.api_job_cancel(parts[1])
            if n >= 3 and parts[0] == "case":
                cid, rest = parts[1], parts[2:]
                one = {"import_v1": lambda: a.api_import_v1(cid, body), "evidence": lambda: a.api_add_evidence(cid, body),
                       "identify": lambda: a.api_identify(cid, body), "plan": lambda: a.api_plan(cid, body),
                       "acquire": lambda: a.api_acquire(cid, body), "analyze": lambda: a.api_analyze(cid, body),
                       "examiner": lambda: a.api_set_examiner(cid, body), "open_folder": lambda: a.api_open_folder(cid)}
                if len(rest) == 1 and rest[0] in one:
                    return one[rest[0]]()
                if len(rest) == 3 and rest[0] == "evidence":
                    if rest[2] == "remove":
                        return a.api_remove_evidence(cid, rest[1], body)
                    if rest[2] == "profile":
                        return a.api_set_profile(cid, rest[1], body)
        raise ApiError(404, "없는 API")

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


class GuiServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def make_server(tool=None, workspace=None, port=0, token=None):
    """서버를 만들어 돌려준다(serve_forever 는 호출자가). httpd.app.token, httpd.server_address 참고."""
    app = App(workspace or DEFAULT_WORKSPACES, token or secrets.token_urlsafe(32))
    httpd = GuiServer(("127.0.0.1", port), Handler)
    httpd.app = app
    app.router = _ThreadStdout(sys.stdout)
    sys.stdout = app.router
    return httpd


def close_server(httpd):
    try:
        httpd.server_close()
    finally:
        r = httpd.app.router
        if r is not None and sys.stdout is r:
            sys.stdout = r.orig


def serve(tool, workspace=None, port=0, open_browser=True):
    httpd = make_server(tool, workspace, port)
    p = httpd.server_address[1]
    url = f"http://127.0.0.1:{p}/#token={httpd.app.token}"
    print(f"rcrecon GUI: {url}", flush=True)
    print(f"작업 루트: {httpd.app.ws.root}   (중지: Ctrl+C)", flush=True)
    if open_browser:
        import webbrowser
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("중지")
    finally:
        close_server(httpd)
    return 0
