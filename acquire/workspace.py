"""사건 작업 폴더와 사건 파일 2판(docs/UI_v2_설계.md 2장, D5~D7).

<작업 루트>/<사건ID>/
  case.json, audit.jsonl, evidence/<증거ID>/, derived/<증거ID>/, analysis/<제품>/, identify.json

원본(이미지, 추출 폴더, 가져온 수집본)은 읽기만 한다. 증거를 제거해도 파일은 지우지 않고 표시만 남긴다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent
# 사건 작업 루트 기본값: 환경 변수 RCRECON_WORKSPACE, 없으면 도구 폴더 안 workspaces/
DEFAULT_WORKSPACES = Path(os.environ.get("RCRECON_WORKSPACE") or (TOOL_ROOT / "workspaces")).resolve()
SCHEMA = 2
PRODUCT_PACKAGES = {"claude": "com.anthropic.claude", "codex": "com.openai.chatgpt"}
_ID_PREFIX = {"W": "W", "A": "A"}
_BAD_ID = re.compile(r'[\\/:*?"<>|\x00-\x1f]')
_SUMMARY_MAX = 200


def utcnow() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"


def sha256_file(path, bufsize: int = 1 << 20, progress=None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
            if progress:
                progress(len(b))
    return h.hexdigest().upper()


def atomic_write_text(path, text: str):
    """같은 폴더의 임시 파일에 쓰고 fsync 한 뒤 os.replace 로 바꾼다. 중간에 끊겨도 옛 파일이 남는다."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _summ(v):
    if isinstance(v, (str, bytes)):
        s = v if isinstance(v, str) else v.decode("utf-8", "replace")
        return s if len(s) <= _SUMMARY_MAX else s[:_SUMMARY_MAX] + f"...({len(s)}자)"
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    if isinstance(v, dict):
        return {str(k): _summ(x) for k, x in list(v.items())[:30]}
    if isinstance(v, (list, tuple, set)):
        items = [_summ(x) for x in list(v)[:20]]
        if len(v) > 20:
            items.append(f"...(+{len(v) - 20})")
        return items
    return _summ(str(v))


def _check_case_id(case_id: str) -> str:
    cid = (case_id or "").strip()
    if not cid or cid in (".", "..") or _BAD_ID.search(cid) or cid.endswith((".", " ")):
        raise ValueError(f"사건 ID로 쓸 수 없습니다: {case_id!r} (경로에 쓰는 문자와 끝의 점·공백은 쓸 수 없습니다)")
    return cid


# ====================================================================== 작업 루트
class Workspace:
    def __init__(self, root=None):
        self.root = Path(root).resolve() if root else DEFAULT_WORKSPACES

    def case_dir(self, case_id: str) -> Path:
        return self.root / _check_case_id(case_id)

    def list_cases(self) -> list[dict]:
        out = []
        if not self.root.is_dir():
            return out
        for d in sorted(self.root.iterdir()):
            p = d / "case.json"
            if not p.is_file():
                continue
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                out.append({"case_id": d.name, "title": "", "examiner": "", "created_utc": "",
                            "evidence": 0, "error": "case.json을 읽을 수 없습니다"})
                continue
            ev = [e for e in raw.get("evidence", []) if not e.get("removed")]
            out.append({"case_id": raw.get("case_id", d.name), "title": raw.get("title", ""),
                        "examiner": raw.get("examiner", ""), "created_utc": raw.get("created_utc", ""),
                        "evidence": len(ev), "products": raw.get("products", [])})
        return out

    def create_case(self, case_id: str, title: str = "", examiner: str = "") -> "Case2":
        d = self.case_dir(case_id)
        if (d / "case.json").exists():
            raise FileExistsError(f"이미 있는 사건 ID입니다: {case_id}")
        d.mkdir(parents=True, exist_ok=True)
        for sub in ("evidence", "derived", "analysis"):
            (d / sub).mkdir(exist_ok=True)
        data = {
            "schema": SCHEMA, "case_id": case_id, "title": title, "examiner": examiner,
            "created_utc": utcnow(),
            "timezones": {}, "clock": {"W": {"offset_ms": None}, "A": {"offset_ms": None}},
            "evidence": [], "products": [], "notes": [],
        }
        c = Case2(d, data)
        c.save()
        c.audit("create_case", title=title)
        return c

    def open_case(self, case_id: str) -> "Case2":
        d = self.case_dir(case_id)
        p = d / "case.json"
        if not p.is_file():
            raise FileNotFoundError(f"사건을 찾을 수 없습니다: {case_id}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if data.get("schema") != SCHEMA:
            raise ValueError(f"사건 파일 2판이 아니다(schema={data.get('schema')}): {p}")
        return Case2(d, data)

    def import_v1(self, v1_path, case_id: str | None = None, title: str = "", examiner: str = "") -> "Case2":
        """1판 사건 파일(cases/*.json)을 새 사건으로 가져온다. 수집본 폴더는 복사하지 않고 경로만 참조한다."""
        v1_path = Path(v1_path).resolve()
        raw = json.loads(v1_path.read_text(encoding="utf-8"))
        root = (v1_path.parent / raw.get("root", ".")).resolve()
        cid = case_id or raw.get("case_id") or v1_path.stem
        c = self.create_case(cid, title or f"1판 사건 가져오기: {v1_path.name}", examiner)
        product = raw.get("product", "claude")
        c.data["products"] = [product]
        c.data["timezones"] = dict(raw.get("timezones") or {})
        for dev, v in (raw.get("clock") or {}).items():
            c.data["clock"][dev] = v
        c.data["notes"] = list(raw.get("notes") or [])
        c.data["import_v1"] = {"file": str(v1_path), "case_id": raw.get("case_id"), "product": product}
        c.save()

        def absp(v):
            return str((root / v).resolve())

        src = raw.get("sources") or {}
        wcols, acols = {}, {}
        for k in ("win_full", "win_evt", "win_evtjson"):
            if src.get(k):
                wcols[k] = absp(src[k])
        for k in ("and_l1", "and_bugreport"):
            if src.get(k):
                acols[k] = absp(src[k])
        l2 = src.get("and_l2")
        if l2:
            acols["and_l2"] = [absp(x) for x in (l2 if isinstance(l2, list) else [l2]) if x]
        if wcols:
            c.add_evidence("W", "collection", "rcrecon", wcols.get("win_full") or next(iter(wcols.values())),
                           collections=wcols, products=[product], notes=f"1판 가져오기({v1_path.name})")
        if acols:
            first = acols.get("and_l1") or acols["and_l2"][0]
            c.add_evidence("A", "collection", "rcrecon", first,
                           collections=acols, products=[product], notes=f"1판 가져오기({v1_path.name})")
        c.audit("import_v1", file=str(v1_path), product=product, result="ok")
        return c


# ====================================================================== 사건
class Case2:
    def __init__(self, path: Path, data: dict):
        self.dir = Path(path)
        self.data = data
        self._lock = threading.RLock()

    # ---- 기본 속성
    @property
    def case_id(self) -> str:
        return self.data["case_id"]

    @property
    def examiner(self) -> str:
        return self.data.get("examiner", "")

    @property
    def case_file(self) -> Path:
        return self.dir / "case.json"

    @property
    def audit_file(self) -> Path:
        return self.dir / "audit.jsonl"

    def save(self):
        with self._lock:
            atomic_write_text(self.case_file, json.dumps(self.data, ensure_ascii=False, indent=2) + "\n")

    def reload(self):
        with self._lock:
            self.data = json.loads(self.case_file.read_text(encoding="utf-8"))

    # ---- 감사 로그
    def audit(self, action: str, result: str = "ok", **detail):
        """audit.jsonl 에 한 줄 추가(시각, 조사자, 동작, 인자 요약, 결과). 긴 값은 줄여 싣는다."""
        rec = {"ts_utc": utcnow(), "examiner": self.examiner, "action": action,
               "args": _summ(detail), "result": _summ(result)}
        line = json.dumps(rec, ensure_ascii=False)
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            with open(self.audit_file, "a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
        return rec

    def read_audit(self) -> list[dict]:
        if not self.audit_file.exists():
            return []
        out = []
        for ln in self.audit_file.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    out.append({"action": "(깨진 줄)", "raw": ln[:200]})
        return out

    # ---- 설정
    def set_examiner(self, name: str):
        self.data["examiner"] = name
        self.save()
        self.audit("set_examiner", name=name)

    def set_products(self, products: list):
        self.data["products"] = list(products)
        self.save()
        self.audit("set_products", products=products)

    def set_timezone(self, key: str, value: str):
        self.data.setdefault("timezones", {})[key] = value
        self.save()
        self.audit("set_timezone", key=key, value=value)

    def set_clock(self, device: str, offset_ms, err_ms=None):
        v = {"offset_ms": offset_ms}
        if err_ms is not None:
            v["err_ms"] = err_ms
        self.data.setdefault("clock", {})[device] = v
        self.save()
        self.audit("set_clock", device=device, offset_ms=offset_ms, err_ms=err_ms)

    # ---- 경로
    def evidence_dir(self, eid: str) -> Path:
        return self.dir / "evidence" / eid

    def derived_dir(self, eid: str) -> Path:
        return self.dir / "derived" / eid

    def analysis_dir(self, product: str) -> Path:
        return self.dir / "analysis" / product

    def save_identify(self, eid: str, result: dict):
        with self._lock:
            p = self.dir / "identify.json"
            cur = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
            cur[eid] = result
            atomic_write_text(p, json.dumps(cur, ensure_ascii=False, indent=2) + "\n")
        self.audit("save_identify", evidence=eid, services=len((result or {}).get("services", [])))

    def load_identify(self) -> dict:
        p = self.dir / "identify.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

    # ---- 증거
    def evidence(self, include_removed: bool = False) -> list[dict]:
        return [e for e in self.data["evidence"] if include_removed or not e.get("removed")]

    def get_evidence(self, eid: str) -> dict:
        for e in self.data["evidence"]:
            if e["id"] == eid:
                return e
        raise KeyError(f"증거를 찾을 수 없습니다: {eid}")

    def _next_id(self, platform: str) -> str:
        pre = _ID_PREFIX[platform]
        nums = [int(e["id"][1:]) for e in self.data["evidence"]
                if e["id"].startswith(pre) and e["id"][1:].isdigit()]
        return f"{pre}{max(nums, default=0) + 1}"      # 제거된 증거의 번호도 다시 쓰지 않는다

    def add_evidence(self, platform: str, kind: str, adapter: str, source: str, **opts) -> str:
        """증거를 등록하고 ID(W1, A1 ...)를 돌려준다.

        opts: profile, notes, products, collections(수집본 형태 증거의 키별 경로),
              hash_cb(경로 -> SHA-256 문자열, 이미지 해시 계산 대체), compute_hash(기본 True)
        이미지면 원본 SHA-256 을 기록한다. 수집본이면 각 폴더 manifest.csv 의 SHA-256 을 기록한다.
        """
        from evidence.base import KINDS, PLATFORMS
        if platform not in PLATFORMS:
            raise ValueError(f"platform은 {PLATFORMS} 가운데 하나여야 합니다: {platform}")
        if kind not in KINDS:
            raise ValueError(f"kind는 {KINDS} 가운데 하나여야 합니다: {kind}")
        hash_cb = opts.pop("hash_cb", None)
        compute_hash = opts.pop("compute_hash", True)
        with self._lock:
            eid = self._next_id(platform)
            rec = {"id": eid, "platform": platform, "kind": kind, "adapter": adapter, "source": str(source),
                   "intake_utc": utcnow(), "source_sha256": "", "profile": opts.pop("profile", ""),
                   "acquired": "", "notes": opts.pop("notes", "")}
            if kind == "image" and compute_hash:
                p = Path(source)
                if hash_cb is not None:
                    rec["source_sha256"] = str(hash_cb(str(source))).upper()
                elif p.is_file():
                    rec["source_sha256"] = sha256_file(p)
            cols = opts.pop("collections", None)
            if cols:
                rec["collections"] = cols
                rec["manifest_sha256"] = self._manifest_hashes(cols)
                rec["acquired"] = ""
            prods = opts.pop("products", None)
            if prods:
                rec["products"] = list(prods)
            rec.update(opts)
            self.data["evidence"].append(rec)
            self.save()
        self.audit("add_evidence", evidence=eid, platform=platform, kind=kind, adapter=adapter,
                   source=str(source), sha256=rec["source_sha256"])
        return eid

    @staticmethod
    def _manifest_hashes(cols: dict) -> dict:
        out = {}
        for k, v in cols.items():
            for i, d in enumerate(v if isinstance(v, list) else [v]):
                m = Path(d) / "manifest.csv"
                if m.is_file():
                    out[k if not isinstance(v, list) else f"{k}[{i}]"] = sha256_file(m)
        return out

    def remove_evidence(self, eid: str, reason: str = ""):
        """증거를 목록에서 뺀다. 원본과 수집본 파일은 지우지 않고 removed 표시만 한다."""
        with self._lock:
            e = self.get_evidence(eid)
            if e.get("removed"):
                return
            e["removed"] = True
            e["removed_utc"] = utcnow()
            e["removed_reason"] = reason
            self.save()
        self.audit("remove_evidence", evidence=eid, reason=reason, source=e.get("source", ""))

    def mark_acquired(self, eid: str, products: list | None = None, folders: list | None = None,
                      result_summary: dict | None = None):
        """수집 결과를 증거 기록에 연결한다(acquired 는 사건 폴더 기준 상대 경로)."""
        with self._lock:
            e = self.get_evidence(eid)
            e["acquired"] = f"evidence/{eid}"
            e["acquired_utc"] = utcnow()
            if products:
                e["products"] = list(products)
            if folders is not None:
                e["acquired_folders"] = list(folders)
            self.save()
        self.audit("mark_acquired", evidence=eid, products=products, folders=folders,
                   **(result_summary or {}))

    # ---- 1판 사건 파일
    def _sources_for(self, product: str) -> dict:
        src: dict = {}
        l2: list = []

        def put(key, path):
            if key in src:
                raise ValueError(f"{product}: {key} 수집본이 둘 이상이다({src[key]} / {path}). "
                                 "증거를 하나만 남기거나 제거하세요")
            src[key] = path

        for e in self.evidence():
            prods = e.get("products")
            if prods and product not in prods:
                continue
            cols = e.get("collections")
            if cols:
                for k, v in cols.items():
                    if k == "and_l2":
                        l2.extend(self._rel(x) for x in (v if isinstance(v, list) else [v]))
                    else:
                        put(k, self._rel(v))
                continue
            if not e.get("acquired"):
                continue
            base = self.dir / e["acquired"]
            eid = e["id"]
            if e["platform"] == "W":
                if (base / "win").is_dir():
                    put("win_full", self._rel(base / "win"))
                if (base / "win_evt").is_dir():
                    put("win_evt", self._rel(base / "win_evt"))
                dj = self.derived_dir(eid)
                if dj.is_dir() and any(dj.iterdir()):
                    put("win_evtjson", self._rel(dj))
            else:
                if (base / "and_l1").is_dir():
                    put("and_l1", self._rel(base / "and_l1"))
                if (base / "and_l2").is_dir():
                    l2.append(self._rel(base / "and_l2"))
        if l2:
            src["and_l2"] = l2
        return src

    def _rel(self, p) -> str:
        """사건 폴더 안이면 상대 경로, 밖이면 절대 경로(슬래시 구분)."""
        p = Path(p)
        try:
            return os.path.relpath(p, self.dir).replace("\\", "/") if _inside(p, self.dir) else str(p)
        except ValueError:
            return str(p)

    def to_v1(self, product: str, write: bool = True) -> dict:
        """분석 파이프라인에 넘길 1판 사건 파일을 만들고 analysis/<제품>/case_v1.json 에 쓴다."""
        if product not in PRODUCT_PACKAGES:
            raise ValueError(f"알 수 없는 제품: {product} (허용: {sorted(PRODUCT_PACKAGES)})")
        sources = self._sources_for(product)
        out_dir = self.analysis_dir(product)
        # case_v1.json 은 analysis/<제품>/ 에 놓이므로 root 를 사건 폴더로 맞춘다
        root_rel = os.path.relpath(self.dir, out_dir).replace("\\", "/")
        clock = {d: v for d, v in (self.data.get("clock") or {}).items()
                 if isinstance(v, dict) and v.get("offset_ms") is not None}
        v1 = {
            "case_id": self.case_id,
            "product": product,
            "root": root_rel,
            "sources": sources,
            "clock": clock,
            "timezones": dict(self.data.get("timezones") or {}),
            "android_package": PRODUCT_PACKAGES[product],
            "notes": list(self.data.get("notes") or []),
        }
        if write:
            out_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(out_dir / "case_v1.json", json.dumps(v1, ensure_ascii=False, indent=2) + "\n")
            self.audit("to_v1", product=product, sources=sorted(sources))
        return v1


def _inside(child, parent) -> bool:
    try:
        c, p = os.path.normcase(os.path.abspath(child)), os.path.normcase(os.path.abspath(parent))
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def import_v1(workspace: Workspace, v1_path, case_id: str | None = None, **kw) -> Case2:
    return workspace.import_v1(v1_path, case_id, **kw)
