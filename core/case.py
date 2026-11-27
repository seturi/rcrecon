"""사건 정의 파일과 원본 무결성 검증(설계서 4.4절).

사건 파일의 경로는 `root`(없으면 사건 파일이 있는 폴더) 기준 상대 경로이다.
각 수집본 폴더에는 manifest.csv(rel_path, is_dir, size, ..., sha256)가 있다.
"""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

# 사건 파일 sources 의 키. 목록형 키는 여러 수집본을 받는다.
SOURCE_KEYS = {
    "win_full": "W", "win_evt": "W",
    "win_evtjson": "W",   # evtx 의 JSON Lines 변환본(win/evtx_to_jsonl.ps1 출력)
    "and_l1": "A", "and_l2": "A", "and_bugreport": "A",
}
LIST_KEYS = {"and_l2"}
RETIRED_KEYS = {"and_logcat"}   # 0.6 에서 뺀 원본 키. 옛 사건 파일에 남아 있어도 읽지 않고 건너뛴다


@dataclass
class Source:
    key: str           # win_full, and_l2 등
    index: int         # 목록형 키 안의 순번(단일 키는 0)
    device: str
    path: Path         # 절대 경로
    rel: str           # 사건 root 기준 상대 경로(보고서 표기용)
    manifest: dict = field(default_factory=dict)  # rel_path -> 행
    tar_file: bool = False  # path 가 수집본 폴더가 아니라 tar 파일 하나(and_l2 에서만). manifest 가 없다
    orig: dict = field(default_factory=dict)  # 원본 배치 수집본: legacy 가상 경로 -> 수집본 안 원본 경로(core/layout.py)

    @property
    def tag(self) -> str:
        return self.key if self.key not in LIST_KEYS else f"{self.key}[{self.index}]"

    def sha256_of(self, rel_path: str) -> str:
        row = self.manifest.get(rel_path.replace("/", "\\")) or self.manifest.get(rel_path)
        return (row or {}).get("sha256", "") or ""

    def file_path(self, rel: str) -> Path:
        """원본 안 파일 rel 의 실제 경로. tar 파일 하나를 받은 원본은 그 tar 가 곧 파일이다."""
        if self.tar_file:
            return self.path
        o = self.orig.get(rel.replace("/", "\\")) if self.orig else None
        return self.path / (o or rel).replace("\\", "/")

    def display_path(self, rel: str) -> str:
        """화면·보고서에 보일 경로. 원본 배치 수집본이면 원래 Windows 경로(C:\\Users\\...)."""
        o = self.orig.get(rel.replace("/", "\\")) if self.orig else None
        if o:
            from core.layout import display
            return display(o)
        return rel

    @property
    def base_dir(self) -> Path:
        """원본 파일들이 들어 있는 폴더(tar 파일 하나면 그 tar 가 든 폴더)."""
        return self.path.parent if self.tar_file else self.path

    def files(self):
        """manifest 에 있는 파일 행(디렉터리 제외). tar 파일 하나를 받았으면 그 tar 한 행만 낸다."""
        if self.tar_file:
            try:
                size = str(self.path.stat().st_size)
            except OSError:
                size = ""
            yield self.path.name, {"rel_path": self.path.name, "is_dir": "0", "size": size, "sha256": ""}
            return
        for rel, row in self.manifest.items():
            if row.get("is_dir") != "1":
                yield rel, row


@dataclass
class Case:
    case_id: str
    product: str
    root: Path
    sources: list[Source]
    timezones: dict
    clock: dict
    android_package: str
    raw: dict
    path: Path

    def get(self, key: str) -> list[Source]:
        return [s for s in self.sources if s.key == key]

    def one(self, key: str) -> Source | None:
        xs = self.get(key)
        return xs[0] if xs else None


def load_manifest(d: Path) -> dict:
    p = d / "manifest.csv"
    if not p.exists():
        return {}
    with open(p, encoding="utf-8-sig", newline="") as f:
        return {r["rel_path"]: r for r in csv.DictReader(f)}


def apply_layout(d: Path, manifest: dict) -> tuple[dict, dict]:
    """원본 배치 수집본(context.json layout=original)이면 manifest 를 legacy 가상 경로 기준으로 바꾸고
    {가상 경로: 원본 경로} 를 함께 돌려준다. 규칙에 없는 원본 경로는 그대로 키로 둔다."""
    ctx = d / "context.json"
    try:
        layout = json.loads(ctx.read_text(encoding="utf-8-sig")).get("layout") if ctx.exists() else None
    except (OSError, ValueError):
        layout = None
    if layout != "original":
        return manifest, {}
    from core.layout import to_legacy
    out, orig = {}, {}
    for rel, row in manifest.items():
        v = to_legacy(rel) or rel
        out[v] = row
        orig[v] = rel
    return out, orig


def load_locked(d: Path) -> list:
    p = d / "locked_files.csv"
    if not p.exists():
        return []
    with open(p, encoding="utf-8-sig", newline="") as f:
        return [r["rel_path"] for r in csv.DictReader(f)]


def load_copy_changed(d: Path) -> dict:
    """수집기가 원본과 사본의 해시가 달랐다고 기록한 파일. manifest 값은 원본 해시이므로 사본 해시로 대조한다."""
    p = d / "hash_mismatch.csv"
    if not p.exists():
        return {}
    with open(p, encoding="utf-8-sig", newline="") as f:
        return {r["rel_path"]: (r.get("copy_sha256") or "").upper() for r in csv.DictReader(f)}


def load_case(case_path) -> Case:
    case_path = Path(case_path).resolve()
    raw = json.loads(case_path.read_text(encoding="utf-8"))
    root = (case_path.parent / raw.get("root", ".")).resolve()
    sources: list[Source] = []
    for key, val in (raw.get("sources") or {}).items():
        if key in RETIRED_KEYS:
            continue
        if key not in SOURCE_KEYS:
            raise ValueError(f"알 수 없는 sources 키: {key} (허용: {sorted(SOURCE_KEYS)})")
        vals = val if isinstance(val, list) else [val]
        if key not in LIST_KEYS and len(vals) > 1:
            raise ValueError(f"{key}에는 수집본을 하나만 넣을 수 있습니다")
        for i, v in enumerate(vals):
            if v is None:
                continue
            p = (root / v).resolve()
            is_tar = p.is_file() and key in LIST_KEYS
            man, orig = ({}, {}) if is_tar else apply_layout(p, load_manifest(p))
            sources.append(Source(key, i, SOURCE_KEYS[key], p, v, man, tar_file=is_tar, orig=orig))
    return Case(
        case_id=raw["case_id"], product=raw.get("product", "claude"), root=root,
        sources=sources, timezones=raw.get("timezones") or {}, clock=raw.get("clock") or {},
        android_package=raw.get("android_package", ""), raw=raw, path=case_path)


def sha256_file(p: Path, bufsize: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest().upper()


@dataclass
class VerifyResult:
    source: str
    checked: int = 0
    ok: int = 0
    mismatch: list = field(default_factory=list)   # (rel_path, 기대값, 실제값)
    missing: list = field(default_factory=list)    # manifest 에 있으나 파일 없음(copied=0 제외)
    no_manifest: bool = False
    skipped_uncopied: int = 0
    locked: list = field(default_factory=list)     # 수집 당시 잠겨서 복사하지 못한 파일(locked_files.csv)
    copy_changed: list = field(default_factory=list)  # 수집 도중 원본이 바뀌어 수집기가 기록한 파일(hash_mismatch.csv)


def verify_source(src: Source, quick: bool = False) -> VerifyResult:
    """manifest 의 SHA-256(quick 이면 크기)으로 원본이 수집 이후 바뀌지 않았는지 확인한다.

    copied 열이 "0" 인 행(목록·해시만 남긴 대상)은 파일이 없는 것이 정상이므로 건너뛴다.
    """
    r = VerifyResult(src.tag)
    if not src.manifest:   # tar 파일 하나로 받은 원본도 여기에 든다(해시 대조 없음)
        r.no_manifest = True
        return r
    inv = {o: v for v, o in src.orig.items()}
    locked = {inv.get(x, x) for x in load_locked(src.path)}
    changed = {inv.get(k, k): v for k, v in load_copy_changed(src.path).items()}
    for rel, row in src.files():
        if rel in locked or (row.get("sha256") or "").startswith("ERROR:"):
            r.locked.append(rel)
            continue
        if row.get("copied", "1") == "0":
            r.skipped_uncopied += 1
            continue
        p = src.file_path(rel)
        if not p.exists():
            r.missing.append(rel)
            continue
        r.checked += 1
        if quick:
            exp, act = row.get("size", ""), str(p.stat().st_size)
        else:
            exp = (row.get("sha256") or "").upper()
            if rel in changed:
                # 실행 중인 앱이 쓰던 파일: 수집기가 사본 해시를 따로 남겼으므로 그 값과 대조한다
                r.copy_changed.append(rel)
                exp = changed[rel] or exp
            if not exp:
                r.checked -= 1
                continue
            act = sha256_file(p)
        if exp == act:
            r.ok += 1
        else:
            r.mismatch.append((rel, exp, act))
    return r


def clock_offsets(case: Case) -> dict:
    """사건 파일 clock 설정을 Normalizer 의 offsets 형식으로 바꾼다.

    clock: {"W": {"offset_ms": -2, "err_ms": 2}, "A": {"offset_ms": 12, "err_ms": 25}}
    측정 파일에서 값을 계산하는 기능은 acquire.clock 모듈(MB)이 맡는다.
    """
    out = {}
    for dev in ("W", "A"):
        v = case.clock.get(dev)
        if isinstance(v, dict):
            out[dev] = {"offset_ms": v.get("offset_ms"), "err_ms": v.get("err_ms", 0)}
    return out


# 증거 조합(07_방향조정_호스트기반식별.md 6.2절)
COMBOS = {
    # 09·10 2판, 01 5.1절(2026-11-18): 휴대폰 증거는 루팅 FFS(앱 저장소 L2와 usagestats)로 한정한다.
    # 이번 수집본은 usagestats 파일이 없어 dumpsys 출력(and_l1)이 대신한다..
    "H": ("win_full", "win_evt", "win_evtjson"),
    "H+M": ("win_full", "win_evt", "win_evtjson", "and_l1", "and_l2"),
}


def apply_combo(case: "Case", combo: str | None) -> "Case":
    """사건의 원본 목록을 증거 조합으로 줄인다. combo 가 None 이면 그대로 둔다."""
    case.combo = combo
    if combo:
        if combo not in COMBOS:
            raise ValueError(f"알 수 없는 증거 조합: {combo} (허용: {', '.join(COMBOS)})")
        case.sources = [s for s in case.sources if s.key in COMBOS[combo]]
    return case


def source_key_of(event_path: str) -> str:
    """사건 source_ref.path('and_l2[1]:...')에서 원본 키('and_l2')를 꺼낸다."""
    tag = event_path.split(":", 1)[0]
    return tag.split("[", 1)[0]
