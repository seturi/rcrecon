"""파서 기반 클래스와 등록부(설계서 6.5절).

새 파서 작성 규칙
- Parser 를 상속하고 name, source_keys, product, device 를 정한다.
- parse(ctx) 는 Event 를 하나씩 내보내는 생성기이다. 원본을 고치지 않는다.
- 읽은 단위마다 self.stats.read += 1, 사건을 만들면 self.stats.emitted += 1,
  형식을 모르는 단위는 self.stats.unknown += 1 하고 other 사건으로 보존하거나 건너뛴다.
- 지원 버전(supported_versions)은 문자열 설명으로 두고, 범위 밖이면 self.warn() 한다.
- 모듈 끝에서 @register 데코레이터로 등록한다.
"""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from core.case import Case, Source
from core.event import Event, SourceRef
from core.timenorm import Normalizer

REGISTRY: dict[str, type["Parser"]] = {}


def register(cls):
    REGISTRY[cls.name] = cls
    return cls


@dataclass
class ParseStats:
    read: int = 0
    emitted: int = 0
    unknown: int = 0
    files: int = 0
    warnings: list = field(default_factory=list)


@dataclass
class Context:
    case: Case
    norm: Normalizer
    source: Source


class Parser:
    name: str = ""
    product: str = ""            # claude, codex, os
    device: str = ""             # W, A
    source_keys: tuple = ()      # 읽는 sources 키
    supported_versions: str = ""

    def __init__(self):
        self.stats = ParseStats()

    def parse(self, ctx: Context) -> Iterator[Event]:
        raise NotImplementedError

    # ---- 보조 함수 ----
    def warn(self, msg: str):
        self.stats.warnings.append(msg)

    def ref(self, ctx: Context, rel: str, loc: str = "") -> SourceRef:
        """원본 참조. path 는 'source태그:상대경로' 형식이다."""
        return SourceRef(path=f"{ctx.source.tag}:{rel}", loc=loc, sha256=ctx.source.sha256_of(rel))

    def event(self, ctx: Context, rel: str, loc: str, event: str, *, ts_raw: str = "",
              ts_utc: str = "", ts_err_ms: float = 0.0, ts_basis: str = "",
              keys: dict | None = None, attrs: dict | None = None,
              product: str | None = None, device: str | None = None) -> Event:
        self.stats.emitted += 1
        return Event(device=device or self.device, product=product or self.product,
                     source_type=self.name, source_ref=self.ref(ctx, rel, loc), event=event,
                     ts_raw=ts_raw, ts_utc=ts_utc, ts_err_ms=ts_err_ms, ts_basis=ts_basis,
                     keys=keys or {}, attrs=attrs or {})

    @staticmethod
    def rel_of(ctx: Context, p: Path) -> str:
        """실제 경로 → 원본 안 상대 경로. 원본 배치 수집본이면 legacy 가상 경로로 바꾼다(core/layout.py)."""
        r = str(p.relative_to(ctx.source.path)).replace("/", "\\")
        if ctx.source.orig:
            inv = getattr(ctx.source, "_inv_orig", None)
            if inv is None:
                inv = {o.lower(): v for v, o in ctx.source.orig.items()}
                ctx.source._inv_orig = inv
            return inv.get(r.lower(), r)
        return r


@contextmanager
def sqlite_copy(paths: list[Path]):
    """SQLite 파일(과 -wal, -shm)을 임시 폴더에 복사해 읽기 전용으로 연다.

    원본 폴더에서 직접 열면 WAL 체크포인트가 원본을 바꿀 수 있으므로 반드시 사본을 연다.
    paths[0] 이 본 DB 이고 나머지는 같은 이름의 -wal, -shm 이다.
    """
    tmp = Path(tempfile.mkdtemp(prefix="rcrecon_sql_"))
    try:
        for p in paths:
            if p.exists():
                shutil.copy2(p, tmp / p.name)
        con = sqlite3.connect(f"file:{tmp / paths[0].name}?mode=ro", uri=True)
        try:
            yield con
        finally:
            con.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
