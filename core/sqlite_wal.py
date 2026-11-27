"""SQLite WAL 프레임 해석과 커밋 시점별 DB 이미지 재구성(설계서 6.3절, F6).

방법
1. WAL 헤더와 프레임 헤더를 읽고, 솔트와 누적 체크섬으로 유효 프레임을 가린다(SQLite 파일 형식 문서 4.x).
2. 유효 프레임 가운데 커밋 프레임(db_size != 0)마다, 본 DB 페이지 위에 그 커밋까지의 프레임을 덮어써
   "그 커밋 직후의 DB 이미지"를 만든다.
3. 이미지를 임시 파일로 써서 sqlite3 로 열고 테이블을 조회한다. 시점별 결과를 비교해 행의 판(version)을 얻는다.

B-트리를 직접 해석하지 않으므로, 결과는 SQLite 엔진이 그 시점에 보았을 내용과 같다.
유효 체인 밖의 프레임(솔트 불일치, 체크섬 불일치, 0으로 채워진 프레임, 마지막 커밋 뒤의 미커밋 프레임)은
재생하지 않고 목록으로만 보고한다. 이 프레임에 남은 옛 내용의 카빙은 이 모듈의 범위 밖이다.
"""
from __future__ import annotations

import os
import sqlite3
import struct
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
WAL_HDR = 32
FRAME_HDR = 24


@dataclass
class Frame:
    index: int          # 0부터
    offset: int         # WAL 파일 안 오프셋
    pgno: int
    db_size: int        # 0이 아니면 커밋 프레임(커밋 후 DB 페이지 수)
    salt_ok: bool
    cksum_ok: bool
    zero: bool          # 프레임 헤더가 모두 0
    valid: bool = False  # 유효 체인에 속하고 커밋으로 끝나는 트랜잭션에 포함됨


@dataclass
class WalInfo:
    path: str
    page_size: int = 0
    big_endian: bool = False
    checkpoint_seq: int = 0
    salt: tuple = (0, 0)
    header_ok: bool = False
    frames: list = field(default_factory=list)
    commits: list = field(default_factory=list)   # 커밋 프레임의 index 목록(유효한 것만)
    note: str = ""

    def summary(self) -> dict:
        fr = self.frames
        return {
            "page_size": self.page_size, "checkpoint_seq": self.checkpoint_seq,
            "header_ok": self.header_ok, "frames": len(fr),
            "valid_frames": sum(f.valid for f in fr), "commits": len(self.commits),
            "zero_frames": sum(f.zero for f in fr),
            "salt_mismatch": sum((not f.zero) and (not f.salt_ok) for f in fr),
            "cksum_fail": sum(f.salt_ok and not f.cksum_ok for f in fr),
            "uncommitted_tail": sum(f.salt_ok and f.cksum_ok and not f.valid for f in fr),
            "note": self.note,
        }


def _cksum(data: bytes, s0: int, s1: int, big: bool) -> tuple[int, int]:
    fmt = ">" if big else "<"
    n = len(data) // 4
    words = struct.unpack(f"{fmt}{n}I", data[: n * 4])
    M = 0xFFFFFFFF
    for i in range(0, n, 2):
        s0 = (s0 + words[i] + s1) & M
        s1 = (s1 + words[i + 1] + s0) & M
    return s0, s1


def read_wal(path) -> WalInfo:
    p = Path(path)
    info = WalInfo(str(p))
    data = p.read_bytes()
    if len(data) < WAL_HDR:
        info.note = "WAL 헤더보다 짧음"
        return info
    magic, ver, psize, cseq, salt1, salt2, c1, c2 = struct.unpack(">8I", data[:WAL_HDR])
    if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
        info.note = f"WAL 매직이 아님: {magic:#x}"
        return info
    big = magic == WAL_MAGIC_BE
    info.page_size, info.big_endian, info.checkpoint_seq = psize, big, cseq
    info.salt = (salt1, salt2)
    s0, s1 = _cksum(data[:24], 0, 0, big)
    info.header_ok = (s0, s1) == (c1, c2)
    if not info.header_ok:
        info.note = "WAL 헤더 체크섬 불일치(유효 프레임 없음으로 처리)"
    fsz = FRAME_HDR + psize
    nframes = (len(data) - WAL_HDR) // fsz
    chain_alive = info.header_ok
    pending: list[Frame] = []
    for i in range(nframes):
        off = WAL_HDR + i * fsz
        hdr = data[off: off + FRAME_HDR]
        pgno, dbsz, fs1, fs2, fc1, fc2 = struct.unpack(">6I", hdr)
        zero = hdr == b"\x00" * FRAME_HDR
        salt_ok = (fs1, fs2) == (salt1, salt2)
        ck_ok = False
        if chain_alive and salt_ok and not zero:
            t0, t1 = _cksum(hdr[:8], s0, s1, big)
            t0, t1 = _cksum(data[off + FRAME_HDR: off + fsz], t0, t1, big)
            ck_ok = (t0, t1) == (fc1, fc2)
            if ck_ok:
                s0, s1 = t0, t1
        f = Frame(i, off, pgno, dbsz, salt_ok, ck_ok, zero)
        info.frames.append(f)
        if not ck_ok:
            chain_alive = False     # 체인이 끊기면 그 뒤 프레임은 재생하지 않는다(SQLite 복구 규칙과 같다)
            continue
        pending.append(f)
        if dbsz:
            for g in pending:
                g.valid = True
            info.commits.append(i)
            pending = []
    return info


def iter_images(db_path, wal: WalInfo, include_base: bool = True):
    """(커밋 순번, 커밋 프레임 index 또는 None, DB 이미지 bytes)를 시점 순서로 내보낸다.

    순번 0 은 WAL 을 적용하기 전의 본 DB(include_base 일 때)이다.
    """
    base = Path(db_path).read_bytes() if db_path and Path(db_path).exists() else b""
    psize = wal.page_size or 4096
    pages: dict[int, bytes] = {}
    for i in range(len(base) // psize):
        pages[i + 1] = base[i * psize:(i + 1) * psize]
    db_pages = len(base) // psize
    if include_base and base:
        yield 0, None, _image(pages, db_pages, psize)
    data = Path(wal.path).read_bytes()
    seq = 0
    for f in wal.frames:
        if not f.valid:
            continue
        pages[f.pgno] = data[f.offset + FRAME_HDR: f.offset + FRAME_HDR + psize]
        if f.db_size:
            db_pages = f.db_size
            seq += 1
            yield seq, f.index, _image(pages, db_pages, psize)


def _image(pages: dict, n: int, psize: int) -> bytes:
    buf = bytearray()
    for pg in range(1, n + 1):
        buf += pages.get(pg, b"\x00" * psize)
    if len(buf) >= 20:
        buf[18] = 1     # 파일 형식 쓰기·읽기 판을 legacy(1)로 바꿔, 임시 이미지를 WAL 없이 열게 한다
        buf[19] = 1
    return bytes(buf)


def query_image(image: bytes, sql: str, params=()) -> tuple[list, list]:
    """이미지를 임시 파일로 써서 읽기 전용으로 조회한다. (열 이름, 행 목록)."""
    fd, tmp = tempfile.mkstemp(prefix="rcrecon_img_", suffix=".db")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(image)
        con = sqlite3.connect(f"file:{tmp}?mode=ro&immutable=1", uri=True)
        try:
            cur = con.execute(sql, params)
            cols = [c[0] for c in cur.description] if cur.description else []
            return cols, cur.fetchall()
        except sqlite3.DatabaseError as e:
            if "no such table" in str(e):
                return [], []          # 그 시점에 테이블이 아직 없음(정상)
            raise
        finally:
            con.close()
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


@dataclass
class RowVersion:
    key: object
    row: dict
    first_seq: int          # 이 판이 처음 보인 커밋 순번
    last_seq: int           # 이 판이 마지막으로 보인 커밋 순번
    first_frame: object     # 처음 보인 커밋 프레임 index(본 DB 면 None)
    in_final: bool          # 마지막 시점에도 이 판이 남아 있는가


def table_versions(db_path, wal_path, table: str, key_col: str) -> tuple[list, WalInfo]:
    """테이블 행의 판을 시점별로 모은다. 같은 키의 내용이 바뀌면 새 판으로 센다."""
    wal = read_wal(wal_path) if wal_path and Path(wal_path).exists() else WalInfo("")
    images = list(iter_images(db_path, wal)) if wal.path else \
        [(0, None, Path(db_path).read_bytes())]
    versions: dict[tuple, RowVersion] = {}
    last_seq = images[-1][0] if images else 0
    for seq, fidx, img in images:
        cols, rows = query_image(img, f'SELECT * FROM "{table}"')
        if not cols or key_col not in cols:
            continue
        ki = cols.index(key_col)
        for r in rows:
            rowd = dict(zip(cols, r))
            sig = (r[ki], tuple(_hashable(v) for v in r))
            v = versions.get(sig)
            if v is None:
                versions[sig] = RowVersion(r[ki], rowd, seq, seq, fidx, seq == last_seq)
            else:
                v.last_seq = seq
                v.in_final = seq == last_seq
    out = sorted(versions.values(), key=lambda v: (str(v.key), v.first_seq))
    return out, wal


def _hashable(v):
    return v.hex() if isinstance(v, (bytes, bytearray)) else v
