"""ChatGPT 데스크톱 앱(Codex 번들) 렌더러 IndexedDB 파서(10 문서 7.6절, 규약 8절).

대상: pkg_OpenAI.Codex_*\\LocalCache\\Roaming\\Codex\\web\\Codex\\Default\\IndexedDB\\app_-_0.indexeddb.leveldb
  DB `codex-local-user-message-formats`, 저장소 `formats`, 키 (local, <client_id>), 값 "markdown"
  = PC 입력창에서 보낸 사용자 메시지의 client_id(양성 표지[추론]). 레코드에 시각이 없다.

LevelDB 읽기(표준 라이브러리만)
- *.log: 32 KiB 블록, 7바이트 헤더(crc, 길이, 종류 1~4) 의 레코드 조각을 이어 붙여 WriteBatch 로 푼다(무압축).
- *.ldb(.sst): 푸터(48 B)→인덱스 블록→데이터 블록. 블록 압축 종류 1 이면 snappy 이며 해제를 직접 구현했다.
- 같은 키는 순서 번호(seq)가 큰 쪽이 이긴다. 삭제 표지(종류 0)는 키를 지운다. CRC 는 검사하지 않는다.
IndexedDB 키는 Chromium 형식(접두사 + 타입 바이트 키)이다. 완전히 풀리지 않으면(DB 이름·저장소 메타 레코드를 못 찾으면)
키 바이트에서 UTF-16BE UUID 패턴으로 찾는 대체 경로(decode_mode=byte_scan)로 낸다.
계정·사용자 ID 는 싣지 않는다. client_id 는 앞 8자와 SHA-256 만 싣는다.

사건
- other(raw_kind indexeddb_store_present): store_present(bool), record_count, db_name, store_name, decode_mode
- local_input_marker: client_id(앞 8자), client_id_sha256, value, decode_mode
"""
from __future__ import annotations

import hashlib
import re
import struct
from typing import Iterator

from core.event import Event
from core.leveldb import (LDB_MAGIC, _block_entries, _read_block, _write_batch, read_log,  # noqa: F401
                          read_table, snappy_decompress, varint)
from parsers.base import Context, Parser, register

DB_NAME = "codex-local-user-message-formats"
STORE_NAME = "formats"
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# 바이트 대체 경로: 배열(04) 2개 중 첫째 문자열 "local"(01 05 UTF-16BE), 둘째 36자 문자열
_SCAN_RE = re.compile(rb"\x01\x05\x00l\x00o\x00c\x00a\x00l\x01\x24((?:\x00[0-9a-fA-F-]){36})")
DIR_RE = re.compile(r"^pkg_OpenAI\.Codex_[^\\]+\\LocalCache\\Roaming\\Codex\\web\\Codex\\Default\\IndexedDB\\"
                    r"app_-_0\.indexeddb\.leveldb\\([^\\]+)$", re.I)


# ---------------------------------------------------------------------------
# IndexedDB(Chromium) 키·값
# ---------------------------------------------------------------------------
def split_prefix(k: bytes):
    """(db_id, store_id, index_id, 나머지) 또는 None."""
    if not k:
        return None
    b = k[0]
    dl, sl, il = ((b >> 5) & 7) + 1, ((b >> 2) & 7) + 1, (b & 3) + 1
    n = 1 + dl + sl + il
    if len(k) < n:
        return None
    f = lambda a, c: int.from_bytes(k[a:c], "little")
    return f(1, 1 + dl), f(1 + dl, 1 + dl + sl), f(1 + dl + sl, n), k[n:]


def _u16(b: bytes) -> str:
    return b.decode("utf-16-be", "replace")


def idb_key(b: bytes, i: int = 0):
    """IDB 키 하나를 푼다 → (값, 다음 위치). 문자열 str, 숫자·날짜 float, 배열 list, null None, 이진 bytes."""
    t = b[i]
    i += 1
    if t == 1:
        n, i = varint(b, i)
        return _u16(b[i:i + 2 * n]), i + 2 * n
    if t in (2, 3):
        return struct.unpack(">d", b[i:i + 8])[0], i + 8
    if t == 4:
        n, i = varint(b, i)
        out = []
        for _ in range(n):
            v, i = idb_key(b, i)
            out.append(v)
        return out, i
    if t == 6:
        n, i = varint(b, i)
        return bytes(b[i:i + n]), i + n
    if t in (0, 5):
        return None, i
    raise ValueError(f"알 수 없는 IDB 키 타입 {t}")


def v8_string(v: bytes):
    """IDB 값에서 V8 직렬화 문자열 하나를 찾는다(없으면 None). 값 앞의 버전 varint 는 건너뛴다."""
    j = v.find(b"\xff")
    while j != -1 and j + 2 < len(v):
        tag = v[j + 2]
        try:
            if tag == 0x22:            # 한 바이트 문자열
                n, k = varint(v, j + 3)
                return v[k:k + n].decode("latin-1")
            if tag == 0x63:            # UTF-16LE 문자열
                n, k = varint(v, j + 3)
                return v[k:k + n].decode("utf-16-le", "replace")
        except ValueError:
            return None
        j = v.find(b"\xff", j + 1)
    return None


@register
class CodexIndexedDB(Parser):
    name = "codex_indexeddb"
    product = "codex"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "ChatGPT 데스크톱 앱(Codex 번들) 26.1106 대(Electron/Chromium IndexedDB, LevelDB .log·.ldb)"

    def parse(self, ctx: Context) -> Iterator[Event]:
        files = self._find(ctx)
        if not files:
            self.warn("IndexedDB app_-_0.indexeddb.leveldb 폴더가 없음")
            return
        recs: dict[bytes, tuple[int, bytes | None]] = {}
        raw_blobs: list[bytes] = []
        rel0 = files[0][0]
        for rel, name in files:
            p = ctx.source.file_path(rel)
            if not p.exists():
                self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                continue
            self.stats.files += 1
            data = p.read_bytes()
            raw_blobs.append(data)
            try:
                if name.endswith(".log"):
                    it = read_log(data)
                else:
                    it = read_table(data)
                for k, v, seq in it:
                    self.stats.read += 1
                    cur = recs.get(k)
                    if cur is None or seq >= cur[0]:
                        recs[k] = (seq, v)
            except (ValueError, IndexError, struct.error) as e:
                self.warn(f"{rel}: LevelDB 해석 실패({e})")
                self.stats.unknown += 1
        live = {k: v for k, (s, v) in recs.items() if v is not None}
        rel = rel0
        db_id = store_id = None
        for k, v in live.items():
            sp = split_prefix(k)
            if not sp:
                continue
            d, s, ix, rest = sp
            if (d, s, ix) == (0, 0, 0) and rest[:1] == b"\xc9":      # 데이터베이스 이름 키(origin, name)
                try:
                    n1, i = varint(rest, 1)
                    i += 2 * n1
                    n2, i = varint(rest, i)
                    if _u16(rest[i:i + 2 * n2]) == DB_NAME:
                        db_id, _ = varint(v, 0)
                except (ValueError, IndexError):
                    continue
        if db_id is not None:
            for k, v in live.items():
                sp = split_prefix(k)
                if sp and sp[0] == db_id and sp[1] == 0 and sp[2] == 0 and sp[3][:1] == b"\x32":
                    try:
                        sid, i = varint(sp[3], 1)
                    except ValueError:
                        continue
                    if sp[3][i:i + 1] == b"\x00" and _u16(v) == STORE_NAME:
                        store_id = sid
        found: list[tuple[str, str | None]] = []
        if db_id is not None and store_id is not None:
            mode = "idb_keys"
            for k, v in live.items():
                sp = split_prefix(k)
                if not sp or sp[0] != db_id or sp[1] != store_id or sp[2] != 1:
                    continue
                try:
                    key, _ = idb_key(sp[3])
                except (ValueError, IndexError, struct.error):
                    self.stats.unknown += 1
                    continue
                if (isinstance(key, list) and len(key) == 2 and key[0] == "local"
                        and isinstance(key[1], str) and UUID_RE.fullmatch(key[1])):
                    found.append((key[1], v8_string(v)))
                else:
                    self.stats.unknown += 1
            present = True
        else:
            # 대체 경로: 키 바이트에서 UTF-16BE UUID 를 찾는다(압축 해제된 .ldb 블록은 이미 풀려 있다)
            mode = "byte_scan"
            seen = set()
            for k in live:
                for m in _SCAN_RE.finditer(k):
                    u = m.group(1)[1::2].decode("ascii")
                    if u not in seen:
                        seen.add(u)
                        found.append((u, None))
            present = bool(found)
        found.sort()
        yield self.event(ctx, rel, "leveldb", "other", keys={}, attrs={
            "raw_kind": "indexeddb_store_present", "store_present": present, "record_count": len(found),
            "db_name": DB_NAME, "store_name": STORE_NAME, "decode_mode": mode,
            "db_found": db_id is not None, "leveldb_records": len(live)})
        for cid, val in found:
            yield self.event(ctx, rel, f"leveldb:{DB_NAME}/{STORE_NAME}", "local_input_marker", keys={}, attrs={
                "client_id": cid[:8], "client_id_sha256": hashlib.sha256(cid.encode("ascii")).hexdigest(),
                "value": val, "decode_mode": mode})

    def _find(self, ctx: Context) -> list[tuple[str, str]]:
        out = []
        for rel, _row in ctx.source.files():
            m = DIR_RE.match(rel.replace("/", "\\"))
            if m and (m.group(1).endswith((".log", ".ldb", ".sst"))):
                out.append((rel.replace("/", "\\"), m.group(1)))
        if not out:   # manifest 가 없으면 폴더를 직접 훑는다
            for base in ctx.source.path.glob("pkg_OpenAI.Codex_*"):
                d = base / "LocalCache" / "Roaming" / "Codex" / "web" / "Codex" / "Default" / "IndexedDB" / "app_-_0.indexeddb.leveldb"
                if d.is_dir():
                    for p in d.iterdir():
                        if p.suffix in (".log", ".ldb", ".sst"):
                            out.append((self.rel_of(ctx, p), p.name))
        return sorted(out, key=lambda t: (t[1].split(".")[-1] != "ldb", t[1]))
