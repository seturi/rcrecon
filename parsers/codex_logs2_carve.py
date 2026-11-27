"""logs_2.sqlite 삭제 행 카빙(10 문서 2판 12.5.3절, 변경 목록 N22).

DB 파일 본체와 -wal 의 바이트에서 본문 문자열을 직접 찾는다. 행 값은 ts, ts_nanos, level, target,
feedback_log_body 순서로 이어 붙어 있으므로, 본문 바로 앞의 target·level 문자열 바로 앞에서
ts(4바이트 빅 엔디언 Unix 초)와 ts_nanos(4·3·2·1바이트 순서로 시도)를 읽고, ts 가 사건 구간 안인지로
검증한다. 본문 뒤 320바이트 안에 있는 process_uuid(`pid:<n>:<uuid>`)가 있으면 함께 읽는다.

찾는 본문(변경 목록 N15·N16·N18):
  app-server request: turn/start|turn/steer|initialize|thread/resume connection_id=ConnectionId(N) request_id=…
  forwarding remote control connection closed transport event connection_id=ConnectionId(N)

표준 라이브러리만 쓴다. 계정 ID 등 식별자는 읽지 않는다.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

REQ_METHODS = ("turn/start", "turn/steer", "initialize", "thread/resume")

RE_REQ = re.compile(
    rb"app-server request: (?P<m>turn/start|turn/steer|initialize|thread/resume) "
    rb"connection_id=ConnectionId\((?P<c>\d+)\) "
    rb"request_id=(?:Integer\((?P<i>\d+)\)|String\(\"(?P<s>[^\"\x00-\x1f]{0,200})\"\))")
RE_CLOSED = re.compile(
    rb"forwarding remote control connection closed transport event connection_id=ConnectionId\((?P<c>\d+)\)")
RE_LEVEL_TARGET = re.compile(rb"(?:TRACE|DEBUG|INFO|WARN|ERROR)[A-Za-z_][A-Za-z0-9_:]{0,80}$")
RE_PROC = re.compile(rb"pid:\d+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

WAL_HDR = 32
FRAME_HDR = 24


@dataclass
class Carved:
    kind: str                 # "request" | "closed"
    method: str | None
    connection_id: int
    request_kind: str | None  # "int" | "str"
    request_id: object        # int 또는 str
    ts: int
    ts_nanos: int
    ts_nanos_len: int
    process_uuid: str | None
    file: str                 # "logs_2.sqlite" | "logs_2.sqlite-wal"
    offset: int               # 파일 안 바이트 위치(본문 시작)
    page: int                 # DB 페이지 번호(-wal 은 프레임이 덮는 페이지)
    page_offset: int
    frame: int | None = None
    copies: list = field(default_factory=list)   # 같은 행이 다른 위치에도 있을 때 그 위치


def _page_size(data: bytes) -> int:
    if len(data) >= 18 and data[:16] == b"SQLite format 3\x00":
        ps = struct.unpack(">H", data[16:18])[0]
        return 65536 if ps == 1 else ps
    return 4096


def _read_ts(b: bytes, lvl_start: int, lo: int, hi: int):
    """level 문자열 시작 위치 앞에서 (ts, ts_nanos, ts_nanos 길이)를 읽는다. 구간 검증에 실패하면 None."""
    for k in (4, 3, 2, 1):
        if lvl_start - k - 4 < 0:
            continue
        ts = int.from_bytes(b[lvl_start - k - 4: lvl_start - k], "big")
        ns = int.from_bytes(b[lvl_start - k: lvl_start], "big")
        if lo <= ts <= hi and 0 <= ns < 1_000_000_000:
            return ts, ns, k
    return None


def carve_bytes(data: bytes, name: str, lo: int, hi: int, is_wal: bool, page_size: int | None = None) -> list:
    """data 안의 해당 본문을 모두 찾아 Carved 목록으로 낸다(구간 검증을 통과한 것만)."""
    out = []
    if page_size is None:
        page_size = 4096
    for rx, kind in ((RE_REQ, "request"), (RE_CLOSED, "closed")):
        for m in rx.finditer(data):
            s = m.start()
            lt = RE_LEVEL_TARGET.search(data[max(0, s - 110): s])
            if not lt:
                continue
            lvl_start = max(0, s - 110) + lt.start()
            r = _read_ts(data, lvl_start, lo, hi)
            if not r:
                continue
            ts, ns, k = r
            pm = RE_PROC.search(data[m.end(): m.end() + 320])
            pu = pm.group(0).decode("ascii") if pm else None
            if is_wal:
                fsz = page_size + FRAME_HDR
                idx = max(0, (s - WAL_HDR) // fsz)
                fo = WAL_HDR + idx * fsz
                pgno = struct.unpack(">I", data[fo: fo + 4])[0] if fo + 4 <= len(data) else 0
                page, poff, frame = pgno, s - fo - FRAME_HDR, idx
            else:
                page, poff, frame = s // page_size + 1, s % page_size, None
            if kind == "request":
                if m["i"] is not None:
                    rk, rv = "int", int(m["i"])
                else:
                    rk, rv = "str", m["s"].decode("utf-8", "replace")
                out.append(Carved("request", m["m"].decode(), int(m["c"]), rk, rv, ts, ns, k, pu,
                                  name, s, page, poff, frame))
            else:
                out.append(Carved("closed", None, int(m["c"]), None, None, ts, ns, k, pu,
                                  name, s, page, poff, frame))
    return out


def carve_logs2(db_path, wal_path, lo: int, hi: int) -> list:
    """DB 본체와 -wal 을 카빙해 같은 행(같은 시각·연결·요청)은 하나로 합친다. 먼저 찾은 위치가 대표이다."""
    res = []
    try:
        data = db_path.read_bytes()
    except OSError:
        data = b""
    ps = _page_size(data) if data else 4096
    if data:
        res += carve_bytes(data, db_path.name, lo, hi, False, ps)
    try:
        wal = wal_path.read_bytes()
    except OSError:
        wal = b""
    if wal:
        res += carve_bytes(wal, wal_path.name, lo, hi, True, ps)
    merged = {}
    for c in res:
        k = (c.kind, c.method, c.connection_id, c.request_kind, c.request_id, c.ts, c.ts_nanos)
        if k in merged:
            if c.process_uuid and not merged[k].process_uuid:
                merged[k].process_uuid = c.process_uuid
            merged[k].copies.append({"file": c.file, "offset": c.offset, "page": c.page})
        else:
            merged[k] = c
    return list(merged.values())
