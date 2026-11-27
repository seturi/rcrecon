"""Android Claude 앱 L2: Sentry breadcrumbs 큐 파일과 DataStore recent_sessions(09 2판 10.5, 10.8절).

원본: L2 수집본 폴더의 com.anthropic.claude.tar
  1) com.anthropic.claude/cache/sentry/<해시>/.scope-cache/breadcrumbs.json
     Tape 형식 큐 파일: 머리 32바이트(표지 4, 파일 길이 8, 항목 수 4, 첫 항목 위치 8, 마지막 항목 위치 8),
     항목마다 4바이트 길이 + JSON, 순환, 0 채움. 머리 해석이 맞지 않으면 항목 시작 패턴 탐색으로 대체한다.
  2) com.anthropic.claude/files/datastores/*_recent_sessions.preferences_pb 등(Jetpack DataStore Preferences)

사건
  send_succeeded(message_uuid)                 -> remote_send_recorded kind=send_succeeded, keys.uuid
  ttft / first_text(user_message_uuid)         -> remote_send_recorded kind=ttft|first_text, keys.uuid, candidate=True
  message_sent                                 -> remote_send_recorded kind=message_sent (키 없음, 귀속 근거 아님)
  ui.click                                     -> other raw_kind=sentry_ui_click
  큐 파일마다                                    -> source_coverage kind=sentry_breadcrumbs(start, end, items, capacity)
  summaries 항목마다                             -> other raw_kind=recent_session_summary (계정 단위, keys 없음)

Sentry session_id(sha256_…)는 cse 키로 쓰지 않고 attrs.session_hash 로만 싣는다.
계정·조직 UUID(tar 경로의 acc_…_org_…)는 사건에 넣지 않는다.
"""
from __future__ import annotations

import json
import re
import struct
import tarfile
from datetime import datetime, timezone

from parsers.base import Parser, register

TAR_NAME_HINT = ".tar"
PKG = "com.anthropic.claude"
BREADCRUMBS_RE = re.compile(r"(?:^|/)cache/sentry/([0-9a-f]+)/\.scope-cache/breadcrumbs\.json$")
DATASTORE_RE = re.compile(r"(?:^|/)files/datastores?/([^/]+\.preferences_pb)$")
RECENT_SUFFIX = "_recent_sessions.preferences_pb"
MISC_PREFS = ("widget_action_usage.preferences_pb", "app_stats.preferences_pb")
QUEUE_CAPACITY = 100          # 09 10.5.2절: 항목 최대 100건
HEADER_LEN = 32
TAPE_MAGIC = 0x80000001
MAX_ITEM = 1 << 20

MSG_SEND_OK = "mobile_code_message_send_succeeded"
MSG_SENT = "mobile_code_message_sent"
MSG_TTFT = "claudeai.code.session.ttft"
MSG_FIRST = "claudeai.code.session.first_text"


def _strip(sid: str) -> str:
    for p in ("cse_", "session_"):
        if sid.startswith(p):
            return sid[len(p):]
    return sid


def _head(s, n=80):
    return None if s is None else str(s)[:n]


# ---------------------------------------------------------------- Tape 큐 파일

def _json_item(b: bytes):
    try:
        j = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return j if isinstance(j, dict) else None


def tape_header(raw: bytes):
    """(표지, 파일 길이, 항목 수, 첫 위치, 마지막 위치) 또는 None."""
    if len(raw) < HEADER_LEN:
        return None
    magic, flen, count, first, last = struct.unpack(">IQIQQ", raw[:HEADER_LEN])
    if magic != TAPE_MAGIC or flen < HEADER_LEN or flen > len(raw) or count > 100000:
        return None
    if count and not (HEADER_LEN <= first < flen and HEADER_LEN <= last < flen):
        return None
    return magic, flen, count, first, last


def _ring_read(raw: bytes, flen: int, pos: int, n: int) -> bytes:
    """pos 에서 n 바이트를 읽는다(파일 끝을 넘으면 머리 뒤로 돌아간다)."""
    out = bytearray()
    while n > 0:
        if pos >= flen:
            pos = HEADER_LEN + pos - flen
        take = min(n, flen - pos)
        out += raw[pos:pos + take]
        pos += take
        n -= take
    return bytes(out)


def tape_items_header(raw: bytes):
    """머리 기준 해석. 실패하면 None."""
    h = tape_header(raw)
    if h is None:
        return None
    _, flen, count, first, _last = h
    items, pos = [], first
    for _ in range(count):
        ln = int.from_bytes(_ring_read(raw, flen, pos, 4), "big")
        if ln <= 0 or ln > MAX_ITEM or ln > flen:
            return None
        j = _json_item(_ring_read(raw, flen, pos + 4, ln))
        if j is None:
            return None
        items.append(j)
        pos += 4 + ln
        if pos >= flen:
            pos = HEADER_LEN + pos - flen
    return items


def tape_items_scan(raw: bytes):
    """대체 경로: '길이 4바이트 + {' 패턴으로 항목을 찾는다(순환 경계를 넘는 항목은 놓칠 수 있다)."""
    items, i, n = [], HEADER_LEN, len(raw)
    while i < n - 4:
        if raw[i + 4:i + 5] == b"{":
            ln = int.from_bytes(raw[i:i + 4], "big")
            if 2 <= ln <= MAX_ITEM and i + 4 + ln <= n:
                j = _json_item(raw[i + 4:i + 4 + ln])
                if j is not None:
                    items.append(j)
                    i += 4 + ln
                    continue
        i += 1
    items.sort(key=lambda x: str(x.get("timestamp", "")))
    return items


# ---------------------------------------------------------------- protobuf 리더

def _varint(b: bytes, i: int):
    r = s = 0
    while True:
        if i >= len(b):
            raise ValueError("varint 끝")
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        if not c & 0x80:
            return r, i
        s += 7
        if s > 70:
            raise ValueError("varint 너무 김")


def pb_fields(b: bytes):
    """(필드 번호, 와이어 형식, 값) 목록. 길이 구분 값은 bytes."""
    i, out = 0, []
    while i < len(b):
        tag, i = _varint(b, i)
        fno, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 1:
            v, i = b[i:i + 8], i + 8
        elif wt == 2:
            ln, i = _varint(b, i)
            v, i = b[i:i + ln], i + ln
        elif wt == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError(f"지원하지 않는 와이어 형식 {wt}")
        out.append((fno, wt, v))
    return out


def _signed(v: int, bits: int) -> int:
    return v - (1 << bits) if v >= 1 << (bits - 1) else v


def pb_value(b: bytes):
    """Preferences.Value: boolean=1, float=2, integer=3, long=4, string=5, string_set=6, double=7(09 10.8.1절)."""
    for fno, wt, v in pb_fields(b):
        if fno == 1:
            return bool(v)
        if fno == 2:
            return struct.unpack("<f", v)[0]
        if fno == 3:
            return _signed(v, 32)
        if fno == 4:
            return _signed(v, 64)
        if fno == 5:
            return v.decode("utf-8", "replace")
        if fno == 6:
            return [x.decode("utf-8", "replace") for f, _w, x in pb_fields(v) if f == 1]
        if fno == 7:
            return struct.unpack("<d", v)[0]
    return None


def pb_preferences(raw: bytes) -> dict:
    """PreferenceMap(필드 1 반복 항목: 키 문자열 필드 1, 값 필드 2)을 사전으로 읽는다."""
    out = {}
    for fno, _wt, ent in pb_fields(raw):
        if fno != 1:
            continue
        key = val = None
        for f, _w, v in pb_fields(ent):
            if f == 1:
                key = v.decode("utf-8", "replace")
            elif f == 2:
                val = pb_value(v)
        if key is not None:
            out[key] = val
    return out


# ---------------------------------------------------------------- 파서

@register
class AndroidClaudeSentry(Parser):
    name = "android_claude_sentry"
    product = "claude"
    device = "A"
    source_keys = ("and_l2",)
    supported_versions = "Claude Android 1.261023.20 ~ 1.261027.19(관찰 기준, 09 K-9: 표본 2건)"

    def parse(self, ctx):
        if ctx.source.tar_file:
            self.warn(f"{ctx.source.tag}: tar 파일 하나만 받아 manifest 가 없음(해시 대조 건너뜀)")
        tars = [rel for rel, _ in ctx.source.files() if rel.lower().endswith(TAR_NAME_HINT)]
        if not tars:
            self.warn(f"{ctx.source.tag}: tar 파일이 manifest 에 없음")
            return
        for rel in tars:
            yield from self._parse_tar(ctx, rel)

    def _parse_tar(self, ctx, rel):
        tpath = ctx.source.file_path(rel)
        crumbs, prefs = [], []
        with tarfile.open(tpath) as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                mb = BREADCRUMBS_RE.search(m.name)
                mp = DATASTORE_RE.search(m.name)
                if not (mb or mp):
                    continue
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                if mb:
                    crumbs.append((mb.group(1), m.mtime, fh.read()))
                elif mp.group(1).endswith(RECENT_SUFFIX) or mp.group(1) in MISC_PREFS:
                    prefs.append((mp.group(1), m.mtime, fh.read()))
        self.stats.files += 1
        if not crumbs:
            self.warn(f"{rel}: Sentry breadcrumbs.json 없음")
        for h, mtime, raw in crumbs:
            yield from self._breadcrumbs(ctx, rel, h, raw)
        for fname, mtime, raw in prefs:
            yield from self._datastore(ctx, rel, fname, mtime, raw)

    # ---- Sentry
    def _ts(self, ctx, raw):
        try:
            return ctx.norm.normalize(raw, "A", self.name)
        except ValueError as e:
            self.warn(f"Sentry 시각 해석 실패 {raw!r}: {e}")
            return "", 0.0

    def _breadcrumbs(self, ctx, rel, h, raw):
        items = tape_items_header(raw)
        mode = "header"
        if items is None:
            items = tape_items_scan(raw)
            mode = "scan"
            self.warn(f"{rel}: breadcrumbs 머리 해석 실패, 항목 시작 패턴 탐색으로 대체")
        base = f"tar:sentry/{h[:8]}/breadcrumbs.json"
        stamps = []
        for n, it in enumerate(items):
            self.stats.read += 1
            ts_raw = it.get("timestamp") or ""
            ts_utc, err = self._ts(ctx, ts_raw) if ts_raw else ("", 0.0)
            if ts_raw:
                stamps.append((ts_raw, ts_utc, err))
            loc = f"{base}#item={n}"
            data = it.get("data") if isinstance(it.get("data"), dict) else {}
            cat, msg = it.get("category"), it.get("message") or ""
            common = dict(ts_raw=ts_raw, ts_utc=ts_utc, ts_err_ms=err, ts_basis="record")
            if cat == "Analytics Event":
                ev = self._analytics(ctx, rel, loc, msg, data, mode, common)
                if ev is not None:
                    yield ev
            elif cat == "ui.click":
                view = data.get("view.tag")
                if view is None and isinstance(data.get("view"), dict):
                    view = data["view"].get("tag")
                yield self.event(ctx, rel, loc, "other", **common,
                                 attrs={"raw_kind": "sentry_ui_click", "view_tag": view, "parse_mode": mode,
                                        "l2_index": ctx.source.index})
        if stamps:
            stamps = [x for x in stamps if x[1]] or stamps
            first, last = min(stamps, key=lambda x: x[1]), max(stamps, key=lambda x: x[1])
            yield self.event(ctx, rel, base, "source_coverage", ts_raw=first[0], ts_utc=first[1],
                             ts_err_ms=max(first[2], last[2]), ts_basis="record",
                             attrs={"kind": "sentry_breadcrumbs", "start": first[1], "end": last[1],
                                    "items": len(items), "capacity": QUEUE_CAPACITY,
                                    "parse_mode": mode, "l2_index": ctx.source.index})
        else:
            self.warn(f"{rel}: breadcrumbs 에 시각이 있는 항목이 없어 source_coverage 를 만들 수 없음")

    def _analytics(self, ctx, rel, loc, msg, data, mode, common):
        name = msg.replace("📊", "").strip()
        attrs = {"parse_mode": mode, "l2_index": ctx.source.index}
        if data.get("session_id"):
            attrs["session_hash"] = str(data["session_id"])
        keys = {}
        if name == MSG_SEND_OK:
            attrs["kind"] = "send_succeeded"
            u = data.get("message_uuid")
            if u:
                keys["uuid"] = str(u)
        elif name in (MSG_TTFT, MSG_FIRST):
            attrs["kind"] = "ttft" if name == MSG_TTFT else "first_text"
            attrs["candidate"] = True
            u = data.get("user_message_uuid")
            if u:
                keys["uuid"] = str(u)
            for k in ("session_type", "surface", "ttft_ms"):
                if k in data:
                    attrs[k] = data[k]
        elif name == MSG_SENT:
            attrs["kind"] = "message_sent"
        else:
            return None
        cs = data.get("client_send_epoch_ms")
        if cs is not None:
            try:
                utc, _e = ctx.norm.normalize_epoch_ms(int(cs), "A")
                attrs["client_send_epoch_ms"] = str(cs)
                attrs["client_send_utc"] = utc
            except (ValueError, TypeError):
                self.warn(f"client_send_epoch_ms 해석 실패 {cs!r}")
        return self.event(ctx, rel, loc, "remote_send_recorded", **common, keys=keys, attrs=attrs)

    # ---- DataStore
    def _datastore(self, ctx, rel, fname, mtime, raw):
        self.stats.read += 1
        short = fname[fname.find("_recent_sessions"):] if fname.endswith(RECENT_SUFFIX) else fname
        loc = f"tar:datastores/{short.lstrip('_')}"
        try:
            pref = pb_preferences(raw)
        except (ValueError, struct.error) as e:
            self.warn(f"{rel}: {short} protobuf 해석 실패: {e}")
            self.stats.unknown += 1
            return
        mts = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        m_utc, m_err = self._ts(ctx, mts)
        mt = dict(ts_raw=mts, ts_utc=m_utc, ts_err_ms=m_err, ts_basis="fs_mtime_dir")
        if fname.endswith(RECENT_SUFFIX):
            summ = pref.get("summaries")
            try:
                arr = json.loads(summ) if isinstance(summ, str) else []
            except ValueError:
                self.warn(f"{rel}: summaries 가 JSON 이 아님")
                self.stats.unknown += 1
                arr = []
            for n, s in enumerate(arr if isinstance(arr, list) else []):
                if not isinstance(s, dict):
                    self.stats.unknown += 1
                    continue
                ms = s.get("updatedAtMillis")
                try:
                    ts_utc, err = ctx.norm.normalize_epoch_ms(int(ms), "A")
                except (ValueError, TypeError):
                    ts_utc, err = "", 0.0
                    self.warn(f"summaries[{n}] updatedAtMillis 해석 실패")
                yield self.event(ctx, rel, f"{loc}#summaries[{n}]", "other", ts_raw=str(ms or ""),
                                 ts_utc=ts_utc, ts_err_ms=err, ts_basis="db_field",
                                 attrs={"raw_kind": "recent_session_summary",
                                        "session_id": _strip(str(s.get("id") or "")),
                                        "title_head": _head(s.get("title")),
                                        "is_cowork": s.get("isCowork"), "account_scope": True,
                                        "l2_index": ctx.source.index})
            lk = pref.get("listed_kinds")
            yield self.event(ctx, rel, f"{loc}#listed_kinds", "other", **mt,
                             attrs={"raw_kind": "recent_sessions_listed_kinds",
                                    "listed_kinds": sorted(lk) if isinstance(lk, list) else lk,
                                    "pref_keys": sorted(pref), "account_scope": True,
                                    "l2_index": ctx.source.index})
        else:
            yield self.event(ctx, rel, loc, "other", **mt,
                             attrs={"raw_kind": "datastore_pref", "file": fname,
                                    "values": {k: v for k, v in pref.items()
                                               if isinstance(v, (bool, int, float))},
                                    "l2_index": ctx.source.index})
