"""Claude Desktop(Code 탭) Chromium 웹 저장소 파서(09-1 9장).

대상(수집본 안, 폴더 이름의 claude_ 는 Store 판 anthropicpbc.claude_<해시> 와 홈페이지 설치본 claude_<해시> 를 모두 잡는다)
  IndexedDB     localappdata_claude-data\\<패키지>\\IndexedDB\\https_claude.ai_0.indexeddb.{leveldb,blob}\\
  Local Storage localappdata_claude-data\\<패키지>\\Local Storage\\leveldb\\

claude_idb_sessions  (9.1절)
  값은 `ff 11 02` + raw snappy 압축된 V8 직렬화이다(큰 값은 blob 파일, 작은 값은 LevelDB 레코드).
  react-query 캐시의 질의 키 `sessions_api_list_sessions` 아래 세션 행을 사건으로 낸다.
  같은 세션이 여러 판(blob 여러 개, LevelDB 여러 레코드)에 있으면 캐시 시각(dehydratedAt)이 가장 늦은 판을 쓰고
  판 정보(파일 이름)를 attrs 에 남긴다. 계정·조직 ID, 세션 제목은 싣지 않는다.
  - remote_session_listed: keys.cse(=`session_` 접두 뗀 ID). attrs 는 session_id, origin, tags, created_at, updated_at,
    environment_id, connection_status, worker_status, session_status, statuses, cache_ms, data_updated_at, version_file,
    version_count, versions, in_latest_snapshot
  - other(raw_kind sessions_list_snapshot): 질의 종류(statuses)별 최신 판의 행 수(빈 목록도 남긴다)
  V8 에서 모르는 태그를 만나면 그 레코드는 통째로 포기하고 경고를 남긴다.

claude_localstorage_drafts  (9.2절)
  `composer-draft:epitaxy-draft`, `composer-draft:epitaxy-local_<앱 세션 ID>` 키의 Live·Deleted 레코드.
  - local_input_draft: keys.local(세션 키일 때), attrs.draft_key, record_state(live/deleted), leveldb_seq, text_head(120자),
    text_sha256, text_len, textChangedAt(epoch ms, 있으면 ts). 값 안의 owner(계정 값)는 싣지 않는다.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from typing import Iterator

from core.leveldb import read_log, read_table, varint
from core.v8serial import UNDEFINED, V8Unsupported, deserialize, strip_blink_header, unwrap_idb_value
from parsers.base import Context, Parser, register
from parsers.codex_indexeddb import split_prefix

DATA = (r"^(?:localappdata_claude-data\\[^\\]*claude_[^\\]+"
        r"|pkg_[^\\]*Claude_[^\\]+\\LocalCache\\Roaming\\Claude)\\")
IDB_RE = re.compile(DATA + r"IndexedDB\\https_claude\.ai_0\.indexeddb\.(?P<kind>leveldb|blob)\\(?P<rest>.+)$", re.I)
LS_RE = re.compile(DATA + r"Local Storage\\leveldb\\(?P<name>[^\\]+)$", re.I)
QUERY_KEY = "sessions_api_list_sessions"
SESSION_FIELDS = ("origin", "tags", "created_at", "updated_at", "environment_id",
                  "connection_status", "worker_status", "session_status")
RE_PREFIX = re.compile(r"^(?:cse_|session_)")
DRAFT_PREFIX = "composer-draft:"
HEAD_N = 120


def _find_files(ctx: Context, rx: re.Pattern) -> list[tuple[str, re.Match]]:
    out = []
    for rel, _row in ctx.source.files():
        r = rel.replace("/", "\\")
        m = rx.match(r)
        if m:
            out.append((r, m))
    if not out:     # manifest 가 없으면 폴더를 직접 훑는다
        root = ctx.source.path
        for p in root.rglob("*"):
            if p.is_file():
                r = str(p.relative_to(root)).replace("/", "\\")
                m = rx.match(r)
                if m:
                    out.append((r, m))
    return sorted(out, key=lambda t: t[0])


def _read_leveldb_file(p, name: str):
    data = p.read_bytes()
    return read_log(data) if name.lower().endswith(".log") else read_table(data)


@register
class ClaudeIdbSessions(Parser):
    name = "claude_idb_sessions"
    product = "claude"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "Claude Desktop 1.x(Code 탭, claude.ai 렌더러 IndexedDB react-query 캐시, V8 직렬화 판 15·16)"

    @staticmethod
    def _queries(v8: bytes):
        """[(statuses, cache_ms, data_updated_at, rows)]. 깨지면 V8Unsupported."""
        root = deserialize(strip_blink_header(v8))
        if not isinstance(root, dict):
            raise V8Unsupported("루트가 객체가 아님")
        qs = (root.get("clientState") or {}).get("queries")
        if not isinstance(qs, list):
            raise V8Unsupported("clientState.queries 없음")
        out = []
        for q in qs:
            if not isinstance(q, dict):
                continue
            qk = q.get("queryKey")
            if not (isinstance(qk, list) and qk and qk[0] == QUERY_KEY):
                continue
            statuses = ""
            for part in qk[1:]:
                if isinstance(part, dict) and isinstance(part.get("statuses"), list):
                    statuses = ",".join(str(x) for x in part["statuses"])
            st = q.get("state") if isinstance(q.get("state"), dict) else {}
            cache = q.get("dehydratedAt")
            if not isinstance(cache, float):
                cache = root.get("timestamp") if isinstance(root.get("timestamp"), float) else st.get("dataUpdatedAt")
            dup = st.get("dataUpdatedAt")
            rows = []
            data = st.get("data")
            pages = data.get("pages") if isinstance(data, dict) else None
            for pg in (pages or []):
                items = pg.get("data") if isinstance(pg, dict) else None
                for r in (items or []):
                    if isinstance(r, dict) and isinstance(r.get("id"), str):
                        rows.append(r)
            out.append((statuses, cache if isinstance(cache, (int, float)) else None,
                        dup if isinstance(dup, (int, float)) else None, rows))
        return out

    @staticmethod
    def _decode_value(raw: bytes):
        """IDB 값(LevelDB 레코드 값 또는 blob 파일 내용) → V8 바이트 또는 None(blob 참조라서 건너뜀)."""
        if raw[:2] != b"\xff\x11":      # LevelDB 값은 앞에 판 varint 가 있다
            _v, i = varint(raw, 0)
            raw = raw[i:]
        v8, state = unwrap_idb_value(raw)
        return v8 if state != "blob_ref" else None

    def parse(self, ctx: Context) -> Iterator:
        files = _find_files(ctx, IDB_RE)
        if not files:
            self.warn("IndexedDB https_claude.ai_0 폴더가 없음")
            return
        versions: list[dict] = []
        for rel, m in files:
            kind, rest = m.group("kind").lower(), m.group("rest")
            if kind == "leveldb" and not rest.lower().endswith((".log", ".ldb", ".sst")):
                continue
            p = ctx.source.file_path(rel)
            if not p.exists():
                self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                continue
            self.stats.files += 1
            if kind == "blob":
                cands = [(rest.replace("\\", "/"), 0, p.read_bytes())]
            else:
                cands = []
                try:
                    for k, v, seq in _read_leveldb_file(p, rest):
                        self.stats.read += 1
                        sp = split_prefix(k)
                        if v is None or not sp or sp[2] != 1 or len(v) < 8:
                            continue
                        cands.append((f"{rest}#seq={seq}", seq, v))
                except (ValueError, IndexError, struct.error) as e:
                    self.warn(f"{rel}: LevelDB 해석 실패({e})")
                    self.stats.unknown += 1
                    continue
            for ver, seq, raw in cands:
                try:
                    v8 = self._decode_value(raw)
                except (ValueError, IndexError, struct.error):
                    self.warn(f"{ver}: 값 래퍼 해석 실패, 레코드 포기")
                    self.stats.unknown += 1
                    continue
                if v8 is None or QUERY_KEY.encode() not in v8:
                    continue
                if kind == "blob":
                    self.stats.read += 1
                try:
                    qs = self._queries(v8)
                except (V8Unsupported, ValueError, IndexError, struct.error, RecursionError) as e:
                    self.warn(f"{ver}: V8 역직렬화 실패({e}), 레코드 포기")
                    self.stats.unknown += 1
                    continue
                for statuses, cache, dup, rows in qs:
                    versions.append({"file": ver, "rel": rel, "seq": seq, "statuses": statuses,
                                     "cache": cache, "dup": dup, "rows": rows})
        if not versions:
            self.warn("sessions_api_list_sessions 질의를 가진 판이 없음")
            return

        def vkey(v):
            return (v["cache"] or 0, v["dup"] or 0, v["seq"])

        latest: dict[str, dict] = {}      # 질의 종류(statuses)별 최신 판
        for v in versions:
            if v["statuses"] not in latest or vkey(v) > vkey(latest[v["statuses"]]):
                latest[v["statuses"]] = v
        for st in sorted(latest):
            v = latest[st]
            ts, err = self._ts(ctx, v["cache"])
            yield self.event(ctx, v["rel"], f"{v['file']}:snapshot", "other", ts_raw=str(int(v["cache"] or 0)),
                             ts_utc=ts, ts_err_ms=err, ts_basis="record", attrs={
                                 "raw_kind": "sessions_list_snapshot", "statuses": st, "row_count": len(v["rows"]),
                                 "cache_ms": int(v["cache"]) if v["cache"] else None, "version_file": v["file"],
                                 "version_count": sum(1 for x in versions if x["statuses"] == st)})
        best: dict[str, tuple[dict, dict]] = {}     # 세션별 최신 판
        seen_in: dict[str, list] = {}
        for v in versions:
            for r in v["rows"]:
                sid = r["id"]
                seen_in.setdefault(sid, []).append(v["file"])
                if sid not in best or vkey(v) > vkey(best[sid][0]):
                    best[sid] = (v, r)
        for sid in sorted(best, key=lambda s: (best[s][0]["file"], s)):
            v, r = best[sid]
            lat = latest[v["statuses"]]
            attrs: dict = {"session_id": sid}
            for f in SESSION_FIELDS:
                val = r.get(f, UNDEFINED)
                if val is UNDEFINED:
                    continue
                attrs[f] = list(val) if isinstance(val, list) else val
            attrs.update({
                "statuses": v["statuses"], "cache_ms": int(v["cache"]) if v["cache"] else None,
                "data_updated_at": int(v["dup"]) if v["dup"] else None, "version_file": v["file"],
                "version_count": len(seen_in[sid]), "versions": sorted(set(seen_in[sid])),
                "in_latest_snapshot": any(x.get("id") == sid for x in lat["rows"])})
            ts, err = self._ts(ctx, v["cache"])
            yield self.event(ctx, v["rel"], f"{v['file']}:{sid}", "remote_session_listed",
                             ts_raw=str(int(v["cache"] or 0)), ts_utc=ts, ts_err_ms=err, ts_basis="record",
                             keys={"cse": RE_PREFIX.sub("", sid)}, attrs=attrs)

    @staticmethod
    def _ts(ctx, ms):
        return ctx.norm.normalize_epoch_ms(ms, "W") if ms else ("", 0.0)


@register
class ClaudeLocalStorageDrafts(Parser):
    name = "claude_localstorage_drafts"
    product = "claude"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "Claude Desktop 1.x(Code 탭, Local Storage leveldb composer-draft:*)"

    def parse(self, ctx: Context) -> Iterator:
        files = _find_files(ctx, LS_RE)
        files = [(r, m) for r, m in files if m.group("name").lower().endswith((".log", ".ldb", ".sst"))]
        if not files:
            self.warn("Local Storage leveldb 폴더가 없음")
            return
        recs: dict[tuple[bytes, int], tuple[str, bytes | None]] = {}
        for rel, m in files:
            p = ctx.source.file_path(rel)
            if not p.exists():
                self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                continue
            self.stats.files += 1
            try:
                for k, v, seq in _read_leveldb_file(p, m.group("name")):
                    self.stats.read += 1
                    if b"composer-draft:" in k and (k, seq) not in recs:
                        recs[(k, seq)] = (rel, v)
            except (ValueError, IndexError, struct.error) as e:
                self.warn(f"{rel}: LevelDB 해석 실패({e})")
                self.stats.unknown += 1
        for (k, seq), (rel, v) in sorted(recs.items(), key=lambda t: (t[1][0], t[0][1], t[0][0])):
            name = self._key_name(k)
            if name is None or not name.startswith(DRAFT_PREFIX):
                self.stats.unknown += 1
                continue
            dk = name[len(DRAFT_PREFIX):]
            keys = {}
            mm = re.fullmatch(r"epitaxy-local_(.+)", dk)
            if mm:
                keys["local"] = mm.group(1)
            attrs: dict = {"raw_kind": "composer_draft", "draft_key": dk,
                           "draft_scope": "session" if mm else ("pre_session" if dk == "epitaxy-draft" else "other"),
                           "record_state": "live" if v is not None else "deleted", "leveldb_seq": seq}
            ts, ts_raw, err = "", "", 0.0
            if v is not None:
                try:
                    obj = json.loads(self._decode(v))
                    if not isinstance(obj, dict):
                        raise ValueError("JSON 객체가 아님")
                except (ValueError, UnicodeDecodeError) as e:
                    self.warn(f"{rel} seq={seq}: 값을 JSON 으로 풀지 못함({e})")
                    self.stats.unknown += 1
                    attrs["raw_kind"] = "composer_draft_unparsed"
                    yield self.event(ctx, rel, f"seq={seq}", "other", keys=keys, attrs=attrs)
                    continue
                text = obj.get("text") if isinstance(obj.get("text"), str) else ""
                attrs.update({"text_head": text[:HEAD_N],
                              "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                              "text_len": len(text)})
                for f in ("files", "snippets"):
                    if isinstance(obj.get(f), list):
                        attrs[f + "_count"] = len(obj[f])
                rc = obj.get("readyImageCount")
                if isinstance(rc, int) and not isinstance(rc, bool):
                    attrs["readyImageCount"] = rc
                tc = obj.get("textChangedAt")
                if isinstance(tc, (int, float)) and not isinstance(tc, bool) and tc > 0:
                    attrs["textChangedAt"] = int(tc)
                    ts_raw = str(int(tc))
                    ts, err = ctx.norm.normalize_epoch_ms(tc, "W")
            yield self.event(ctx, rel, f"seq={seq}", "local_input_draft", ts_raw=ts_raw, ts_utc=ts, ts_err_ms=err,
                             ts_basis="record" if ts else "", keys=keys, attrs=attrs)

    @staticmethod
    def _key_name(k: bytes) -> str | None:
        """Local Storage 키 `_<origin>\\x00<인코딩 1바이트><이름>` 에서 이름을 꺼낸다."""
        if not k.startswith(b"_"):
            return None
        i = k.find(b"\x00")
        if i < 0 or i + 1 >= len(k):
            return None
        enc, body = k[i + 1], k[i + 2:]
        try:
            return body.decode("latin-1") if enc == 1 else body.decode("utf-16-le")
        except UnicodeDecodeError:
            return None

    @staticmethod
    def _decode(v: bytes) -> str:
        if not v:
            raise ValueError("빈 값")
        return v[1:].decode("latin-1") if v[0] == 1 else v[1:].decode("utf-16-le")
