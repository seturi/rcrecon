"""Codex 호스트 상태 파서 두 개(규약 7.2절, 분석 문서 10 의 3·4·6·7장).

codex_state    dot_codex\\state_5.sqlite        remote_control_enrollments, threads
               dot_codex\\sqlite\\codex.db       local_app_server_feature_enablement
               dot_codex\\.codex-global-state.json(.bak)
               dot_codex\\config.toml           프로젝트 신뢰(tomllib)
               dot_codex\\session_index.jsonl
codex_logs_db  dot_codex\\logs_2.sqlite         client_name, exec_approval, resolve_elicitation,
                                                원격 연결 닫힘, 앱 서버 요청·연결 생성, 삭제 행 카빙, 범위

위치는 manifest.csv 로 찾는다. SQLite 는 -wal, -shm 과 함께 사본으로 열어 커밋된 최신 상태를 읽는다.
시각 형식(실측): enrollments.updated_at 은 초, threads 는 created_at(초)·created_at_ms(밀리초),
codex.db.updated_at 은 밀리초, logs_2 는 ts(초)+ts_nanos, session_index 는 ISO(Z).
모두 UTC 이므로 사건 파일의 timezones 는 필요 없다.

식별자: 계정 ID(remote_control_enrollments.account_id), installation_id, 사용자 ID 는
어떤 사건에도 넣지 않는다. logs_2 는 본문 전체를 넣지 않고 필요한 필드만 뽑는다.
"""
from __future__ import annotations

import json
import re
import sqlite3
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from parsers.base import Parser, Context, register, sqlite_copy
from parsers.codex_logs2_carve import carve_logs2

RE_STATE = re.compile(r"^dot_codex\\state_5\.sqlite$", re.I)
RE_CODEX_DB = re.compile(r"^dot_codex\\sqlite\\codex\.db$", re.I)
RE_GLOBAL = re.compile(r"^dot_codex\\\.codex-global-state\.json(?P<bak>\.bak)?$", re.I)
RE_CONFIG = re.compile(r"^dot_codex\\config\.toml$", re.I)
RE_INDEX = re.compile(r"^dot_codex\\session_index\.jsonl$", re.I)
RE_ALLOW = re.compile(r"^dot_codex\\(?P<kind>browser|computer-use)\\sessions\\(?P<tid>[^\\]+)\.toml$", re.I)
RE_LOGS = re.compile(r"^dot_codex\\logs_2\.sqlite$", re.I)

RE_CLIENT = re.compile(r'app_server\.client_name="(?P<name>[^"]*)"')
RE_CONN_ID = re.compile(r"app_server\.connection_id=(?P<id>\d+)")
RE_CLIENT_VER = re.compile(r'app_server\.client_version="(?P<v>[^"]*)"')
RE_OPERATION = re.compile(r'operation="(?P<op>exec_approval|resolve_elicitation)"')
RE_DECISION = re.compile(r"\bdecision: (?P<d>\w+)")
RE_TURN = re.compile(r'turn_id: Some\("(?P<t>[^"]+)"\)')
RE_EXEC_ID = re.compile(r'ExecApproval \{ id: "(?P<i>[^"]+)"')
RE_REQ_ID = re.compile(r'ResolveElicitation \{ request_id: \w+\("(?P<i>[^"]+)"\)')
RE_SUBMISSION = re.compile(r"\bsubmission_id=(?P<s>[0-9a-f-]+)")
RE_THREAD = re.compile(r"\bthread_id=(?P<t>[0-9a-f-]{36})")
RE_CLOSED = re.compile(r"forwarding remote control connection closed transport event connection_id=ConnectionId\((?P<id>\d+)\)")

RE_REQUEST = re.compile(
    r'app-server request: (?P<m>\S+) connection_id=ConnectionId\((?P<c>\d+)\) '
    r'request_id=(?:Integer\((?P<i>\d+)\)|String\("(?P<s>[^"]*)"\))')
REQ_METHODS = ("turn/start", "turn/steer", "initialize", "thread/resume")
ANDROID_CLIENT = "codex_chatgpt_android_remote"
NOTE_CONN = ("연결 번호(connection_id)는 프로세스마다 다시 매겨지므로 (process_uuid, connection_id) 쌍으로만 "
             "해석한다. 다른 프로세스의 같은 번호와 같은 연결이 아니다.")
NOTE_CLOSED = "원격 연결 하나가 닫힘(해제와의 선후만 확인). " + NOTE_CONN

CLIENT_LINE_PREFILTER = "app_server.client_name="


def _head(s, n=80) -> str:
    return (s or "")[:n]


def _strip_ext(p):
    """\\\\?\\ 확장 경로 접두사를 뗀다(저장값은 확장 형식이다)."""
    return p[4:] if isinstance(p, str) and p.startswith("\\\\?\\") else p


def _iso_ms(ms: int) -> str:
    dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class _CodexBase(Parser):
    product = "codex"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "ChatGPT 데스크톱 앱(Windows, Codex 번들) 26.1106, codex 0.167.0-alpha.4.1, state_5 / logs_2"

    def _path(self, ctx, rel) -> Path:
        return ctx.source.file_path(rel)

    def _epoch(self, ctx, value, unit):
        """에포크 값 → (ts_raw, ts_utc, err_ms). unit 은 's' 또는 'ms'. 숫자가 아니면 빈 값."""
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            return "", "", 0.0
        if unit == "s":
            ms, res = int(value) * 1000, 1000.0
        else:
            ms, res = int(value), 1.0
        ts, err = ctx.norm.normalize_epoch_ms(ms, self.device, res_ms=res)
        return str(int(value)), ts, err

    def _norm_iso(self, ctx, raw):
        if not raw or not isinstance(raw, str):
            return "", 0.0
        try:
            return ctx.norm.normalize(raw, self.device, self.name)
        except ValueError as e:
            self.warn(f"시각 정규화 실패 {raw!r}: {e}")
            return "", 0.0

    def _fs_time(self, ctx, rel, which="mtime"):
        row = ctx.source.manifest.get(rel) or {}
        raw = row.get(f"{which}_utc", "") or ""
        basis = "fs_mtime_handle" if row.get("meta_src") == "handle" else "fs_mtime_dir"
        ts, err = self._norm_iso(ctx, raw)
        return raw, ts, err, (basis if ts else "")

    def _db_paths(self, ctx, rel):
        p = self._path(ctx, rel)
        return p, [p, p.with_name(p.name + "-wal"), p.with_name(p.name + "-shm")]

    @staticmethod
    def _rows(con, table, order="rowid"):
        """테이블의 (rowid, {열: 값}) 목록. 없으면 sqlite3.Error."""
        cur = con.execute(f'select rowid as "__rowid__", * from "{table}" order by {order}')
        cols = [c[0] for c in cur.description]
        for r in cur.fetchall():
            d = dict(zip(cols, r))
            yield d.pop("__rowid__"), d


# ---------------------------------------------------------------------- codex_state
@register
class CodexState(_CodexBase):
    name = "codex_state"

    def parse(self, ctx: Context) -> Iterator:
        found = False
        for rel in sorted(r for r, _ in ctx.source.files()):
            for rx, fn in ((RE_STATE, self.p_state), (RE_CODEX_DB, self.p_codex_db), (RE_GLOBAL, self.p_global),
                           (RE_CONFIG, self.p_config), (RE_INDEX, self.p_index),
                           (RE_ALLOW, self.p_allow)):
                m = rx.match(rel)
                if m:
                    found = True
                    p = self._path(ctx, rel)
                    if not p.exists():
                        self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                        break
                    self.stats.files += 1
                    yield from fn(ctx, rel, m)
                    break
        if not found:
            self.warn("manifest 에서 대상 파일을 하나도 찾지 못함")

    # -- state_5.sqlite
    def p_state(self, ctx, rel, m):
        main, paths = self._db_paths(ctx, rel)
        try:
            with sqlite_copy(paths) as con:
                for table, fn in (("remote_control_enrollments", self._enrollment), ("threads", self._thread)):
                    try:
                        rows = list(self._rows(con, table))
                    except sqlite3.Error as e:
                        self.warn(f"{rel}: {table} 읽기 실패: {e}")
                        continue
                    for rowid, d in rows:
                        self.stats.read += 1
                        yield fn(ctx, rel, f"{table}:rowid={rowid}", d)
        except sqlite3.Error as e:
            self.warn(f"{rel}: DB 열기 실패: {e}")

    def _enrollment(self, ctx, rel, loc, d):
        # account_id 는 넣지 않는다(식별자)
        keys = {"env": d["environment_id"]} if d.get("environment_id") else {}
        raw, ts, err = self._epoch(ctx, d.get("updated_at"), "s")
        attrs = {"server_name": d.get("server_name"), "server_id": d.get("server_id"),
                 "app_server_client_name": d.get("app_server_client_name"),
                 "remote_control_enabled": bool(d.get("remote_control_enabled")),
                 "websocket_url": d.get("websocket_url"),
                 "ts_semantics": "last_write(등록 시점 상한)"}   # N6: 최초 등록이 아니라 행을 마지막으로 쓴 시각
        if ts:
            attrs["updated_at"] = ts
        return self.event(ctx, rel, loc, "rc_registered", ts_raw=raw, ts_utc=ts, ts_err_ms=err,
                          ts_basis="db_field" if ts else "", keys=keys, attrs=attrs)

    def _thread(self, ctx, rel, loc, d):
        keys = {"thread": d.get("id")}
        # 생성 시각은 밀리초 열을 우선하고 없으면 초 열을 쓴다
        raw, ts, err = self._epoch(ctx, d.get("created_at_ms"), "ms")
        if not ts:
            raw, ts, err = self._epoch(ctx, d.get("created_at"), "s")
        _r, upd, _e = self._epoch(ctx, d.get("updated_at_ms"), "ms")
        if not upd:
            _r, upd, _e = self._epoch(ctx, d.get("updated_at"), "s")
        cwd = d.get("cwd")
        attrs = {"raw_kind": "thread_row", "cwd": _strip_ext(cwd), "title_head": _head(d.get("title")),
                 "source": d.get("source"), "thread_source": d.get("thread_source"),
                 "created_at": ts, "updated_at": upd}
        if cwd != attrs["cwd"]:
            attrs["cwd_raw"] = cwd
        for k in ("originator", "cli_version", "model", "approval_mode", "agent_nickname", "agent_path",
                  "archived"):
            if d.get(k) not in (None, ""):
                attrs[k] = d[k]
        src = d.get("source")
        if isinstance(src, str) and src.startswith("{"):
            try:
                tsp = json.loads(src).get("subagent", {}).get("thread_spawn", {})
                if tsp.get("parent_thread_id"):
                    attrs["parent_thread"] = tsp["parent_thread_id"]
            except (ValueError, AttributeError):
                self.warn(f"{rel} {loc}: source JSON 해석 실패")
        return self.event(ctx, rel, loc, "other", ts_raw=raw, ts_utc=ts, ts_err_ms=err,
                          ts_basis="db_field" if ts else "", keys=keys, attrs=attrs)

    # -- sqlite\codex.db
    def p_codex_db(self, ctx, rel, m):
        main, paths = self._db_paths(ctx, rel)
        try:
            with sqlite_copy(paths) as con:
                try:
                    rows = list(self._rows(con, "local_app_server_feature_enablement"))
                except sqlite3.Error as e:
                    self.warn(f"{rel}: local_app_server_feature_enablement 읽기 실패: {e}")
                    return
                for rowid, d in rows:
                    self.stats.read += 1
                    raw, ts, err = self._epoch(ctx, d.get("updated_at"), "ms")
                    loc = f"local_app_server_feature_enablement:rowid={rowid}"
                    attrs = {"feature_name": d.get("feature_name"), "enabled": bool(d.get("enabled"))}
                    kw = dict(ts_raw=raw, ts_utc=ts, ts_err_ms=err, ts_basis="db_field" if ts else "")
                    if d.get("feature_name") == "remote_control":
                        yield self.event(ctx, rel, loc, "rc_enabled", attrs=attrs, **kw)
                    else:
                        attrs["raw_kind"] = "codex_feature_enablement"
                        yield self.event(ctx, rel, loc, "other", attrs=attrs, **kw)
        except sqlite3.Error as e:
            self.warn(f"{rel}: DB 열기 실패: {e}")

    # -- .codex-global-state.json(.bak)
    def p_global(self, ctx, rel, m):
        self.stats.read += 1
        try:
            d = json.loads(self._path(ctx, rel).read_bytes().decode("utf-8-sig"))
        except ValueError as e:
            self.warn(f"{rel}: JSON 해석 실패: {e}")
            self.stats.unknown += 1
            yield self.event(ctx, rel, "file", "other", attrs={"raw_kind": "global_state_unparsed"})
            return
        if not isinstance(d, dict) or "codex-mobile-has-connected-device" not in d:
            return
        # installation_id 는 읽지 않는다. 환경 ID 만 쓴다.
        env = d.get("electron-local-remote-control-environment-id")
        raw, ts, err, basis = self._fs_time(ctx, rel)
        attrs = {"raw_kind": "mobile_connected_flag", "value": d["codex-mobile-has-connected-device"],
                 "ts_field": "file_mtime", "backup": bool(m.group("bak"))}
        yield self.event(ctx, rel, "$codex-mobile-has-connected-device", "other", ts_raw=raw, ts_utc=ts,
                         ts_err_ms=err, ts_basis=basis, keys={"env": env} if isinstance(env, str) and env else {},
                         attrs=attrs)

    # -- config.toml
    def p_config(self, ctx, rel, m):
        self.stats.read += 1
        try:
            d = tomllib.loads(self._path(ctx, rel).read_bytes().decode("utf-8-sig"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            self.warn(f"{rel}: TOML 해석 실패: {e}")
            self.stats.unknown += 1
            yield self.event(ctx, rel, "file", "other", attrs={"raw_kind": "config_toml_unparsed"})
            return
        projects = d.get("projects")
        if not isinstance(projects, dict):
            return
        _r, snap, _e, _b = self._fs_time(ctx, rel)
        for path, v in projects.items():
            self.stats.read += 1
            trust = v.get("trust_level") if isinstance(v, dict) else None
            yield self.event(ctx, rel, f"projects[{path}]", "other", attrs={
                "raw_kind": "project_trust", "path": path, "trust_level": trust,
                "trust_time": "not_recorded", "snapshot_mtime_utc": snap})

    # -- browser\sessions\<스레드>.toml, computer-use\sessions\<스레드>.toml(10-2 7장)
    def p_allow(self, ctx, rel, m):
        """허용 목록 TOML. 그 스레드에서 웹 출처(브라우저)나 앱(화면 조작)을 처음 허용할 때 쓰이고 다시 허용하면 갱신되지 않는다.
        시각은 파일 수정 시각(초 단위)이며, 허용 버튼을 누른 기기는 남지 않는다."""
        self.stats.read += 1
        try:
            d = tomllib.loads(self._path(ctx, rel).read_bytes().decode("utf-8-sig"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            self.warn(f"{rel}: TOML 해석 실패: {e}")
            self.stats.unknown += 1
            return
        kind = "origin" if m.group("kind").lower() == "browser" else "app"
        sect = d.get("origins" if kind == "origin" else "apps") or {}
        allowed = sect.get("allowed") if isinstance(sect, dict) else None
        raw, ts, err, basis = self._fs_time(ctx, rel)
        for i, v in enumerate(allowed if isinstance(allowed, list) else []):
            yield self.event(ctx, rel, f"{'origins' if kind == 'origin' else 'apps'}.allowed[{i}]", "allowlist_granted",
                             ts_raw=raw, ts_utc=ts, ts_err_ms=err, ts_basis=basis,
                             keys={"thread": m.group("tid")},
                             attrs={"allow_kind": kind, "target": str(v), "ts_field": "file_mtime",
                                    "note": "처음 허용한 시점만 남음, 허용한 기기 기록 없음"})

    # -- session_index.jsonl
    def p_index(self, ctx, rel, m):
        text = self._path(ctx, rel).read_bytes().decode("utf-8-sig", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            self.stats.read += 1
            try:
                d = json.loads(line)
                if not isinstance(d, dict):
                    raise ValueError("객체가 아님")
            except ValueError:
                self.stats.unknown += 1
                yield self.event(ctx, rel, f"L{n}", "other", attrs={"raw_kind": "session_index_unparsed"})
                continue
            raw = d.get("updated_at") or ""
            ts, err = self._norm_iso(ctx, raw)
            yield self.event(ctx, rel, f"L{n}", "other", ts_raw=raw, ts_utc=ts, ts_err_ms=err,
                             ts_basis="record" if ts else "",
                             keys={"thread": d["id"]} if d.get("id") else {},
                             attrs={"raw_kind": "session_index", "thread_name_head": _head(d.get("thread_name")),
                                    "ts_field": "updated_at"})


# ---------------------------------------------------------------------- codex_logs_db
@register
class CodexLogsDb(_CodexBase):
    name = "codex_logs_db"

    def parse(self, ctx: Context) -> Iterator:
        found = False
        for rel in sorted(r for r, _ in ctx.source.files()):
            if RE_LOGS.match(rel):
                found = True
                if not self._path(ctx, rel).exists():
                    self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                    continue
                self.stats.files += 1
                yield from self.p_logs(ctx, rel)
        if not found:
            self.warn("manifest 에서 logs_2.sqlite 를 찾지 못함")

    def _ts(self, ctx, ts, ns):
        """ts(초)+ts_nanos → (ts_raw, ts_utc, err_ms). 밀리초로 내림하고 해상도는 1ms 로 둔다."""
        if not isinstance(ts, int) or ts <= 0:
            return "", "", 0.0
        ns = ns if isinstance(ns, int) and 0 <= ns < 1_000_000_000 else 0
        u, err = ctx.norm.normalize_epoch_ms(ts * 1000 + ns // 1_000_000, self.device)
        return f"{ts}.{ns:09d}", u, err

    def p_logs(self, ctx, rel):
        main, paths = self._db_paths(ctx, rel)
        try:
            with sqlite_copy(paths) as con:
                try:
                    cur = con.execute(
                        "select id, ts, ts_nanos, level, target, feedback_log_body, thread_id, process_uuid "
                        "from logs order by id")
                except sqlite3.OperationalError:     # process_uuid 열이 없는 옛 판
                    cur = con.execute(
                        "select id, ts, ts_nanos, level, target, feedback_log_body, thread_id, NULL "
                        "from logs order by id")
                clients = {}      # (process_uuid, connection_id, client_name) → 첫 줄 정보
                cov = {}          # (process_uuid, thread_id 있음) → 가장 이른·늦은 살아 있는 행
                conns = {}        # (process_uuid, connection_id) → 연결 관찰 정보
                live_reqs = []    # 살아 있는 요청 행(카빙 중복 제거용)
                live_closed = []
                ts_min = ts_max = None
                for id_, ts, ns, level, target, body, tid, puid in cur:
                    self.stats.read += 1
                    body = body or ""
                    raw, u, err = self._ts(ctx, ts, ns)
                    if u:
                        g = cov.setdefault((puid, bool(tid)), {"first": None, "last": None, "rows": 0})
                        g["rows"] += 1
                        if g["first"] is None or u < g["first"][1]:
                            g["first"] = (raw, u, err)
                        if g["last"] is None or u > g["last"][1]:
                            g["last"] = (raw, u, err)
                        ts_min = ts if ts_min is None else min(ts_min, ts)
                        ts_max = ts if ts_max is None else max(ts_max, ts)
                    loc = f"logs:rowid={id_}"
                    kw = dict(ts_raw=raw, ts_utc=u, ts_err_ms=err, ts_basis="db_field" if u else "")
                    pk = {"process_uuid": puid} if puid else {}
                    if CLIENT_LINE_PREFILTER in body:
                        m = RE_CLIENT.search(body)
                        if m:
                            c = RE_CONN_ID.search(body)
                            cid = int(c["id"]) if c else None
                            k = (puid, cid, m["name"])
                            if k not in clients:
                                v = RE_CLIENT_VER.search(body)
                                clients[k] = {"loc": loc, "kw": kw, "n": 0, "last": u,
                                              "ver": v["v"] if v else None}
                            clients[k]["n"] += 1
                            clients[k]["last"] = u or clients[k]["last"]
                            if cid is not None:
                                self._conn_note(conns, puid, cid, ts, ns, u, raw, err, loc, False,
                                                "client_name", client_name=m["name"])
                    if "app-server request:" in body:
                        mr = RE_REQUEST.search(body)
                        if mr:
                            cid = int(mr["c"])
                            rk, rv = ("int", int(mr["i"])) if mr["i"] is not None else ("str", mr["s"])
                            self._conn_note(conns, puid, cid, ts, ns, u, raw, err, loc, False, mr["m"],
                                            request_id=rv if rk == "str" else None)
                            if mr["m"] in REQ_METHODS:
                                live_reqs.append((puid, cid, rk, rv, ts, ns))
                                yield self._req_event(ctx, rel, loc, kw, puid, tid, mr["m"], cid, rk, rv, None)
                    mo = RE_OPERATION.search(body)
                    if mo:
                        yield self._approval(ctx, rel, loc, kw, mo["op"], body, tid, puid)
                        continue
                    if "connected to app-server remote control websocket" in body:
                        # PC 와 중계 서버의 연결(휴대폰 접속 아님, 10-2 6장). 설치·서버 ID 는 싣지 않는다
                        yield self.event(ctx, rel, loc, "other", keys=dict(pk), attrs={
                            "raw_kind": "relay_connected", "note": "PC가 원격 제어 중계 서버에 연결됨(휴대폰 접속 아님)"}, **kw)
                        continue
                    mc = RE_CLOSED.search(body)
                    if mc:
                        cid = int(mc["id"])
                        live_closed.append((puid, cid, ts, ns))
                        yield self.event(ctx, rel, loc, "other", keys=dict(pk), attrs={
                            "raw_kind": "remote_connection_closed", "connection_id": cid,
                            "carved": False, "note": NOTE_CLOSED}, **kw)
                # 삭제 행 카빙(N22): 살아 있는 행과 같은 요청은 내지 않는다
                carved = []
                if ts_min is not None:
                    carved = carve_logs2(main, main.with_name(main.name + "-wal"), ts_min, ts_max + 120)
                carved_rng = {}
                for c in carved:
                    raw = f"{c.ts}.{c.ts_nanos:09d}"
                    u, err = ctx.norm.normalize_epoch_ms(c.ts * 1000 + c.ts_nanos // 1_000_000, self.device)
                    kw = dict(ts_raw=raw, ts_utc=u, ts_err_ms=err, ts_basis="db_field")
                    cloc = f"carve:{c.file}@{c.offset}"
                    pk = {"process_uuid": c.process_uuid} if c.process_uuid else {}
                    if c.kind == "request":
                        if self._is_live_dup(live_reqs, c):
                            continue
                        self._conn_note(conns, c.process_uuid, c.connection_id, c.ts, c.ts_nanos, u, raw,
                                        err, cloc, True, c.method,
                                        request_id=c.request_id if c.request_kind == "str" else None)
                        yield self._req_event(ctx, rel, cloc, kw, c.process_uuid, None, c.method,
                                              c.connection_id, c.request_kind, c.request_id, c)
                    else:
                        if any(x[1] == c.connection_id and (x[2], x[3]) == (c.ts, c.ts_nanos)
                               and (x[0] is None or c.process_uuid is None or x[0] == c.process_uuid)
                               for x in live_closed):
                            continue
                        yield self.event(ctx, rel, cloc, "other", keys=pk,
                                         attrs={"raw_kind": "remote_connection_closed",
                                                "connection_id": c.connection_id, "carved": True,
                                                "note": NOTE_CLOSED, **self._carve_attrs(c)}, **kw)
                    r = carved_rng.setdefault(c.process_uuid, [u, u, 0])
                    r[0], r[1], r[2] = min(r[0], u), max(r[1], u), r[2] + 1
                # 연결 생성·역할
                for (puid, cid), v in sorted(conns.items(), key=lambda kv: kv[1]["first"][:2]):
                    yield self._opened_event(ctx, rel, puid, cid, v)
                # 클라이언트는 연결 번호·이름 쌍마다 첫 줄 하나만 사건으로 낸다(줄 수는 attrs)
                for (puid, cid, name), v in sorted(clients.items(), key=lambda kv: kv[1]["kw"]["ts_utc"]):
                    yield self.event(ctx, rel, v["loc"], "remote_client_seen",
                                     keys={"process_uuid": puid} if puid else {}, attrs={
                        "client_name": name, "connection_id": cid, "client_version": v["ver"],
                        "line_count": v["n"], "last_seen_utc": v["last"], "note": NOTE_CONN}, **v["kw"])
                # 범위는 (process_uuid, thread_id 없음/있음)별 가장 이른·늦은 살아 있는 행으로 낸다(N21)
                for (puid, has_thread), g in sorted(cov.items(), key=lambda kv: (kv[1]["first"][1], str(kv[0]))):
                    first, last = g["first"], g["last"]
                    at = {"start": first[1], "end": last[1], "rows": g["rows"], "file": "logs_2.sqlite",
                          "table": "logs", "process_uuid": puid, "has_thread_id": has_thread,
                          "scope": "live_rows",
                          "note": "살아 있는 행만의 범위이다. 앞부분은 행 상한으로 지워졌을 수 있어 "
                                  "(process_uuid, thread_id 유무)별로 따로 본다. 이 시각 이전의 '없음'은 판정 불가이다."}
                    if not has_thread and puid in carved_rng:
                        r = carved_rng[puid]
                        at.update(carved_start=r[0], carved_end=r[1], carved_count=r[2])
                    yield self.event(ctx, rel, "logs", "source_coverage", ts_raw=first[0], ts_utc=first[1],
                                     ts_err_ms=first[2], ts_basis="db_field",
                                     keys={"process_uuid": puid} if puid else {}, attrs=at)
                if not cov:
                    self.warn(f"{rel}: 시각이 있는 행이 없음")
        except sqlite3.Error as e:
            self.warn(f"{rel}: logs 읽기 실패: {e}")

    # ---- 앱 서버 요청·연결
    @staticmethod
    def _is_live_dup(live_reqs, c):
        """살아 있는 행과 같은 요청인가. 정수 요청 번호는 연결 안에서 유일하고 문자열 ID 는 되풀이되므로 시각도 본다."""
        for puid, cid, rk, rv, ts, ns in live_reqs:
            if cid != c.connection_id or rk != c.request_kind or rv != c.request_id:
                continue
            if rk == "str" and (ts, ns) != (c.ts, c.ts_nanos):
                continue
            if puid is None or c.process_uuid is None or puid == c.process_uuid:
                return True
        return False

    @staticmethod
    def _carve_attrs(c):
        a = {"carve_file": c.file, "carve_offset": c.offset, "carve_page": c.page,
             "carve_page_offset": c.page_offset, "carve_ts_nanos_bytes": c.ts_nanos_len}
        if c.frame is not None:
            a["carve_wal_frame"] = c.frame
        if c.copies:
            a["carve_also_at"] = c.copies
        return a

    @staticmethod
    def _conn_note(conns, puid, cid, ts, ns, u, raw, err, loc, carved, method, client_name=None,
                   request_id=None):
        """연결마다 가장 이른 관찰과 역할 단서를 모은다."""
        t = (ts if isinstance(ts, int) else 0, ns if isinstance(ns, int) else 0)
        v = conns.get((puid, cid))
        if v is None:
            v = conns[(puid, cid)] = {"first": None, "init": None, "names": set(), "slingshot": False,
                                      "codex_init": False}
        obs = (t[0], t[1], u, raw, err, loc, carved, method)
        if v["first"] is None or t < v["first"][:2]:
            v["first"] = obs
        if method == "initialize" and (v["init"] is None or t < v["init"][:2]):
            v["init"] = obs
        if client_name:
            v["names"].add(client_name)
        if isinstance(request_id, str):
            if request_id.startswith("__slingshot_backend_"):
                v["slingshot"] = True
            if request_id == "__codex_initialize__":
                v["codex_init"] = True

    @staticmethod
    def _role(v):
        if ANDROID_CLIENT in v["names"]:
            return "android", "client_name"
        if v["slingshot"]:
            return "relay", "slingshot_request_id"
        if v["codex_init"] or "Codex Desktop" in v["names"]:
            return "desktop", "codex_initialize" if v["codex_init"] else "client_name"
        return "unknown", "none"

    def _opened_event(self, ctx, rel, puid, cid, v):
        obs = v["init"] or v["first"]
        ts, ns, u, raw, err, loc, carved, method = obs
        role, basis = self._role(v)
        attrs = {"connection_id": cid, "role": role, "role_basis": basis,
                 "via": "initialize" if v["init"] else "first_line", "first_method": method,
                 "carved": carved, "note": NOTE_CONN}
        if v["names"]:
            attrs["client_names"] = sorted(v["names"])
        return self.event(ctx, rel, loc, "client_connection_opened",
                          keys={"process_uuid": puid} if puid else {}, attrs=attrs,
                          ts_raw=raw, ts_utc=u, ts_err_ms=err, ts_basis="db_field" if u else "")

    def _req_event(self, ctx, rel, loc, kw, puid, tid, method, cid, rk, rv, c):
        keys = {"process_uuid": puid} if puid else {}
        if tid:
            keys["thread"] = tid
        attrs = {"method": method, "connection_id": cid, "request_id_kind": rk, "request_id": rv,
                 "carved": c is not None, "note": NOTE_CONN}
        if rk == "int":
            attrs["request_seq"] = rv
        if c is not None:
            attrs.update(self._carve_attrs(c))
        return self.event(ctx, rel, loc, "app_server_request", keys=keys, attrs=attrs, **kw)

    def _approval(self, ctx, rel, loc, kw, op, body, tid, puid=None):
        keys = {"process_uuid": puid} if puid else {}
        mth = RE_THREAD.search(body)
        t = tid or (mth["t"] if mth else None)
        if t:
            keys["thread"] = t
        mt = RE_TURN.search(body)
        if mt:
            keys["turn_id"] = mt["t"]
        attrs = {"op": op, "responder": None}
        md = RE_DECISION.search(body)
        attrs["decision"] = md["d"] if md else None
        mi = (RE_EXEC_ID if op == "exec_approval" else RE_REQ_ID).search(body)
        if mi:
            attrs["exec_id" if op == "exec_approval" else "request_id"] = mi["i"]
        ms = RE_SUBMISSION.search(body)
        if ms:
            attrs["submission_id"] = ms["s"]
        return self.event(ctx, rel, loc, "permission_resolved", keys=keys, attrs=attrs, **kw)
