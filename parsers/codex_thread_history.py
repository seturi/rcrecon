"""Codex thread_history_1.sqlite 파서(분석 문서 10-1 의 4장).

dot_codex\\thread_history_1.sqlite(+-wal, -shm)  thread_items(userMessage), thread_turns
codex.db 의 local_app_server_feature_enablement 는 codex_state 파서가 읽는다(rc_enabled, 중복 방지).

이 DB 는 번들 codex 가 rollout 을 항목 단위로 옮겨 적는 투영본이라 rollout 과 독립된 증거가 아니다.
모든 사건 attrs 에 projection_of="rollout" 을 둔다. clientId 원문은 싣지 않고 유무, UUID 버전, SHA-256 만 싣는다
(rollout 파서의 client_id_present, client_id_sha256 과 같은 값 규칙, 버전 속성은 이 파서에서
client_id_version 이다).
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from typing import Iterator

from parsers.base import Context, register, sqlite_copy
from parsers.codex_state import _CodexBase

RE_HISTORY = re.compile(r"^dot_codex\\thread_history_1\.sqlite$", re.I)
RE_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-([0-9a-fA-F])[0-9a-fA-F]{3}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NOTE = "rollout 을 옮겨 적은 투영본이다. rollout 과 독립된 증거가 아니다."


@register
class CodexThreadHistory(_CodexBase):
    name = "codex_thread_history"

    def parse(self, ctx: Context) -> Iterator:
        found = False
        for rel in sorted(r for r, _ in ctx.source.files()):
            if not RE_HISTORY.match(rel):
                continue
            found = True
            if not self._path(ctx, rel).exists():
                self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                continue
            self.stats.files += 1
            yield from self.p_history(ctx, rel)
        if not found:
            self.warn("manifest 에서 thread_history_1.sqlite 를 찾지 못함")

    def p_history(self, ctx, rel):
        _main, paths = self._db_paths(ctx, rel)
        try:
            with sqlite_copy(paths) as con:
                try:
                    items = list(self._rows(
                        con, "thread_items", "thread_id, rollout_ordinal"))
                    turns = list(self._rows(con, "thread_turns", "thread_id, rollout_ordinal"))
                except sqlite3.Error as e:
                    self.warn(f"{rel}: 읽기 실패: {e}")
                    return
        except sqlite3.Error as e:
            self.warn(f"{rel}: DB 열기 실패: {e}")
            return
        for rowid, d in items:
            if d.get("item_type") != "userMessage":
                continue
            self.stats.read += 1
            yield self._user_message(ctx, rel, rowid, d)
        for rowid, d in turns:
            self.stats.read += 1
            yield self._turn(ctx, rel, rowid, d)

    def _user_message(self, ctx, rel, rowid, d):
        cid = None
        try:
            j = json.loads(d.get("item_json") or "")
            cid = j.get("clientId") if isinstance(j, dict) else None
        except ValueError:
            self.warn(f"{rel} thread_items:rowid={rowid}: item_json 해석 실패")
        cid = cid if isinstance(cid, str) and cid else None
        m = RE_UUID.fullmatch(cid) if cid else None
        ver = int(m.group(1), 16) if m else None
        attrs = {"raw_kind": "thread_history_user_message", "projection_of": "rollout",
                 "turn_id": d.get("turn_id"), "item_id": d.get("item_id"),
                 "rollout_ordinal": d.get("rollout_ordinal"),
                 "client_id_present": cid is not None, "client_id_version": ver,
                 "note": NOTE}
        if cid:
            attrs["client_id_sha256"] = hashlib.sha256(cid.encode("utf-8")).hexdigest()
        raw, ts, err = self._epoch(ctx, d.get("created_at_ms"), "ms")
        keys = {"thread": d.get("thread_id"), "turn_id": d.get("turn_id"), "item_id": d.get("item_id")}
        return self.event(ctx, rel, f"thread_items:rowid={rowid}", "other", ts_raw=raw, ts_utc=ts,
                          ts_err_ms=err, ts_basis="db_field" if ts else "", keys=keys, attrs=attrs)

    def _turn(self, ctx, rel, rowid, d):
        raw, ts, err = self._epoch(ctx, d.get("started_at"), "s")
        _r, done, _e = self._epoch(ctx, d.get("completed_at"), "s")
        attrs = {"raw_kind": "thread_history_turn", "projection_of": "rollout",
                 "rollout_ordinal": d.get("rollout_ordinal"), "status": d.get("status"),
                 "started_at": ts, "completed_at": done, "note": NOTE}
        keys = {"thread": d.get("thread_id"), "turn_id": d.get("turn_id")}
        return self.event(ctx, rel, f"thread_turns:rowid={rowid}", "other", ts_raw=raw, ts_utc=ts,
                          ts_err_ms=err, ts_basis="db_field" if ts else "", keys=keys, attrs=attrs)
