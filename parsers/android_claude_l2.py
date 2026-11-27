"""Android Claude 앱 L2 추출본 파서(설계서 6.3절).

원본: L2 수집본 폴더의 com.anthropic.claude.tar
대상: databases/*_claude_cache.db 와 -wal 의 cachedCoworkSessions(session_id, row_json)

WAL 을 커밋 시점마다 재생해 행의 판을 모두 낸다. 마지막 시점에 남은 판은 version_status=final,
덮어쓴 이전 판은 overwritten 이다(관찰기록 06 3.3절의 running→idle).
메시지 본문은 이 앱 저장소에 없으므로(관찰기록 06 3.3절) 세션 단위 사건만 만든다.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from core.sqlite_wal import table_versions
from parsers.base import Parser, register

TAR_NAME_HINT = ".tar"
CACHE_DB_SUFFIX = "_claude_cache.db"
TABLE = "cachedCoworkSessions"
KEY = "session_id"
CODE_REMOTE_RE = re.compile(r"/shared_prefs/[^/]*_code_remote\.xml$")
PREF_KEY = "default_session_target"


def _strip(sid: str) -> str:
    for p in ("cse_", "session_"):
        if sid.startswith(p):
            return sid[len(p):]
    return sid


def _head(s, n=80):
    return None if s is None else str(s)[:n]


@register
class AndroidClaudeL2(Parser):
    name = "android_claude_l2"
    product = "claude"
    device = "A"
    source_keys = ("and_l2",)
    supported_versions = "Claude Android 1.261023.20 ~ 1.261027.19(관찰 기준)"

    def parse(self, ctx):
        if ctx.source.tar_file:
            self.warn(f"{ctx.source.tag}: tar 파일 하나만 받아 manifest 가 없음(해시 대조 건너뜀)")
        src = ctx.source
        tars = [rel for rel, _ in src.files() if rel.lower().endswith(TAR_NAME_HINT)]
        if not tars:
            self.warn(f"{src.tag}: tar 파일이 manifest 에 없음")
            return
        for rel in tars:
            yield from self._parse_tar(ctx, rel)

    def _parse_tar(self, ctx, rel):
        tpath = ctx.source.file_path(rel)
        tmp = Path(tempfile.mkdtemp(prefix="rcrecon_l2_"))
        try:
            prefs = []
            with tarfile.open(tpath) as tf:
                for m in tf.getmembers():
                    if m.isfile() and CODE_REMOTE_RE.search(m.name):
                        fh = tf.extractfile(m)
                        if fh is not None:
                            prefs.append((m.name, m.mtime, fh.read()))
                members = [m for m in tf.getmembers()
                           if m.isfile() and "/databases/" in m.name and CACHE_DB_SUFFIX in m.name]
                tf.extractall(tmp, members=members, filter="data")
            self.stats.files += 1
            for pname, pmtime, praw in prefs:
                yield from self._remote_host_events(ctx, rel, pname, pmtime, praw)
            dbs = [m.name for m in members if m.name.endswith(CACHE_DB_SUFFIX)]
            if not dbs:
                self.warn(f"{rel}: claude_cache.db 없음")
            for name in dbs:
                db = tmp / name
                wal = tmp / (name + "-wal")
                versions, walinfo = table_versions(db, wal if wal.exists() else None, TABLE, KEY)
                summ = walinfo.summary() if walinfo.path else {"note": "WAL 없음"}
                acct = name.rsplit("/", 1)[-1].split("_org_")[0]
                acct_h = "sha256:" + hashlib.sha256(acct.encode()).hexdigest()[:12]
                yield self.event(ctx, rel, f"tar:{name.rsplit('/', 1)[-1][-20:]}#wal", "other",
                                 attrs={"raw_kind": "wal_summary", "db_account": acct_h, **summ})
                for v in versions:
                    self.stats.read += 1
                    yield from self._version_events(ctx, rel, v, acct_h)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _remote_host_events(self, ctx, rel, name, mtime, raw):
        """shared_prefs/*_code_remote.xml 의 default_session_target(JSON 문자열) -> remote_host_saved.

        파일 이름에는 계정·조직 ID 가 들어 있고 JSON 에는 owner_account_uuid 가 있다. 사건에 넣지 않는다.
        없으면(휴대폰에서 세션을 시작한 적이 없는 상태) 사건을 내지 않는다.
        """
        self.stats.read += 1
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as e:
            self.warn(f"{rel}: code_remote.xml 해석 실패: {e}")
            self.stats.unknown += 1
            return
        val = None
        for el in root.iter("string"):
            if el.get("name") == PREF_KEY:
                val = el.text or el.get("value")
        settled = any(el.get("name") == "auto_environment_settled" and str(el.get("value")).lower() == "true"
                      for el in root.iter("boolean"))
        if not val:
            if settled:
                # X3: 대상이 자동으로 정리됨. PC 쪽 환경이 사라졌을 가능성을 호스트에서 확인한다(수준 1 보조)
                ts_raw = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                ts_utc, err = ctx.norm.normalize(ts_raw, "A", self.name)
                yield self.event(ctx, rel, "tar:code_remote.xml#auto_environment_settled", "other", ts_raw=ts_raw,
                                 ts_utc=ts_utc, ts_err_ms=err, ts_basis="fs_mtime_dir",
                                 attrs={"raw_kind": "auto_environment_settled", "l2_index": ctx.source.index,
                                        "note": "default_session_target 없음, auto_environment_settled=true"})
            return
        try:
            j = json.loads(val)
        except ValueError:
            self.warn(f"{rel}: default_session_target 이 JSON 이 아님")
            self.stats.unknown += 1
            return
        env = (j.get("env") or {}) if isinstance(j, dict) else {}
        bi = env.get("bridge_info") or {}
        env_id = env.get("environment_id")
        if not isinstance(env_id, str) or not env_id:
            self.warn(f"{rel}: default_session_target 에 environment_id 가 없음")
            self.stats.unknown += 1
            return
        attrs = {"machine_name": bi.get("machine_name"), "directory": bi.get("directory"),
                 "version": bi.get("cli_version"), "target_type": j.get("type"),
                 "env_kind": env.get("kind"), "env_state": env.get("state"),
                 "created_at": env.get("created_at"), "online": bi.get("online"),
                 "l2_index": ctx.source.index}
        ts_raw = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_utc, err = ctx.norm.normalize(ts_raw, "A", self.name)
        yield self.event(ctx, rel, f"tar:code_remote.xml#{PREF_KEY}", "remote_host_saved", ts_raw=ts_raw,
                         ts_utc=ts_utc, ts_err_ms=err, ts_basis="fs_mtime_dir",
                         keys={"env": env_id}, attrs=attrs)

    def _version_events(self, ctx, rel, v, acct_h):
        try:
            j = json.loads(v.row.get("row_json") or "{}")
        except json.JSONDecodeError:
            self.stats.unknown += 1
            j = {}
        sid = str(v.key)
        upd = j.get("updated_at")
        ts_utc, err = ("", 0.0)
        if upd:
            try:
                ts_utc, err = ctx.norm.normalize(upd, "A", self.name)
            except ValueError as e:
                self.warn(f"{sid}: updated_at 해석 실패 {e}")
        status = "final" if v.in_final else "overwritten"
        loc = f"{TABLE}:{KEY}={sid};commit={v.first_seq}-{v.last_seq}"
        preview = j.get("preview")
        base_attrs = {
            "version_status": status, "first_commit": v.first_seq, "last_commit": v.last_seq,
            "first_frame": v.first_frame, "created_at": j.get("created_at"),
            "updated_at": upd, "worker_status": j.get("worker_status"), "is_live": j.get("is_live"),
            "title_head": _head(j.get("title")),
            "l2_index": ctx.source.index, "db_account": acct_h,
            "row_keys": sorted(j.keys()),
        }
        keys = {"cse": _strip(sid)}
        yield self.event(ctx, rel, loc, "session_state_cached", ts_raw=upd or "", ts_utc=ts_utc,
                         ts_err_ms=err, ts_basis="db_field", keys=keys, attrs=base_attrs)
        if preview:
            yield self.event(ctx, rel, loc + "#preview", "session_preview_cached", ts_raw=upd or "",
                             ts_utc=ts_utc, ts_err_ms=err, ts_basis="db_field", keys=keys,
                             attrs={"version_status": status, "l2_index": ctx.source.index,
                                    "content_sha256": hashlib.sha256(str(preview).encode()).hexdigest(),
                                    "content_head": _head(preview)})
