"""Android ChatGPT 앱 휴대폰 원격 스레드 캐시와 보조 기록 파서(10-1 문서 9장).

원본: L2 tar(com.openai.chatgpt.tar) 안
- files/sessions/<…>/<…>/databases/remote_threads.db(+-wal, -journal)  (앱 1.2026.314부터)
    DBRemoteThread 행 -> remote_thread_cached (keys env, thread)
    items(JSON 배열)를 turn_id 로 묶어 턴마다 -> remote_thread_turn_cached (keys thread, turn_id)
    턴 시작 시각은 turn_id(UUID v7)의 앞 48비트(ms)에서 복원한다(호스트가 만든 id 이므로 W 시계로 보정).
    명령 출력 전문, 도구 결과(화면 캡처 base64 포함)는 싣지 않고 길이와 SHA-256 만 싣는다.
- shared_prefs/AppUpgradeDetector.xml          -> other(raw_kind app_upgrade_detector)
- …_codex_remote_next_preferences.json         -> other(raw_kind codex_remote_recent_thread), 스레드마다
- …_trusted_auto_send_deep_links.json          -> other(raw_kind remote_deep_link), 항목마다

SQLite 는 임시 폴더의 사본으로 연다(parsers.base.sqlite_copy). 원본 tar 는 읽기만 한다.
계정·사용자 ID(경로의 <사용자>·<계정> 폴더 이름)와 호스트 사용자 폴더 이름(C:\\Users\\<이름>)은 사건에 넣지 않는다.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from parsers.base import Parser, register, sqlite_copy
from parsers.codex_rollout import _SHELL_WRAP

TAR_SUFFIX = "com.openai.chatgpt.tar"
HEAD = 120
_RE_DB = re.compile(r"/files/sessions/[^/]+/[^/]+/databases/remote_threads\.db(-wal|-journal)?$")
_RE_PREFS = re.compile(r"_codex_remote_next_preferences\.json$")
_RE_LINKS = re.compile(r"_trusted_auto_send_deep_links\.json$")
_RE_UPGRADE = re.compile(r"/shared_prefs/AppUpgradeDetector\.xml$")
_RE_ENV = re.compile(r"(env_e_[0-9a-f]+)")
_RE_THREAD_URL = re.compile(r"/thread/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
_RE_UUID7 = re.compile(r"^([0-9a-f]{8})-([0-9a-f]{4})-7[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$")
_RE_USER_DIR = re.compile(r"(?i)([A-Za-z]:[\\/]+Users[\\/]+)[^\\/\"'\s]+")
_RE_JPEG_B64 = "/9j/"


def _mask(s) -> str:
    """윈도 사용자 폴더 이름을 <사용자>로 바꾼다."""
    return _RE_USER_DIR.sub(r"\1<사용자>", s) if isinstance(s, str) else s


def _head(s, n=HEAD):
    return _mask(s)[:n] if isinstance(s, str) else None


def _unwrap(s):
    """pwsh/powershell/cmd 래퍼 경로를 떼고 감싼 따옴표를 벗긴다(호스트 rollout 과 같은 규칙)."""
    if not isinstance(s, str):
        return s
    m = _SHELL_WRAP.match(s)
    if not m:
        return s
    s = s[m.end():].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s


def _sha(s) -> str:
    return hashlib.sha256((s if isinstance(s, bytes) else str(s).encode("utf-8", "replace"))).hexdigest().upper()


def uuid7_ms(u):
    """UUID v7 의 앞 48비트(epoch ms). v7 이 아니면 None."""
    m = _RE_UUID7.match(u or "")
    return int(m.group(1) + m.group(2), 16) if m else None


def _env_of(s):
    m = _RE_ENV.search(s or "")
    return m.group(1) if m else None


@register
class AndroidChatGPTRemote(Parser):
    name = "android_chatgpt_remote"
    product = "codex"
    device = "A"
    source_keys = ("and_l2",)
    supported_versions = "ChatGPT Android 1.2026.314(remote_threads.db), 2026-11-24 수집본 관찰"

    def parse(self, ctx):
        src = ctx.source
        if src.tar_file:
            self.warn(f"{src.tag}: tar 파일 하나만 받아 manifest 가 없음(해시 대조 건너뜀)")
        tars = [rel for rel, _ in src.files() if rel.lower().endswith(TAR_SUFFIX)]
        if not tars:
            self.warn(f"{src.tag}: com.openai.chatgpt.tar 가 없음")
            return
        for rel in tars:
            yield from self._parse_tar(ctx, rel)

    def _parse_tar(self, ctx, rel):
        tpath = ctx.source.file_path(rel)
        if not tpath.exists():
            self.warn(f"{rel}: 파일 없음")
            return
        tmp = Path(tempfile.mkdtemp(prefix="rcrecon_gpt_remote_"))
        try:
            dbs, prefs, links, upgrades = {}, [], [], []
            with tarfile.open(tpath) as tf:
                self.stats.files += 1
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    n = m.name
                    md = _RE_DB.search(n)
                    if md:
                        dest = tmp / ("remote_threads.db" + (md.group(1) or ""))
                        dest.write_bytes(tf.extractfile(m).read())
                        dbs[md.group(1) or ""] = dest
                    elif _RE_PREFS.search(n):
                        prefs.append(tf.extractfile(m).read())
                    elif _RE_LINKS.search(n):
                        links.append(tf.extractfile(m).read())
                    elif _RE_UPGRADE.search(n):
                        upgrades.append(tf.extractfile(m).read())
            if "" in dbs:
                yield from self._remote_threads(ctx, rel, dbs)
            for raw in upgrades:
                yield from self._upgrade(ctx, rel, raw)
            for raw in prefs:
                yield from self._prefs(ctx, rel, raw)
            for raw in links:
                yield from self._links(ctx, rel, raw)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ---- remote_threads.db ----
    def _remote_threads(self, ctx, rel, dbs):
        paths = [dbs[""]] + [p for k, p in sorted(dbs.items()) if k == "-wal" and p.stat().st_size > 0]
        journal = dbs.get("-journal")
        if journal is not None and journal.stat().st_size > 0:
            self.warn(f"{rel}: remote_threads.db-journal 이 비어 있지 않음(미완료 쓰기, 사본에는 반영하지 않음)")
        try:
            with sqlite_copy(paths) as con:
                rows = con.execute("SELECT sequence, hostId, threadId, title, codexHome, items "
                                   "FROM DBRemoteThread ORDER BY sequence").fetchall()
        except sqlite3.Error as e:
            self.stats.unknown += 1
            self.warn(f"{rel}: remote_threads.db 열기 실패({e})")
            return
        for seq, host, thread, title, home, items_raw in rows:
            self.stats.read += 1
            try:
                items = json.loads(items_raw) if items_raw else []
                if not isinstance(items, list):
                    raise ValueError("items 가 배열이 아님")
            except ValueError as e:
                self.stats.unknown += 1
                self.warn(f"{rel}: DBRemoteThread sequence={seq} items 해석 실패({e})")
                items = []
            turns = self._group(items)
            env = _env_of(host) or host
            loc = f"remote_threads.db#DBRemoteThread:sequence={seq}"
            created = uuid7_ms(thread)
            attrs = {"title": _mask(title), "sequence": seq, "item_count": len(items),
                     "turn_ids": list(turns), "turn_count": len(turns),
                     "codex_home": _mask(home), "items_bytes": len(items_raw or ""),
                     "l2_index": ctx.source.index}
            if created is not None:
                attrs["thread_created_utc"], _ = ctx.norm.normalize_epoch_ms(created, "W")
            yield self.event(ctx, rel, loc, "remote_thread_cached",
                             keys={"env": env, "thread": thread}, attrs=attrs)
            for tid, its in turns.items():
                yield self._turn(ctx, rel, loc, thread, env, tid, its)

    @staticmethod
    def _group(items):
        turns: dict = {}
        for it in items:
            if isinstance(it, dict) and isinstance(it.get("content"), dict):
                turns.setdefault(str(it.get("turn_id") or ""), []).append(it)
        return turns

    def _turn(self, ctx, rel, loc, thread, env, tid, its):
        self.stats.read += 1
        by_type: dict = {}
        for it in its:
            t = it["content"].get("_type", "?")
            by_type[t] = by_type.get(t, 0) + 1
        attrs = {"host_env": env, "item_count": len(its), "item_types": by_type, "l2_index": ctx.source.index}
        users = [it["content"] for it in its if it["content"].get("_type") == "user"]
        if users:
            text = "\n".join(str(i.get("text") or "") for u in users for i in (u.get("inputs") or [])
                             if isinstance(i, dict) and i.get("_type") == "text")
            attrs.update(user_text_head=_head(text), user_text_len=len(text), user_text_sha256=_sha(text))
        cmds = [it["content"] for it in its if it["content"].get("_type") == "command"]
        attrs["command_count"] = len(cmds)
        if cmds:
            attrs["commands"] = [_head(_unwrap(c.get("command"))) for c in cmds]
            attrs["command_exit_codes"] = [c.get("exit_code") for c in cmds]
            attrs["command_outputs"] = [{"len": len(str(c.get("output") or "")),
                                         "sha256": _sha(str(c.get("output") or ""))} for c in cmds]
        tools = [it["content"] for it in its if it["content"].get("_type") == "tool"]
        attrs["tool_count"] = len(tools)
        if tools:
            res = []
            for t in tools:
                body = json.dumps(t.get("result"), ensure_ascii=False, sort_keys=True)
                res.append({"tool": f"{t.get('server')}/{t.get('name')}", "status": t.get("status"),
                            "duration_ms": t.get("duration_ms"), "result_len": len(body),
                            "result_sha256": _sha(body), "jpeg_base64": body.count(_RE_JPEG_B64)})
            attrs["tools"] = res
            attrs["tool_failed"] = sum(1 for r in res if r["status"] != "completed")
            attrs["jpeg_base64_count"] = sum(r["jpeg_base64"] for r in res)
        asst = [it["content"] for it in its if it["content"].get("_type") == "assistant"]
        if asst:
            last = str(asst[-1].get("text") or "")
            attrs.update(assistant_head=_head(last), assistant_len=len(last), assistant_sha256=_sha(last))
        ts_utc, err, basis, raw = "", 0.0, "", ""
        ms = uuid7_ms(tid)
        if ms is not None:
            # turn_id 는 호스트가 만든 UUID v7 이므로 호스트(W) 시계로 보정한다
            ts_utc, err = ctx.norm.normalize_epoch_ms(ms, "W")
            basis, raw = "uuid_v7", str(ms)
            attrs["turn_started_utc"] = ts_utc
        return self.event(ctx, rel, f"{loc}:turn={tid[-8:]}", "remote_thread_turn_cached",
                          ts_raw=raw, ts_utc=ts_utc, ts_err_ms=err, ts_basis=basis,
                          keys={"thread": thread, "turn_id": tid}, attrs=attrs)

    # ---- 보조 파일 ----
    def _json(self, rel, raw, what):
        self.stats.read += 1
        try:
            d = json.loads(raw.decode("utf-8"))
            return d.get("d", {}) if isinstance(d, dict) else {}
        except (ValueError, AttributeError):
            self.stats.unknown += 1
            self.warn(f"{rel}: {what} 해석 실패")
            return None

    def _upgrade(self, ctx, rel, raw):
        self.stats.read += 1
        try:
            root = ET.fromstring(raw.decode("utf-8"))
        except (ET.ParseError, UnicodeDecodeError):
            self.stats.unknown += 1
            self.warn(f"{rel}: AppUpgradeDetector.xml 해석 실패")
            return
        vals = {e.get("name"): (e.get("value") if e.get("value") is not None else (e.text or ""))
                for e in root if e.get("name")}
        names = [x.strip() for x in vals.get("app_all_version_names", "").split(",") if x.strip()]
        attrs = {"raw_kind": "app_upgrade_detector", "app_all_version_names": names,
                 "app_version_name": vals.get("app_version_name"), "l2_index": ctx.source.index}
        ts_utc, err, raw_ts = "", 0.0, ""
        try:
            cur, el = int(vals["current_time"]), int(vals["elapsed_realtime"])
        except (KeyError, ValueError):
            cur = el = None
        if cur is not None:
            ts_utc, err = ctx.norm.normalize_epoch_ms(cur, "A")
            raw_ts = str(cur)
            attrs["current_time"] = ts_utc
            attrs["elapsed_realtime"] = el
            attrs["boot_utc"], _ = ctx.norm.normalize_epoch_ms(cur - el, "A")
        yield self.event(ctx, rel, "AppUpgradeDetector.xml", "other", ts_raw=raw_ts, ts_utc=ts_utc,
                         ts_err_ms=err, ts_basis="record" if ts_utc else "", attrs=attrs)

    def _prefs(self, ctx, rel, raw):
        d = self._json(rel, raw, "codex_remote_next_preferences.json")
        if d is None:
            return
        mobile = [t for t in (d.get("mobile_recent_thread_ids") or []) if isinstance(t, str)]
        seen = set()
        recents = d.get("recents") or {}
        for env_key in sorted(recents):
            ent = recents[env_key] if isinstance(recents[env_key], dict) else {}
            for i, r in enumerate(ent.get("rows") or []):
                if not isinstance(r, dict) or not r.get("id"):
                    continue
                self.stats.read += 1
                seen.add(r["id"])
                upd = r.get("updated_at")
                ts_utc, err = ("", 0.0)
                if isinstance(upd, (int, float)):
                    ts_utc, err = ctx.norm.normalize_epoch_ms(upd * 1000, "A", res_ms=1000.0)
                keys = {"thread": r["id"]}
                if _env_of(env_key):
                    keys["env"] = _env_of(env_key)
                yield self.event(
                    ctx, rel, f"codex_remote_next_preferences.json#recents[{i}]", "other",
                    ts_raw=str(upd if upd is not None else ""), ts_utc=ts_utc, ts_err_ms=err,
                    ts_basis="record" if ts_utc else "", keys=keys,
                    attrs={"raw_kind": "codex_remote_recent_thread", "title": _mask(r.get("title")),
                           "updated_at": ts_utc or None, "originator": r.get("originator"),
                           "is_cloud": ent.get("is_cloud"), "in_mobile_recent": r["id"] in mobile,
                           "l2_index": ctx.source.index})
        for i, t in enumerate(mobile):
            if t in seen:
                continue
            self.stats.read += 1
            yield self.event(ctx, rel, f"codex_remote_next_preferences.json#mobile_recent_thread_ids[{i}]",
                             "other", keys={"thread": t},
                             attrs={"raw_kind": "codex_remote_recent_thread", "in_mobile_recent": True,
                                    "in_recents": False, "l2_index": ctx.source.index})

    def _links(self, ctx, rel, raw):
        d = self._json(rel, raw, "trusted_auto_send_deep_links.json")
        if d is None:
            return
        for i, e in enumerate(d.get("entries") or []):
            if not isinstance(e, dict):
                continue
            self.stats.read += 1
            uri = str(e.get("uri") or "")
            created = e.get("created_at")
            ts_utc, err = ("", 0.0)
            if created:
                try:
                    ts_utc, err = ctx.norm.normalize(str(created), "A", self.name)
                except ValueError as ex:
                    self.warn(f"{rel}: deep link 시각 해석 실패({ex})")
            keys = {}
            m = _RE_THREAD_URL.search(uri)
            if m:
                keys["thread"] = m.group(1)
            host_param = (parse_qs(urlsplit(uri).query).get("hostId") or [""])[0]
            env = _env_of(unquote(host_param))
            if env:
                keys["env"] = env
            yield self.event(ctx, rel, f"trusted_auto_send_deep_links.json#entries[{i}]", "other",
                             ts_raw=str(created or ""), ts_utc=ts_utc, ts_err_ms=err,
                             ts_basis="record" if ts_utc else "", keys=keys,
                             attrs={"raw_kind": "remote_deep_link", "url_host": urlsplit(uri).hostname,
                                    "thread_id": keys.get("thread"), "l2_index": ctx.source.index})
