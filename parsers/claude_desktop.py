"""Claude Desktop 호스트 상태 파서: Code 탭 세션 파일, bridge-state, .claude.json, 예약 작업, 휴지통 (설계서 6.1절).

수집본 안의 위치는 manifest.csv 로 찾는다. 실제 S4 수집본에서 확인한 위치는 다음과 같다.
  Code 탭 세션  localappdata_claude-data\\anthropicpbc.claude_<해시>\\claude-code-sessions\\<계정>\\<조직>\\local_<ID>.json
                (패키지 쪽 pkg_...\\LocalCache\\Roaming\\Claude\\claude-code-sessions 도 같은 패턴으로 찾는다)
  계정 설정     dot_claude.json
  예약 작업     dot_claude\\scheduled-tasks\\<이름>\\SKILL.md
  CLI 세션 pid  dot_claude\\sessions\\<pid>.json
  휴지통        recycle_bin\\$I<6자>
bridge-state.json, archived-sessions.idx 는 S4 수집본에 없다. 형식을 확인하지 못했으므로
JSON 이면 키와 개수만, 아니면 줄 수와 ID 후보만 남기는 일반 처리를 한다(시험 불가, 보고서에 적음).
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from datetime import datetime, timedelta, timezone
from typing import Iterator

from parsers.base import Parser, Context, register

B = "\\"
SESS_DIR = r"(?:^|\\)claude-code-sessions\\(?:[^\\]+\\)*"
RE_SESSION = re.compile(SESS_DIR + r"(?P<name>local_[^\\]+\.json)$", re.I)
RE_DELETED = re.compile(SESS_DIR + r"(?P<name>deleted_[^\\]+)$", re.I)
RE_SCHED_REG = re.compile(SESS_DIR + r"scheduled-tasks\.json$", re.I)
RE_BRIDGE = re.compile(r"(?:^|\\)bridge-state\.json$", re.I)
RE_ARCHIVED = re.compile(r"(?:^|\\)archived-sessions\.idx$", re.I)
RE_DOT_CLAUDE_JSON = re.compile(r"^dot_claude\.json$", re.I)
RE_SKILL = re.compile(r"^dot_claude\\scheduled-tasks\\(?P<task>[^\\]+)\\SKILL\.md$", re.I)
RE_PID = re.compile(r"^dot_claude\\sessions\\(?P<pid>\d+)\.json$", re.I)
RE_RECYCLE_I = re.compile(r"^recycle_bin\\(?P<id>\$I[^\\]+)$", re.I)
# 09 2판(I-8~I-11): 데스크톱 설정, RC2 상태, .claude.json 백업
DATA_DIR = r"^localappdata_claude-data\\[^\\]+\\"
RE_DESKTOP_CFG = re.compile(DATA_DIR + r"claude_desktop_config\.json$", re.I)
RE_RC_STATE = re.compile(DATA_DIR + r"remote-control-state\.json$", re.I)
RE_BACKUP = re.compile(r"^dot_claude\\backups\\\.claude\.json\.backup\.(?P<ms>\d+)$", re.I)

RE_PREFIX_CSE = re.compile(r"^(?:cse_|session_)")
RE_ID_TOKEN = re.compile(r"\b(?:cse_|session_|local_)[0-9A-Za-z-]+")
RE_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
RE_RC_KEY = re.compile(r"remote[-_]?control", re.I)
GB_PREFIXES = ("tengu_bridge", "tengu_ccr")

# 세션 파일의 시각 필드(에포크 ms). 앞의 것이 ts 로 쓰인다.
SESSION_TIME_FIELDS = ("createdAt", "lastActivityAt", "lastFocusedAt", "lastTurnEdgeAt", "latestUserFrameAt")
# oauthAccount 에서 그대로 남기는 비식별 값
OAUTH_PLAIN = ("hasExtraUsageEnabled", "billingType", "organizationType", "organizationRateLimitTier",
               "userRateLimitTier", "seatTier", "accountCreatedAt", "subscriptionCreatedAt",
               "claudeCodeTrialEndsAt", "claudeCodeTrialDurationDays")

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def sha_id(value) -> str:
    """식별자 해시. 'sha256:<앞 12자>' 형식(규약 3절)."""
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


def strip_cse(v: str) -> str:
    return RE_PREFIX_CSE.sub("", v)


def _head(s, n=80) -> str:
    return (s or "")[:n]


def filetime_to_iso(ticks: int) -> str:
    """FILETIME(100ns, 1601 기준)을 7자리 소수 Z 형식으로. 범위 밖이면 ValueError."""
    if ticks <= 0:
        raise ValueError("FILETIME 이 0 이하")
    secs, rem = divmod(ticks, 10_000_000)
    dt = FILETIME_EPOCH + timedelta(seconds=secs)
    if not (1970 <= dt.year <= 2100):
        raise ValueError(f"FILETIME 연도 범위 밖: {dt.year}")
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{rem:07d}Z"


def parse_recycle_info(b: bytes) -> dict:
    """Windows 휴지통 $I 파일을 해석한다. 버전 1(고정 520바이트 경로)과 2(길이+경로)를 처리한다.

    반환: version, size, deleted_ticks, deleted_iso, original_path. 형식이 맞지 않으면 ValueError.
    """
    if len(b) < 24:
        raise ValueError(f"$I 가 너무 짧음: {len(b)}바이트")
    version, size, ticks = struct.unpack("<qqq", b[:24])
    if version == 2:
        if len(b) < 28:
            raise ValueError("버전 2 인데 경로 길이 필드가 없음")
        n = struct.unpack("<i", b[24:28])[0]
        if n < 0 or 28 + 2 * n > len(b):
            raise ValueError(f"경로 길이가 파일 크기를 넘음: {n}")
        raw = b[28:28 + 2 * n]
    elif version == 1:
        raw = b[24:24 + 520]
    else:
        raise ValueError(f"알 수 없는 $I 버전: {version}")
    path = raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return {"version": version, "size": size, "deleted_ticks": ticks,
            "deleted_iso": filetime_to_iso(ticks), "original_path": path}


def _fm(text: str) -> tuple[dict, str]:
    """SKILL.md 의 --- 머리말(단순 key: value)과 본문."""
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?(.*)$", text, re.S)
    if not m:
        return {}, text
    meta = {}
    for ln in m.group(1).splitlines():
        k, sep, v = ln.partition(":")
        if sep:
            meta[k.strip()] = v.strip()
    return meta, m.group(2)


@register
class ClaudeDesktop(Parser):
    name = "claude_desktop"
    product = "claude"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "Claude Desktop 4.4212.0 (Windows), Claude Code 2.1.309"

    # ------------------------------------------------------------------ 공통 보조
    def _open_json(self, ctx, rel):
        """(객체, 원본 바이트) 또는 (None, 바이트 or None). 실패하면 경고를 남긴다."""
        p = ctx.source.file_path(rel)
        if not p.exists():
            self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
            return None, None
        self.stats.files += 1
        self.stats.read += 1
        raw = p.read_bytes()
        try:
            return json.loads(raw.decode("utf-8-sig")), raw
        except ValueError as e:
            self.warn(f"{rel}: JSON 해석 실패: {e}")
            return None, raw

    def _norm(self, ctx, raw):
        """manifest 형식 ISO 시각을 정규화한다. (ts_utc, err) 또는 ("", 0.0)."""
        if not raw:
            return "", 0.0
        try:
            return ctx.norm.normalize(raw, self.device, self.name)
        except ValueError as e:
            self.warn(f"시각 정규화 실패 {raw!r}: {e}")
            return "", 0.0

    def _fs_time(self, ctx, rel, which):
        """manifest 의 ctime_utc/mtime_utc → (ts_raw, ts_utc, err, ts_basis)."""
        row = ctx.source.manifest.get(rel) or {}
        raw = row.get(f"{which}_utc", "") or ""
        ms = row.get("meta_src")
        if ms == "handle":
            basis = "fs_mtime_handle"
        elif ms == "dir":
            basis = "fs_mtime_dir"
        else:
            basis = "fs_mtime_dir"   # meta_src 열이 없는 옛 수집본: 핸들 값임을 보증할 수 없어 보수적으로 둔다
            if not getattr(self, "_warned_meta", False):
                self._warned_meta = True
                self.warn(f"{rel}: manifest 에 meta_src 가 없어 ts_basis 를 fs_mtime_dir 로 둠")
        ts, err = self._norm(ctx, raw)
        return raw, ts, err, (basis if ts else "")

    def _epoch(self, ctx, ms):
        """에포크 ms → (ts_raw, ts_utc, err). 숫자가 아니면 빈 값."""
        if isinstance(ms, bool) or not isinstance(ms, (int, float)) or ms <= 0:
            return "", "", 0.0
        ts, err = ctx.norm.normalize_epoch_ms(ms, self.device)
        return str(int(ms)), ts, err

    def _unparsed(self, ctx, rel, raw_kind, raw):
        self.stats.unknown += 1
        return self.event(ctx, rel, "file", "other", attrs={
            "raw_kind": raw_kind + "_unparsed", "size": len(raw) if raw is not None else None,
            "sha256_manifest": ctx.source.sha256_of(rel)})

    # ------------------------------------------------------------------ 진입점
    def parse(self, ctx: Context) -> Iterator:
        self._backups = []           # (epoch ms, rel, 키 있음)
        self._current_chain = None   # (rel, 키 있음)
        self._placeholders = []      # (rel, 키, 항목)
        self._pids = {}              # pid → (procStart, cli_session)
        rels = sorted(rel for rel, _row in ctx.source.files())
        found = False
        for rel in rels:
            for rx, fn in ((RE_SESSION, self.p_session), (RE_DELETED, self.p_deleted),
                           (RE_SCHED_REG, self.p_sched_registry), (RE_BRIDGE, self.p_bridge),
                           (RE_ARCHIVED, self.p_archived), (RE_DOT_CLAUDE_JSON, self.p_dot_claude_json),
                           (RE_SKILL, self.p_skill), (RE_PID, self.p_pid), (RE_RECYCLE_I, self.p_recycle),
                           (RE_DESKTOP_CFG, self.p_desktop_config), (RE_RC_STATE, self.p_rc_state),
                           (RE_BACKUP, self.p_backup)):
                m = rx.search(rel)
                if m:
                    found = True
                    yield from fn(ctx, rel, m)
                    break
        if not found:
            self.warn("manifest 에서 대상 파일을 하나도 찾지 못함")
        # 파일 사이의 관계로 만드는 사건(처리 순서와 무관하게 마지막에 낸다)
        yield from self.emit_surfaces_range(ctx)
        yield from self.emit_placeholders(ctx)

    # ------------------------------------------------------------------ 1. Code 탭 세션 파일
    def p_session(self, ctx, rel, m):
        d, raw = self._open_json(ctx, rel)
        if not isinstance(d, dict):
            yield self._unparsed(ctx, rel, "desktop_session", raw)
            return
        name = m["name"]
        local = d.get("sessionId") if isinstance(d.get("sessionId"), str) else name[:-5]
        local = re.sub(r"^local_", "", local)
        keys, attrs = {"local": local}, {"raw_kind": "desktop_session"}
        # local ↔ CLI 세션의 직접 연결 근거: 어느 필드에서 뽑았는지 link_field 에 적는다
        link = None
        if isinstance(d.get("cliSessionId"), str) and d["cliSessionId"]:
            link = "cliSessionId"
        else:
            for k, v in d.items():
                if re.search(r"cli.*session.*id", k, re.I) and isinstance(v, str) and RE_UUID.match(v):
                    link = k
                    break
        if link:
            keys["cli_session"] = d[link]
            attrs["link_field"] = link
        cse_ids, cse_field = [], None
        for fld in ("bridgeSessionIds", "bridgeSessionId"):
            v = d.get(fld)
            vs = v if isinstance(v, list) else [v]
            ids = [strip_cse(x) for x in vs if isinstance(x, str) and x]
            if ids:
                cse_ids, cse_field = ids, fld
                break
        if not cse_ids and isinstance(d.get("remoteControlSpawn"), dict):
            v = d["remoteControlSpawn"].get("ccrSessionId")
            if isinstance(v, str) and v:
                cse_ids, cse_field = [strip_cse(v)], "remoteControlSpawn.ccrSessionId"
        if cse_ids:
            keys["cse"] = cse_ids[0]
            attrs["cse_field"] = cse_field
            if len(cse_ids) > 1:
                attrs["cse_all"] = cse_ids
        for k in ("cwd", "originCwd"):
            if isinstance(d.get(k), str):
                attrs[k] = d[k]
        if isinstance(d.get("title"), str):
            attrs["title_head"] = _head(d["title"])
        for k in ("isArchived", "permissionMode", "completedTurns", "steeredByRemoteClient",
                  "autoChosenInApp"):
            if k in d:
                attrs[k] = d[k]
        if isinstance(d.get("remoteControlSpawn"), dict):
            attrs["remoteControlSpawn"] = {k: d["remoteControlSpawn"].get(k)
                                          for k in ("folder", "rcChild") if k in d["remoteControlSpawn"]}
        parts = rel.split(B)
        try:
            i = [x.lower() for x in parts].index("claude-code-sessions")
            if len(parts) > i + 1 and RE_UUID.match(parts[i + 1]):
                attrs["account_dir_sha256"] = sha_id(parts[i + 1])   # .claude.json 의 계정 해시와 대조용
        except ValueError:
            pass
        ts_raw = ts_utc = ""
        err = 0.0
        basis = ""
        for f in SESSION_TIME_FIELDS:
            r, u, e = self._epoch(ctx, d.get(f))
            if u:
                attrs[f] = int(d[f])
                attrs[f + "_utc"] = u
                if not ts_utc and f == "createdAt":
                    ts_raw, ts_utc, err, basis = r, u, e, "record"
        if not ts_utc:   # createdAt 이 없으면 있는 시각 필드 중 첫째
            for f in SESSION_TIME_FIELDS:
                r, u, e = self._epoch(ctx, d.get(f))
                if u:
                    ts_raw, ts_utc, err, basis = r, u, e, "record"
                    attrs["ts_field"] = f
                    break
        if ts_utc and "ts_field" not in attrs:
            attrs["ts_field"] = "createdAt"
        yield self.event(ctx, rel, "$", "other", ts_raw=ts_raw, ts_utc=ts_utc, ts_err_ms=err,
                         ts_basis=basis, keys=keys, attrs=attrs)

    def p_deleted(self, ctx, rel, m):
        name = m["name"]
        ident = re.sub(r"\.json$", "", re.sub(r"^deleted_", "", name))
        keys = {"local": re.sub(r"^local_", "", ident)}
        attrs = {"raw_kind": "desktop_session_deleted", "file_name": name}
        d, raw = self._open_json(ctx, rel)
        if isinstance(d, dict):
            if isinstance(d.get("cliSessionId"), str):
                keys["cli_session"] = d["cliSessionId"]
                attrs["link_field"] = "cliSessionId"
            for k in ("cwd", "originCwd"):
                if isinstance(d.get(k), str):
                    attrs[k] = d[k]
            if isinstance(d.get("title"), str):
                attrs["title_head"] = _head(d["title"])
        else:
            attrs["content_parsed"] = False
        r, ts, err, basis = self._fs_time(ctx, rel, "mtime")
        attrs["fs_time"] = "mtime"
        yield self.event(ctx, rel, "$", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err, ts_basis=basis,
                         keys=keys, attrs=attrs)

    def p_sched_registry(self, ctx, rel, m):
        """claude-code-sessions\\...\\scheduled-tasks.json: 등록된 예약 작업 목록(삭제하면 비게 된다)."""
        d, raw = self._open_json(ctx, rel)
        if not isinstance(d, dict):
            yield self._unparsed(ctx, rel, "desktop_scheduled_tasks", raw)
            return
        tasks = d.get("scheduledTasks")
        attrs = {"raw_kind": "desktop_scheduled_tasks",
                 "scheduled_task_count": len(tasks) if isinstance(tasks, list) else None}
        if isinstance(tasks, list):
            names = [t.get("id") or t.get("name") for t in tasks if isinstance(t, dict)]
            if any(names):
                attrs["task_ids"] = [n for n in names if n]
        r, ts, err, basis = self._fs_time(ctx, rel, "mtime")
        attrs["fs_time"] = "mtime"
        yield self.event(ctx, rel, "$", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err, ts_basis=basis, attrs=attrs)

    # ------------------------------------------------------------------ 2. bridge-state, archived-sessions
    def _find_ids(self, o, out, depth=0):
        """JSON 안의 cse_/session_ 값(키 또는 값)을 모은다."""
        if depth > 6:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str) and re.match(r"^(?:cse_|session_)", k):
                    out.append(strip_cse(k))
                self._find_ids(v, out, depth + 1)
        elif isinstance(o, list):
            for v in o[:2000]:
                self._find_ids(v, out, depth + 1)
        elif isinstance(o, str) and re.match(r"^(?:cse_|session_)[0-9A-Za-z-]+$", o):
            out.append(strip_cse(o))

    def _summ(self, o):
        """최상위 값을 요약한다. 스칼라는 그대로(문자열은 80자), 컬렉션은 개수만."""
        out = {}
        for k, v in o.items():
            if k == "processedMessageUuids":
                out["processedMessageUuids_count"] = len(v) if hasattr(v, "__len__") else None
            elif isinstance(v, (dict, list)):
                out[f"{k}_count"] = len(v)
            elif isinstance(v, str):
                out[k] = _head(v)
            else:
                out[k] = v
        return out

    def p_bridge(self, ctx, rel, m):
        d, raw = self._open_json(ctx, rel)
        if d is None:
            yield self._unparsed(ctx, rel, "desktop_bridge_state", raw)
            return
        attrs = {"raw_kind": "desktop_bridge_state"}
        ids = []
        self._find_ids(d, ids)
        if isinstance(d, dict):
            attrs.update(self._summ(d))
        else:
            attrs["top_level_type"] = type(d).__name__
        if isinstance(d, dict) and isinstance(d.get("processedMessageUuids"), (dict, list)):
            pass   # 개수만(위에서 처리)
        keys = {"cse": ids[0]} if ids else {}
        if len(set(ids)) > 1:
            attrs["cse_all"] = sorted(set(ids))
        r, ts, err, basis = self._fs_time(ctx, rel, "mtime")
        attrs["fs_time"] = "mtime"
        yield self.event(ctx, rel, "$", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err, ts_basis=basis,
                         keys=keys, attrs=attrs)

    def p_archived(self, ctx, rel, m):
        p = ctx.source.file_path(rel)
        if not p.exists():
            self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
            return
        self.stats.files += 1
        self.stats.read += 1
        raw = p.read_bytes()
        text = raw.decode("utf-8-sig", errors="replace")
        attrs = {"raw_kind": "desktop_archived_sessions", "size": len(raw)}
        ids = []
        try:
            d = json.loads(text)
            attrs["format"] = "json"
            self._find_ids(d, ids)
            if isinstance(d, dict):
                attrs.update(self._summ(d))
            elif isinstance(d, list):
                attrs["entry_count"] = len(d)
        except ValueError:
            attrs["format"] = "text"
            attrs["line_count"] = len(text.splitlines())
            ids = [strip_cse(t) for t in RE_ID_TOKEN.findall(text) if not t.startswith("local_")]
            self.stats.unknown += 1   # 형식을 확인하지 못한 파일
        uniq = list(dict.fromkeys(ids))
        keys = {"cse": uniq[0]} if uniq else {}
        if len(uniq) > 1:
            attrs["cse_all"] = uniq
        locals_ = list(dict.fromkeys(t[6:] for t in RE_ID_TOKEN.findall(text) if t.startswith("local_")))
        if locals_:
            attrs["local_ids"] = locals_
        r, ts, err, basis = self._fs_time(ctx, rel, "mtime")
        attrs["fs_time"] = "mtime"
        yield self.event(ctx, rel, "$", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err, ts_basis=basis,
                         keys=keys, attrs=attrs)

    # ------------------------------------------------------------------ 3. dot_claude.json
    def p_dot_claude_json(self, ctx, rel, m):
        d, raw = self._open_json(ctx, rel)
        if not isinstance(d, dict):
            yield self._unparsed(ctx, rel, "claude_json", raw)
            return
        snap_raw, snap_utc, _e, _b = self._fs_time(ctx, rel, "mtime")
        self._current_chain = (rel, "remoteControlSurfacesSeen" in d)
        if isinstance(d.get("replBridgePlaceholders"), dict):
            for k, v in d["replBridgePlaceholders"].items():
                if isinstance(v, dict):
                    self._placeholders.append((rel, k, v))
        # 3-1. 프로젝트 경로별 신뢰 수락. 수락 시각은 파일에 없다(관찰기록 04 2.1절).
        projects = d.get("projects")
        if isinstance(projects, dict):
            for path, v in projects.items():
                self.stats.read += 1
                attrs = {"raw_kind": "claude_json_project", "path": path,
                         "trust_time": "not_recorded", "snapshot_mtime_utc": snap_utc}
                if isinstance(v, dict):
                    for k, val in v.items():
                        if k.startswith("has") or RE_RC_KEY.search(k) or "bridge" in k.lower():
                            attrs[k] = val
                yield self.event(ctx, rel, f"projects[{path}]", "other", attrs=attrs)
        # 3-2. 원격 제어 관련 최상위 키(실제 이름은 remoteControlSurfacesSeen 등)
        rc = {k: v for k, v in d.items() if RE_RC_KEY.search(k)}
        ph = d.get("replBridgePlaceholders")
        if rc or isinstance(ph, (dict, list)):
            self.stats.read += 1
            extra = {}
            if isinstance(ph, (dict, list)):
                extra["replBridgePlaceholders_count"] = len(ph)   # 모바일 원격 세션 시작 흔적(07 5.2절)
            yield self.event(ctx, rel, "$remoteControl*", "other",
                             attrs={"raw_kind": "claude_json_remote_control", "snapshot_mtime_utc": snap_utc,
                                    **rc, **extra})
        # 3-3. 계정(식별자는 해시만)
        oa = d.get("oauthAccount")
        if isinstance(oa, dict):
            self.stats.read += 1
            attrs = {"raw_kind": "claude_json_oauth_account"}
            for k, out in (("accountUuid", "account_sha256"), ("emailAddress", "email_sha256"),
                           ("organizationUuid", "organization_sha256")):
                if oa.get(k):
                    attrs[out] = sha_id(oa[k])
            for k in OAUTH_PLAIN:
                if k in oa:
                    attrs[k] = oa[k]
            r, ts, err = self._epoch(ctx, oa.get("profileFetchedAt"))
            attrs["ts_field"] = "profileFetchedAt"
            yield self.event(ctx, rel, "$oauthAccount", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err,
                             ts_basis="record" if ts else "", attrs=attrs)
        # 3-4. GrowthBook 캐시 중 Remote Control 관련 플래그만
        gb = d.get("cachedGrowthBookFeatures")
        if isinstance(gb, dict):
            self.stats.read += 1
            flags = {k: v for k, v in gb.items() if k.startswith(GB_PREFIXES)}
            r, ts, err = self._epoch(ctx, d.get("cachedGrowthBookFeaturesAt"))
            attrs = {"raw_kind": "claude_json_growthbook", "ts_field": "cachedGrowthBookFeaturesAt",
                     "feature_count": len(gb), "flag_count": len(flags), "flags": flags}
            yield self.event(ctx, rel, "$cachedGrowthBookFeatures", "other", ts_raw=r, ts_utc=ts,
                             ts_err_ms=err, ts_basis="record" if ts else "", attrs=attrs)

    # ------------------------------------------------------------------ 4. 예약 작업
    def p_skill(self, ctx, rel, m):
        p = ctx.source.file_path(rel)
        if not p.exists():
            self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
            return
        self.stats.files += 1
        self.stats.read += 1
        text = p.read_bytes().decode("utf-8-sig", errors="replace")
        meta, body = _fm(text)
        r, ts, err, basis = self._fs_time(ctx, rel, "ctime")
        attrs = {"task_name": m["task"], "fs_time": "ctime",
                 "content_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                 "content_head": _head(body.strip())}
        if meta.get("name"):
            attrs["skill_name"] = meta["name"]
        if meta.get("description"):
            attrs["description"] = _head(meta["description"], 200)
        yield self.event(ctx, rel, "$", "scheduled_task_created", ts_raw=r, ts_utc=ts, ts_err_ms=err,
                         ts_basis=basis, attrs=attrs)

    # ------------------------------------------------------------------ 6. CLI 세션 pid 파일
    def p_pid(self, ctx, rel, m):
        d, raw = self._open_json(ctx, rel)
        if not isinstance(d, dict):
            yield self._unparsed(ctx, rel, "cli_session_pid", raw)
            return
        keys, attrs = {}, {"raw_kind": "cli_session_pid", "pid": d.get("pid", int(m["pid"]))}
        self._pids[str(attrs["pid"])] = (str(d.get("procStart") or ""),
                                         d.get("sessionId") if isinstance(d.get("sessionId"), str) else None)
        if isinstance(d.get("sessionId"), str):
            keys["cli_session"] = d["sessionId"]
        if isinstance(d.get("hostSessionId"), str):
            keys["local"] = re.sub(r"^local_", "", d["hostSessionId"])
            attrs["link_field"] = "hostSessionId"
        if isinstance(d.get("bridgeSessionId"), str):
            keys["cse"] = strip_cse(d["bridgeSessionId"])
            attrs["cse_field"] = "bridgeSessionId"
        for k in ("cwd", "version", "kind", "entrypoint", "status", "name", "peerProtocol"):
            if k in d:
                attrs[k] = d[k]
        r, ts, err = self._epoch(ctx, d.get("startedAt"))
        attrs["ts_field"] = "startedAt"
        for f in ("startedAt", "updatedAt", "statusUpdatedAt"):
            _r, u, _e = self._epoch(ctx, d.get(f))
            if u:
                attrs[f] = int(d[f])
                attrs[f + "_utc"] = u
        yield self.event(ctx, rel, "$", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err,
                         ts_basis="record" if ts else "", keys=keys, attrs=attrs)

    # ------------------------------------------------------------------ 5. 휴지통 $I
    def p_recycle(self, ctx, rel, m):
        p = ctx.source.file_path(rel)
        if not p.exists():
            self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
            return
        self.stats.files += 1
        self.stats.read += 1
        b = p.read_bytes()
        try:
            info = parse_recycle_info(b)
        except ValueError as e:
            self.warn(f"{rel}: {e}")
            yield self._unparsed(ctx, rel, "recycle_info", b)
            return
        trash_id = m["id"]
        r_rel = f"recycle_bin{B}$R{trash_id[2:]}"
        r_present = any(k == r_rel or k.startswith(r_rel + B) for k in ctx.source.manifest)
        attrs = {"action": "recycle", "original_path": info["original_path"], "size": info["size"],
                 "trash_id": trash_id, "info_version": info["version"], "r_entry_in_manifest": r_present}
        ts, err = ctx.norm.normalize(info["deleted_iso"], self.device, self.name)
        yield self.event(ctx, rel, "$I", "file_event", ts_raw=info["deleted_iso"], ts_utc=ts,
                         ts_err_ms=err, ts_basis="record", attrs=attrs)

    # ------------------------------------------------------------------ 7. 09 2판 추가(I-8~I-11)
    def p_desktop_config(self, ctx, rel, m):
        """claude_desktop_config.json 의 RC1·RC2 설정. 키가 없으면 사건을 내지 않는다(없음은 판정 불가, 09 L5646)."""
        d, raw = self._open_json(ctx, rel)
        if not isinstance(d, dict):
            yield self._unparsed(ctx, rel, "desktop_config", raw)
            return
        pref = d.get("preferences")
        pref = pref if isinstance(pref, dict) else {}
        r, ts, err, basis = self._fs_time(ctx, rel, "mtime")
        common = {"fs_time": "mtime"}
        if isinstance(pref.get("remoteToolsDeviceName"), str):
            common["machine"] = pref["remoteToolsDeviceName"]
        if "ccRemoteControlDefaultEnabled" in pref:
            v = pref["ccRemoteControlDefaultEnabled"]
            # true 일 때만 켬 사건이다. 다른 값은 other 로 남긴다(관찰된 값은 true 뿐).
            yield self.event(ctx, rel, "preferences.ccRemoteControlDefaultEnabled",
                             "rc_enabled" if v is True else "other", ts_raw=r, ts_utc=ts, ts_err_ms=err,
                             ts_basis=basis, attrs={"raw_kind": "setting_rc1", "value": v, **common})
        fa = {}
        for k, out in (("remoteControlPinnedFolders", "pinned_folders"),
                       ("remoteControlExcludedFolders", "excluded_folders")):
            if isinstance(pref.get(k), list):
                fa[out] = [x for x in pref[k] if isinstance(x, str)]
        if fa:
            yield self.event(ctx, rel, "preferences.remoteControl*Folders", "other", ts_raw=r, ts_utc=ts,
                             ts_err_ms=err, ts_basis=basis, attrs={"raw_kind": "setting_rc2_folders", **fa, **common})

    def p_rc_state(self, ctx, rel, m):
        """remote-control-state.json: RC2 서빙 상태와 폴더별 등록 환경 ID. 계정·조직 UUID 는 해시로만 싣는다."""
        d, raw = self._open_json(ctx, rel)
        if not isinstance(d, dict) or not isinstance(d.get("identities"), dict):
            yield self._unparsed(ctx, rel, "rc_state", raw)
            return
        r, ts, err, basis = self._fs_time(ctx, rel, "mtime")
        idents = d["identities"]
        if not idents:
            yield self.event(ctx, rel, "$.identities", "other", ts_raw=r, ts_utc=ts, ts_err_ms=err,
                             ts_basis=basis, attrs={"raw_kind": "rc_state_empty", "fs_time": "mtime"})
            return
        for ident, v in idents.items():
            if not isinstance(v, dict):
                continue
            folders = v.get("folders")
            for cwd, f in (folders.items() if isinstance(folders, dict) else ()):
                env = f.get("environmentId") if isinstance(f, dict) else None
                if not isinstance(env, str) or not env:
                    continue
                attrs = {"raw_kind": "state_file", "cwd": cwd, "serve": v.get("serve"),
                         "identity_sha256": sha_id(ident), "fs_time": "mtime"}
                yield self.event(ctx, rel, "identities.*.folders", "rc_registered", ts_raw=r, ts_utc=ts,
                                 ts_err_ms=err, ts_basis=basis, keys={"env": env}, attrs=attrs)

    def p_backup(self, ctx, rel, m):
        """.claude.json 백업은 사건을 내지 않고 키 유무만 모은다(emit_surfaces_range 가 사슬로 쓴다)."""
        d, raw = self._open_json(ctx, rel)
        if isinstance(d, dict):
            self._backups.append((int(m["ms"]), rel, "remoteControlSurfacesSeen" in d))
        else:
            self.stats.unknown += 1
        return iter(())

    def emit_surfaces_range(self, ctx):
        """remoteControlSurfacesSeen 이 처음 기록된 범위(09 L5057-5074).

        (없는 마지막 판의 백업 시각, 있는 첫 판의 수정 시각(파일 mtime)]. 백업 시각은 파일 이름의 epoch ms,
        현재 판 dot_claude.json 도 한 판으로 친다. 없는 판이 없으면 하한이 없다. 있는 판이 없으면 사건을 내지 않는다.
        """
        chain = sorted(self._backups)
        if self._current_chain:
            chain.append((None, self._current_chain[0], self._current_chain[1]))
        first = next((i for i, c in enumerate(chain) if c[2]), None)
        if first is None:
            return
        lo = None
        if first > 0 and chain[first - 1][0] is not None:
            _r, lo, _e = self._epoch(ctx, chain[first - 1][0])
        hi_raw, hi, err, basis = self._fs_time(ctx, chain[first][1], "mtime")
        if not hi:
            self.warn(f"{chain[first][1]}: mtime 이 없어 surfaces_first_seen_range 를 내지 못함")
            return
        summ = []
        for ms, rel, has in chain:
            u = self._epoch(ctx, ms)[1] if ms is not None else ""
            if not u:
                u = self._fs_time(ctx, rel, "mtime")[1]
            summ.append(f"{u}:{'1' if has else '0'}")
        attrs = {"raw_kind": "surfaces_first_seen_range", "lower_exclusive": lo, "upper_inclusive": hi,
                 "value": f"({lo or '하한 없음'}, {hi}]", "chain": summ, "chain_len": len(chain),
                 "fs_time": "mtime"}
        yield self.event(ctx, chain[first][1], "remoteControlSurfacesSeen", "other", ts_raw=hi_raw, ts_utc=hi,
                         ts_err_ms=err, ts_basis=basis, attrs=attrs)

    def emit_placeholders(self, ctx):
        """replBridgePlaceholders 항목. sessions\\<pid>.json 과 pid·procStart 가 모두 같을 때만 잇는다."""
        for rel, key, v in self._placeholders:
            pid, proc = v.get("pid"), v.get("procStart")
            attrs = {"raw_kind": "repl_bridge_placeholder", "pid": pid, "procStart": proc,
                     "createdAt": v.get("createdAt"), "usedAt": v.get("usedAt")}
            hit = self._pids.get(str(pid))
            if hit and proc is not None and str(proc) == hit[0] and hit[1]:
                attrs["linked_cli_session"] = hit[1]
            ts_raw, ts, err = self._epoch(ctx, v.get("createdAt"))
            u = self._epoch(ctx, v.get("usedAt"))[1]
            if u:
                attrs["usedAt_utc"] = u
            if ts:
                attrs["createdAt_utc"] = ts
            yield self.event(ctx, rel, f"replBridgePlaceholders[{key}]", "other", ts_raw=ts_raw, ts_utc=ts,
                             ts_err_ms=err, ts_basis="record" if ts else "",
                             keys={"cse": strip_cse(key)}, attrs=attrs)
