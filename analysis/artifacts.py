"""아티팩트 색인, 원본 보기, 가공 보기, 원격 지표 강조(UI 2판 모듈 U4, 설계서 3장·5장 화면 3).

- build_index      사건의 원본(Source) manifest 파일마다 항목을 만든다(정의 파일 대응, 크기·해시, 파서, 원격 지표 적중 수).
- view_raw         원본 보기(텍스트 쪽 넘김, JSONL 레코드, JSON, SQLite 와 WAL 판, XML, tar 멤버, 16진).
- view_parsed      그 파일에서 나온 사건 목록(loc 은 원본 보기의 줄 번호·행 식별자와 같은 값).
- rc_highlights    원격 제어 흔적 강조(정의 파일 rc_indicators 적중 + 원격 관련 사건과 의미 설명).

원본은 읽기만 한다. SQLite 는 사본이나 임시 이미지로 열고, tar 멤버는 임시 폴더에 풀었다가 지운다.
모든 경로는 사건 원본 폴더 안인지 확인한다(.. 차단). 표준 라이브러리만 쓴다.

한계: tar 는 한 단계만 펼친다(tar 안의 tar 는 멤버 하나로 본다). tar 멤버에는 SQLite 지표(sqlite_*)를 적용하지 않고
사건의 loc 과 멤버 이름을 맞추는 규칙(_loc_base)으로만 연결한다.
"""
from __future__ import annotations

import codecs
import hashlib
import json
import os
import posixpath
import fnmatch
import re
import shutil
import sqlite3
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from collections import OrderedDict, defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from core.case import Case, Source
from core.sqlite_wal import iter_images, read_wal
from parsers.base import sqlite_copy

ROOT = Path(__file__).resolve().parent.parent
LINE_MAX = 4000          # 원본 보기에서 한 줄을 자르는 길이
HITS_PER_INDICATOR = 200
KINDS = ("text", "jsonl", "json", "sqlite", "xml", "tar", "binary")

DOC07 = "원격제어/07_방향조정_호스트기반식별.md"
DOC09 = "원격제어/09_아티팩트분석_ClaudeCode.md"
DOC10 = "원격제어/10_아티팩트분석_Codex.md"
DOC09_1 = "원격제어/09-1_아티팩트분석_ClaudeCode_종료후.md"
DOC10_1 = "원격제어/10-1_아티팩트분석_Codex_종료후.md"
DOC09_2 = "원격제어/09-2_아티팩트분석_ClaudeCode_종료후.md"
DOC10_2 = "원격제어/10-2_아티팩트분석_Codex_종료후.md"


# ---------------------------------------------------------------- 의미 설명 표
# 키: "source_type:event" | "event/raw_kind" | "event" | "raw_kind" | 특수 키. 값: (설명, 근거 문서 목록)
EVENT_MEANINGS: dict[str, tuple[str, list[str]]] = {
    # Claude 수명주기
    "rc_enabled/enabling_remote_control": ("세션의 원격 제어를 켜는 중이라는 앱 로그 줄(가능 상태, 수준 1).", [DOC09 + " 4.3절"]),
    "rc_enabled/remote_control_url": ("원격 세션 주소(session_<ID>)가 발급됨. 호스트와 휴대폰을 잇는 교차 기기 연결 키(수준 1).", [DOC09 + " 4.3절"]),
    "codex_desktop_log:rc_enabled": ("앱 로그의 remoteControl/enable 요청. 원격 제어를 켠 시각(수준 1).", [DOC10 + " 5.4절"]),
    "codex_state:rc_enabled": ("codex.db local_app_server_feature_enablement 의 remote_control 행. 원격 제어 기능을 처음 켠 시각(수준 1).", [DOC10_2 + " 4장"]),
    "rc_enabled": ("원격 제어가 켜졌다는 기록(수준 1: 가능 상태).", [DOC07 + " 2.1절"]),
    "rc_serving": ("원격 제어 서버가 serving 상태로 바뀜. 휴대폰이 세션을 시작할 수 있는 상태(RC2, 수준 1).", [DOC09 + " 5.2·5.3절"]),
    "rc_folder_added": ("원격 제어가 다룰 작업 폴더가 추가됨. 휴대폰이 세션을 시작할 수 있는 범위(수준 1).", [DOC09 + " 5.2절"]),
    "claude_rc_log:rc_registered": ("호스트가 원격 환경(env_)으로 등록됨. 휴대폰 L2 default_session_target 의 환경 ID 와 맞추는 직접 키(수준 1).", [DOC09 + " 5.2절, 12.2절"]),
    "codex_state:rc_registered": ("state_5.sqlite remote_control_enrollments 행. 이 호스트가 중계 서버에 등록됨(환경 ID 가 직접 키, 수준 1). 행의 updated_at 은 최초 등록 시각이 아니라 원격 제어가 켜진 채 앱이 마지막으로 시작한 시각이다.", [DOC10_2 + " 3장"]),
    "rc_registered": ("호스트가 원격 환경으로 등록됨(수준 1).", [DOC07 + " 3장"]),
    "rc_paired": ("QR 페어링 시작(remoteControl/pairing/start). 휴대폰을 연결하는 과정(수준 1).", [DOC10 + " 5.4절"]),
    "rc_revoked": ("연결 기기 해제(remoteControl/client/revoke).", [DOC10 + " 5.4절"]),
    "session_admitted_remote": ("원격(휴대폰)이 시작한 세션을 호스트가 받아들임(admitted). 원격 제어를 사용한 근거(수준 2).", [DOC09 + " 5.3절", DOC07 + " 2.1절"]),
    "session_bridge_connected": ("원격 브리지 연결 상태(ready/connected). 제어 가능 상태 지표이며 원격 입력의 근거는 아님", [DOC09 + " 4.3절"]),
    "rc_attach": ("원격 세션 ID(cse_)와 데스크톱 세션(local_)이 한 줄로 이어짐. 휴대폰이 시작한 세션의 흔적(수준 2).", [DOC09 + " 4.3절"]),
    "rc_attached": ("원격 세션 ID(cse_)와 데스크톱 세션(local_)이 이어짐(attached). 수락된 원격 세션이 PC 세션에 붙음(수준 2).", [DOC09 + " 5.2절"]),
    "poll_received_work": ("서버가 휴대폰이 요청한 세션 작업을 호스트에 내려보냄. 휴대폰이 시작한 세션에만 나타남", [DOC09 + " 4.3절"]),
    "keep_awake/remote": ("PC 절전 방지 기록의 claim 이 원격 세션과 관련됨. 휴대폰이 시작한 세션에서 나타나는 값(일반 턴은 code_turn).", [DOC07 + " 2.1절", DOC09 + " 4.3절"]),
    # 입력 경로
    "claude_main_log:local_input_logged": ("PC 화면에서 보낸 입력에만 남는 main.log 줄(LocalSessions.sendMessage). 이 줄이 있으면 로컬 입력(후보 지표).", [DOC09 + " 4.2절"]),
    "codex_desktop_log:local_input_logged": ("데스크톱 앱이 앱 서버에 보낸 turn/start·turn/steer 응답 줄. 있으면 PC 입력이고, 앱 로그 범위인데 없으면 원격 입력.", [DOC10 + " 5.2절"]),
    "local_input_logged": ("PC 화면 입력이 앱 로그에 남음(로컬 입력 지표).", [DOC07 + " 2.4절"]),
    "queueSkipSlashCommands=true": ("휴대폰(원격)에서 들어온 프롬프트에만 붙는 필드(후보 지표). 이 필드가 없으면 로컬 입력.", [DOC09 + " 2.3절", DOC07 + " 2.2절"]),
    "turn_started/remote": ("turn_trigger 가 remote_* 인 턴. 휴대폰(Android) 원격 입력으로 시작한 턴(수준 2·3, 원격 기기 종류는 수준 5).", [DOC10 + " 2.4절"]),
    "permission_resolved": ("승인 연산(exec_approval, resolve_elicitation)의 처리 기록. 승인 주체(PC/휴대폰)는 남지 않아 앱 로그의 Sending server response와 맞춰 봐야 함", [DOC10 + " 5.3·6.3절"]),
    # 원격 클라이언트·휴대폰 쪽
    "remote_client_seen": ("호스트 앱 서버에 보인 클라이언트(client_name). codex_chatgpt_android_remote 이면 ChatGPT Android 앱(수준 5), client_name 'Codex Desktop' 은 PC 의 ChatGPT 데스크톱 앱(Codex 번들) 자신.", [DOC10 + " 6.2절"]),
    "claude_desktop:remote_host_saved": ("호스트 쪽 파일에 남은 원격 호스트 정보.", [DOC09 + " 6.2절"]),
    "android_claude_l2:remote_host_saved": ("휴대폰 L2 code_remote.xml 의 default_session_target. 휴대폰이 세션을 시작할 때 고른 호스트 환경(환경 ID, PC 이름, 폴더). 호스트를 직접 가리키는 키(수준 5).", [DOC09 + " 9.4절, 12.2절", DOC07 + " 2.5절"]),
    "android_chatgpt_l2:remote_host_saved": ("휴대폰 codex_remote_hosts.json 의 saved_hosts. 페어링한 호스트(환경 ID, 표시 이름)를 직접 가리키는 키.", [DOC10 + " 9.3절"]),
    "remote_host_saved": ("휴대폰에 저장된 호스트(직접 키).", [DOC07 + " 2.5절"]),
    "android_chatgpt_remote:remote_thread_cached": ("휴대폰 remote_threads.db 의 스레드 행. 이 휴대폰에서 그 호스트(환경 ID)의 스레드를 열어 보았다(수준 1, 기기 쌍의 보조). 입력이 휴대폰에서 왔는지는 정하지 못한다.", [DOC10_1 + " 9.5절"]),
    "android_chatgpt_remote:remote_thread_turn_cached": ("휴대폰 remote_threads.db 안 한 턴의 지시·명령·도구·응답 요약. 턴 시작 시각은 turn_id(UUID v7)에서 복원하며 호스트 rollout 의 같은 turn_id 턴과 대조한다.", [DOC10_1 + " 9.4절"]),
    "session_state_cached": ("휴대폰 claude_cache.db cachedCoworkSessions 행의 상태. 휴대폰이 연 원격(Code) 세션 캐시이며 WAL 이전 버전에 수명주기가 남음", [DOC09 + " 9.3절"]),
    "session_preview_cached": ("휴대폰 cachedCoworkSessions 행의 마지막 턴 요약(preview). 호스트 세션 파일의 요약과 맞춰 봄", [DOC09 + " 9.3절"]),
    "notification_posted/remote": ("ChatGPT 앱의 원격 세션 알림(channelId=codex_remote_session). 휴대폰이 호스트에 원격 세션으로 붙은 구간.", [DOC10 + " 9.2절"]),
    "remote_session_service": ("CodexRemoteSessionForegroundService 시작·종료. 휴대폰이 호스트에 붙어 있던 구간(원격 입력이 아닌 연결).", [DOC10 + " 9.2절"]),
    "remote_connection_closed": ("호스트 logs_2.sqlite 에 남은 원격 연결 종료(forwarding remote control connection closed). 휴대폰 연결이 닫힌 시각.", [DOC10 + " 6.2절"]),
    "mobile_connected_flag": ("codex-mobile-has-connected-device. 이 PC가 원격 제어 중계 서버에 한 번 이상 연결되었음(휴대폰 연결의 근거가 아님, 해제 뒤에도 유지).", [DOC10_2 + " 7장"]),
    "relay_connected": ("logs_2.sqlite 의 connected to app-server remote control websocket 줄. PC와 중계 서버가 연결된 시각(휴대폰 접속이 아님, 수준 1).", [DOC10_2 + " 6장"]),
    "auto_environment_settled": ("휴대폰 code_remote.xml 에 default_session_target 이 없고 auto_environment_settled=true. 원격 대상이 자동으로 정리됨. PC 쪽 환경이 사라졌을(재설치, 스냅샷 복원, 폴더 변경) 가능성을 호스트에서 확인한다(수준 1 보조).", [DOC09_2 + " 14장 X3"]),
    "allowlist_granted": ("Codex 허용 목록 TOML(browser\\sessions, computer-use\\sessions). 그 스레드에서 웹 출처·앱을 처음 허용한 시각(파일 수정 시각). 원격 턴 안이면 원격 지시로 일어난 행위(수준 4). 허용한 기기는 남지 않는다.", [DOC10_2 + " 7장"]),
    "claude_json_remote_control": (".claude.json 의 remoteControl* 키(remoteControlSurfacesSeen 등). 원격 제어를 본 화면(mobile)이 기록됨(수준 2).", [DOC09 + " 6.2절"]),
    "breadcrumb_thread": ("휴대폰 sentry breadcrumbs 에 남은 스레드 ID. 휴대폰에서 본 원격 스레드.", [DOC10 + " 9.3절"]),
    # 종료 후 비휘발성(09-1·10-1)
    "remote_session_listed": ("데스크톱 앱 IndexedDB 에 남은 서버 세션 목록 행. origin android·태그 remote-control-mobile 이면 휴대폰이 시작한 세션, "
                              "remote-control-sdk 이면 원격 제어에 등록된 세션(수준 1·2). 계정 단위 목록이라 이 PC 세션 ID와 맞는 행만 쓴다.", [DOC09_1 + " 9.1절"]),
    "local_input_draft": ("데스크톱 앱 Local Storage 의 입력창 초안(composer-draft). PC 입력창에서 쓴 문구가 남은 것으로 PC 입력의 양성 표지(수준 3). "
                          "초안이 없다고 원격 입력이라고 하지는 않는다.", [DOC09_1 + " 9.2절"]),
}

# 원본(raw)에 직접 적용하는 보조 규칙(정의 파일에 지표로는 없지만 근거 문서가 값을 확인한 필드)
BUILTIN_HINTS = [
    {"id": "hint.queue_skip_slash", "artifacts": ("claude.transcripts", "claude.subagent_transcripts"),
     "match": r'"queueSkipSlashCommands"\s*:\s*true', "kind": "regex",
     "meaning": EVENT_MEANINGS["queueSkipSlashCommands=true"][0], "basis": EVENT_MEANINGS["queueSkipSlashCommands=true"][1], "candidate": True},
    {"id": "hint.turn_trigger_remote", "artifacts": ("codex.rollouts",),
     "match": r'"turn_trigger"\s*:\s*"remote_[A-Za-z_]+"', "kind": "regex",
     "meaning": EVENT_MEANINGS["turn_started/remote"][0], "basis": EVENT_MEANINGS["turn_started/remote"][1], "candidate": False},
    {"id": "hint.send_message", "artifacts": ("claude.main_log",),
     "match": r"LocalSessions\.sendMessage:", "kind": "regex",
     "meaning": EVENT_MEANINGS["claude_main_log:local_input_logged"][0], "basis": EVENT_MEANINGS["claude_main_log:local_input_logged"][1], "candidate": True},
]

RC_RAW_KINDS = {"rc_attach", "rc_attached", "poll_received_work", "remote_session_service", "remote_connection_closed",
                "mobile_connected_flag", "claude_json_remote_control", "breadcrumb_thread",
                "enabling_remote_control", "remote_control_url"}
RC_ALWAYS_EVENTS = {"session_admitted_remote", "session_bridge_connected", "local_input_logged", "permission_resolved",
                    "remote_session_listed", "local_input_draft",
                    "session_state_cached", "session_preview_cached", "remote_client_seen", "remote_host_saved"}
DETAIL_KEYS = ("method", "turn_trigger", "client_name", "decision", "op", "state", "channelId", "class", "mode",
               "cwd", "from", "to", "trigger", "enabled", "feature_name", "claims", "display_name", "backend")

CATEGORY_RULES = [
    ("transcript", "대화 기록"), ("rollout", "대화 기록"), ("history", "입력 이력"),
    ("code_tab_sessions", "세션 정보"), ("cli_sessions", "세션 정보"), ("session", "세션 정보"),
    ("rc_log", "앱 로그"), ("main_log", "앱 로그"),
    ("cache_db", "휴대폰 앱 데이터"), ("l2_", "휴대폰 앱 데이터"), ("state_db", "데이터베이스"), ("logs_db", "데이터베이스"),
    ("thread_history_db", "데이터베이스"), ("global_state", "앱 설정·상태"), ("dot_claude_json", "앱 설정·상태"),
    ("config", "앱 설정·상태"), ("remote_control_state", "앱 설정·상태"), ("bridge_state", "앱 설정·상태"),
    ("auth", "계정·인증"), ("credentials", "계정·인증"), ("installation_id", "계정·인증"),
    ("prefetch", "OS 흔적(Prefetch)"), ("evtx", "OS 이벤트 로그"), ("srum", "OS 흔적(SRUM)"),
    ("usagestats", "Android 시스템 덤프"), ("notification", "Android 시스템 덤프"), ("package", "Android 시스템 덤프"),
    ("scheduled", "예약 작업"), ("file_history", "파일 이력"), ("recycle", "휴지통"),
]

CACHE_DIRS = {"code cache", "gpucache", "cache", "cache_data", "dawncache", "dawngraphitecache", "dawnwebgpucache",
              "grshadercache", "shadercache", "cachestorage", "service worker", "blob_storage", "code_cache",
              "component_crx_cache", "crashpad", "extensions_crx_cache", "videodecodestats", "shared_proto_db",
              "gcm store", "gpucache", "webstorage"}


# ---------------------------------------------------------------- 정의 파일
def load_catalogs(catalog_dir=None) -> list[dict]:
    d = Path(catalog_dir) if catalog_dir else ROOT / "catalog"
    out = []
    for p in sorted(d.glob("*.json")):
        out.append(json.loads(p.read_text(encoding="utf-8")))
    return out


def _norm_catalogs(catalogs) -> list[dict]:
    if catalogs is None:
        return load_catalogs()
    if isinstance(catalogs, (str, os.PathLike)):
        p = Path(catalogs)
        return load_catalogs(p) if p.is_dir() else [json.loads(p.read_text(encoding="utf-8"))]
    if isinstance(catalogs, dict):
        return [catalogs]
    out = []
    for c in catalogs:
        out.append(json.loads(Path(c).read_text(encoding="utf-8")) if isinstance(c, (str, os.PathLike)) else c)
    return out


def _glob_regex(pat: str) -> str:
    """수집본 상대 경로 패턴('*' 한 단계, '**' 여러 단계, '!' 는 tar 멤버 경계)을 정규식 본문으로 바꾼다."""
    out, i, n = [], 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            if pat[i:i + 2] == "**":
                i += 2
                if i < n and pat[i] in "\\/":
                    out.append(r"(?:.*[\\/])?")
                    i += 1
                else:
                    out.append(".*")
                continue
            out.append(r"[^\\/!]*")
        elif c == "?":
            out.append(r"[^\\/!]")
        elif c in "\\/":
            out.append(r"[\\/]")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


class _Matcher:
    """정의 파일 항목의 collection_path 로 파일을 대응시킨다. 파일 수준 일치(2)가 디렉터리 하위 일치(1)보다 우선."""

    def __init__(self, cats: list[dict]):
        self.pats = []
        self.arts = {}
        for cat in cats:
            prod = cat.get("product", "")
            prod = "os" if prod.startswith("os") else prod
            for art in cat.get("artifacts", []):
                art = dict(art)
                art["_product"] = prod
                self.arts[art["id"]] = art
                cps = art.get("collection_path")
                for cp in (cps if isinstance(cps, list) else [cps]):
                    if not cp or ":$" in cp or "<" in cp:
                        continue
                    body = _glob_regex(cp)
                    lit = re.split(r"[*?]", cp, 1)[0].lower().replace("/", "\\")
                    self.pats.append({
                        "art": art["id"], "device": art.get("device"), "lit": lit, "len": len(cp.replace("*", "")),
                        "exact": re.compile("^" + body + "$", re.I),
                        "prefix": re.compile("^" + body + r"(?:[\\/!].*)?$", re.I)})

    def match(self, device: str, vrel: str) -> list[tuple[int, int, str]]:
        low = vrel.lower().replace("/", "\\")
        best: dict[str, tuple[int, int]] = {}
        for p in self.pats:
            if p["device"] and p["device"] != device:
                continue
            if p["lit"] and not low.startswith(p["lit"]):
                continue
            lvl = 2 if p["exact"].match(vrel) else (1 if p["prefix"].match(vrel) else 0)
            if lvl:
                cur = best.get(p["art"])
                cand = (lvl, p["len"])
                if cur is None or cand > cur:
                    best[p["art"]] = cand
        return sorted(((v[0], v[1], k) for k, v in best.items()), reverse=True)


def _category(art_id: str | None) -> str | None:
    if not art_id:
        return None
    low = art_id.lower()
    for key, label in CATEGORY_RULES:
        if key in low:
            return label
    return "기타"


def _is_cache_like(rel: str) -> bool:
    parts = re.split(r"[\\/!]", rel.lower())
    return any(p in CACHE_DIRS for p in parts[:-1])


# ---------------------------------------------------------------- 사건 읽기
_EV_CACHE: "OrderedDict[tuple, tuple]" = OrderedDict()


def _norm_rel(rel: str) -> str:
    return rel.replace("/", "\\").lower()


def _load_events(events_path):
    p = Path(events_path)
    st = p.stat()
    key = (str(p.resolve()), st.st_mtime_ns, st.st_size)
    if key in _EV_CACHE:
        _EV_CACHE.move_to_end(key)
        return _EV_CACHE[key]
    events, by_file = [], defaultdict(list)
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            events.append(ev)
            tag, _, rel = ev["source_ref"]["path"].partition(":")
            by_file[(tag, _norm_rel(rel))].append(ev)
    _EV_CACHE[key] = (events, by_file)
    while len(_EV_CACHE) > 4:
        _EV_CACHE.popitem(last=False)
    return events, by_file


def _rc_key(ev: dict) -> str | None:
    """원격 관련 사건이면 의미 표 조회용 키를, 아니면 None 을 돌려준다."""
    e = ev["event"]
    a = ev.get("attrs") or {}
    rk = a.get("raw_kind") or ""
    if e == "turn_started":
        return "turn_started/remote" if str(a.get("turn_trigger", "")).startswith("remote") else None
    if e in ("user_prompt", "prompt_enqueued"):
        return "queueSkipSlashCommands=true" if a.get("queueSkipSlashCommands") is True else None
    if e == "notification_posted":
        return "notification_posted/remote" if "remote" in str(a.get("channelId", "")).lower() else None
    if e == "other":
        if rk == "keep_awake":
            return "keep_awake/remote" if "remote" in str(a.get("claims", "")).lower() else None
        if rk in RC_RAW_KINDS or rk.startswith("remote") or rk.startswith("rc_"):
            return rk
        return None
    if e.startswith("rc_") or e.startswith("remote_") or e in RC_ALWAYS_EVENTS:
        return e
    if rk in ("enabling_remote_control", "remote_control_url"):
        return f"{e}/{rk}"
    return None


def _meaning(ev: dict, key: str) -> tuple[str, list[str]]:
    e = ev["event"]
    rk = (ev.get("attrs") or {}).get("raw_kind") or ""
    for k in (f"{ev['source_type']}:{e}", f"{e}/{rk}" if rk else "", key, e, rk):
        if k and k in EVENT_MEANINGS:
            return EVENT_MEANINGS[k]
    return ("원격 제어와 관련된 사건(의미 설명 표에 없음).", [])


def _detail(ev: dict) -> str:
    a = ev.get("attrs") or {}
    parts = [f"{k}={str(a[k])[:60]}" for k in DETAIL_KEYS if k in a and a[k] not in (None, "")]
    return "; ".join(parts)


def _is_rc_event(ev: dict) -> bool:
    return _rc_key(ev) is not None


# ---------------------------------------------------------------- 인코딩·형식 판정
def _decoder_ok(head: bytes, enc: str) -> bool:
    try:
        codecs.getincrementaldecoder(enc)(errors="strict").decode(head, final=False)
        return True
    except UnicodeDecodeError:
        return False


def _utf16_plausible(head: bytes, enc: str) -> bool:
    """BOM 없는 UTF-16 후보가 실제로 글자 같은지(제어 문자가 거의 없는지) 확인한다."""
    s = head[: len(head) // 2 * 2].decode(enc, errors="replace")
    if not s:
        return False
    ctrl = sum(1 for ch in s if (ord(ch) < 32 and ch not in "\t\n\r\f") or ch == "�")
    return ctrl <= max(1, len(s) // 50)


def _detect_encoding(head: bytes) -> str:
    """utf-8 → utf-16 → cp949 순서로 판정하고 모두 실패하면 latin-1."""
    if head.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    if len(head) >= 4:
        half = len(head) // 2
        even, odd = head[0::2].count(0), head[1::2].count(0)
        if odd > half * 0.4 and even < half * 0.1 and _utf16_plausible(head, "utf-16-le"):
            return "utf-16-le"
        if even > half * 0.4 and odd < half * 0.1 and _utf16_plausible(head, "utf-16-be"):
            return "utf-16-be"
    for enc in ("utf-8", "cp949"):
        if _decoder_ok(head, enc):
            return enc
    return "latin-1"


def _is_textlike(head: bytes) -> bool:
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return True
    if b"\x00" in head:
        enc = _detect_encoding(head)
        return enc in ("utf-16-le", "utf-16-be")
    if _decoder_ok(head, "utf-8"):
        return True
    ctrl = sum(1 for b in head if b < 32 and b not in (9, 10, 13, 12))
    return ctrl <= max(1, len(head) // 50)


def _head_text(head: bytes) -> str:
    return head.decode(_detect_encoding(head), errors="replace").lstrip("﻿")


def detect_kind(name: str, head: bytes) -> str:
    low = name.lower()
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if low.endswith(("-wal", "-shm")) or head[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
        return "binary"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    if low.endswith((".tar", ".tar.gz", ".tgz")) and head[:2] in (b"\x1f\x8b",):
        return "tar"
    if not head:
        return "text"
    if not _is_textlike(head):
        return "binary"
    txt = _head_text(head)
    stripped = txt.lstrip()
    if low.endswith((".jsonl", ".ndjson")):
        return "jsonl"
    if low.endswith(".xml") or stripped.startswith("<?xml") or stripped.startswith("<map"):
        return "xml"
    starts_json = bool(stripped) and stripped[0] in "{["
    if ".json" in low or (not os.path.splitext(low)[1] and starts_json):
        if starts_json:
            lines = [ln for ln in txt.split("\n") if ln.strip()]
            if len(lines) >= 3 and all(_loads_obj(ln) for ln in lines[:2]):
                return "jsonl"
            return "json"
        return "text"
    return "text"


def _loads_obj(s: str) -> bool:
    try:
        return isinstance(json.loads(s), dict)
    except ValueError:
        return False


def _read_head(p: Path, n: int = 4096) -> bytes:
    try:
        with open(p, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


# ---------------------------------------------------------------- 파일 읽기 보조
_LINES_CACHE: "OrderedDict[tuple, tuple]" = OrderedDict()
MAX_TEXT_BYTES = 512 * 1024 * 1024


def _decode_lines(data: bytes) -> tuple[list[str], str]:
    enc = _detect_encoding(data[:262144])
    text = data.decode(enc, errors="replace")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines], enc


def _lines_of(p: Path) -> tuple[list[str], str]:
    st = p.stat()
    if st.st_size > MAX_TEXT_BYTES:
        raise ValueError(f"파일이 너무 커서 텍스트로 열 수 없음: {st.st_size} 바이트")
    key = (str(p), st.st_mtime_ns, st.st_size)
    if key in _LINES_CACHE:
        _LINES_CACHE.move_to_end(key)
        return _LINES_CACHE[key]
    res = _decode_lines(p.read_bytes())
    _LINES_CACHE[key] = res
    while len(_LINES_CACHE) > 3:
        _LINES_CACHE.popitem(last=False)
    return res


def _cut(s: str, n: int = LINE_MAX) -> tuple[str, bool]:
    return (s[:n], True) if len(s) > n else (s, False)


def _jsafe(v, n: int = 4000):
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return f"<BLOB {len(b)} B: {b[:32].hex()}{'…' if len(b) > 32 else ''}>"
    if isinstance(v, str) and len(v) > n:
        return v[:n] + "…"
    return v


# ---------------------------------------------------------------- SQLite 연결(사본·임시 이미지)
def _wal_info(db: Path):
    wal = Path(str(db) + "-wal")
    if wal.exists() and wal.stat().st_size > 32:
        return read_wal(wal), wal
    return None, None


@contextmanager
def _db_conn(db: Path, version: int | None = None):
    """DB 를 읽기 전용으로 연다. 유효한 WAL 커밋이 있으면 커밋 판 이미지(version 없으면 마지막 판)로, 없으면 사본으로 연다."""
    info, wal = _wal_info(db)
    if info is not None and info.commits:
        target = None
        for seq, _frame, img in iter_images(db, info):
            target = img
            if version is not None and seq == version:
                break
        else:
            if version is not None:
                raise ValueError(f"WAL 에 {version} 판이 없음(0..{len(info.commits)})")
        fd, tmp = tempfile.mkstemp(prefix="rcrecon_img_", suffix=".db")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(target)
            con = sqlite3.connect(f"file:{tmp}?mode=ro&immutable=1", uri=True)
            try:
                yield con
            finally:
                con.close()
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return
    if version not in (None, 0):
        raise ValueError("이 DB 에는 WAL 커밋 판이 없음")
    with sqlite_copy([db]) as con:
        yield con


def _qid(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _tables(con) -> list[tuple[str, str]]:
    cur = con.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    return [(r[0], r[1] or "") for r in cur.fetchall()]


def _wal_versions(db: Path) -> dict | None:
    info, wal = _wal_info(db)
    if info is None:
        return None
    versions = []
    if db.exists() and db.stat().st_size:
        versions.append({"version": 0, "frame": None, "label": "본 DB(WAL 적용 전)"})
    for i, fidx in enumerate(info.commits, 1):
        versions.append({"version": i, "frame": fidx, "label": f"커밋 {i}(프레임 {fidx})"})
    return {"summary": info.summary(), "versions": versions}


# ---------------------------------------------------------------- 경로 안전, tar
def _unsafe(rel: str) -> bool:
    if "\x00" in rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        return True
    return any(part == ".." for part in re.split(r"[\\/]", rel))


def _source(case: Case, tag: str) -> Source:
    for s in case.sources:
        if s.tag == tag:
            return s
    raise ValueError(f"사건에 없는 원본 태그: {tag}")


def _resolve(case: Case, tag: str, rel: str):
    """(Source, 실제 경로, tar 멤버 이름 또는 None). 원본 폴더 밖이면 ValueError."""
    src = _source(case, tag)
    base_rel, sep, member = rel.partition("!")
    if _unsafe(base_rel) or (sep and _unsafe(member)):
        raise ValueError(f"허용되지 않는 경로(.. 또는 절대 경로): {rel}")
    if src.tar_file:
        if base_rel.replace("\\", "/") != src.path.name:
            raise ValueError(f"원본 파일이 없음: {tag}:{base_rel}")
        root = Path(os.path.realpath(src.path.parent))
        p = Path(os.path.realpath(src.path))
    else:
        root = Path(os.path.realpath(src.path))
        p = Path(os.path.realpath(src.path / base_rel.replace("\\", "/")))
    if p != root and root not in p.parents:
        raise ValueError(f"원본 폴더 밖의 경로: {rel}")
    if not p.is_file():
        raise ValueError(f"원본 파일이 없음: {tag}:{base_rel}")
    return src, p, (member.replace("\\", "/") if sep else None)


def _member_sha(tf: tarfile.TarFile, m: tarfile.TarInfo) -> tuple[str, bytes]:
    h = hashlib.sha256()
    f = tf.extractfile(m)
    head = f.read(4096)
    h.update(head)
    while True:
        b = f.read(1 << 20)
        if not b:
            break
        h.update(b)
    return h.hexdigest().upper(), head


def _extract_group(tf: tarfile.TarFile, member: str, dest: Path) -> Path:
    """멤버를 임시 폴더에 쓴다(extractfile 로 읽어 쓰므로 tar 안 경로가 밖으로 나가지 않는다). DB 면 -wal, -shm 도 같이 쓴다."""
    names = {m.name: m for m in tf.getmembers() if m.isfile()}
    if member not in names:
        raise ValueError(f"tar 에 없는 멤버: {member}")
    base = posixpath.basename(member)
    out = dest / "member"
    out.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        n = member + suffix
        if n in names:
            (out / (base + suffix)).write_bytes(tf.extractfile(names[n]).read())
    return out / base


def _loc_base(loc: str) -> tuple[str, bool]:
    """사건 loc 에서 tar 멤버를 가리키는 이름(또는 테이블 이름)을 꺼낸다. '#wal' 이면 -wal 도 같이 본다."""
    s = loc[4:] if loc.startswith("tar:") else loc
    wal = "#wal" in s
    return re.split(r"[#:]", s, 1)[0], wal


def _name_match(member_base: str, b: str) -> bool:
    if member_base == b or member_base.endswith(b):
        return True
    if "." in b:
        stem, ext = b.split(".", 1)
        if len(stem) >= 4 and member_base.startswith(stem) and member_base.endswith("." + ext):
            return True
    return False


def _tar_events_by_member(tar_path: Path, evs: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    if not evs:
        return out
    with tarfile.open(tar_path) as tf:
        files = [m for m in tf.getmembers() if m.isfile()]
        unresolved = []
        for ev in evs:
            b, wal = _loc_base(ev["source_ref"]["loc"])
            names = []
            if wal:   # WAL 요약은 -wal 멤버에 붙이고, 없으면 본 DB 에 붙인다
                names = [m.name for m in files if _name_match(posixpath.basename(m.name), b + "-wal")]
            if not names:
                names = [m.name for m in files if _name_match(posixpath.basename(m.name), b)]
            if names:
                for n in names:
                    out.setdefault(n, []).append(ev)
            else:
                unresolved.append((ev, b))
        if unresolved:
            tables = {}
            tmp = Path(tempfile.mkdtemp(prefix="rcrecon_tar_"))
            try:
                for m in files:
                    if posixpath.basename(m.name).endswith(("-wal", "-shm")) or m.size < 512 or m.size > 200 * 1024 * 1024:
                        continue
                    if tf.extractfile(m).read(16) != b"SQLite format 3\x00":
                        continue
                    try:
                        dbp = _extract_group(tf, m.name, tmp / hashlib.md5(m.name.encode()).hexdigest())
                        with _db_conn(dbp) as con:
                            tables[m.name] = {t for t, _ in _tables(con)}
                    except (sqlite3.DatabaseError, ValueError, OSError):
                        continue
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            for ev, b in unresolved:
                for n, t in tables.items():
                    if b in t:
                        out.setdefault(n, []).append(ev)
    return out


def _events_of(case: Case, events_path, tag: str, rel: str) -> list[dict]:
    """파일(또는 tar 멤버)에서 나온 사건."""
    _, by_file = _load_events(events_path)
    base_rel, sep, member = rel.partition("!")
    evs = by_file.get((tag, _norm_rel(base_rel)), [])
    if not sep:
        return list(evs)
    src, p, mem = _resolve(case, tag, rel)
    return list(_tar_events_by_member(p, evs).get(mem, []))


# ---------------------------------------------------------------- 지표 적용
class _Blob:
    """파일 또는 tar 멤버의 내용 접근자."""

    def __init__(self, name: str, path: Path | None = None, data: bytes | None = None):
        self.name, self.path, self._data, self._lines = name, path, data, None

    def data(self) -> bytes:
        if self._data is None:
            self._data = self.path.read_bytes()
        return self._data

    def lines(self) -> list[str]:
        if self.path is not None:
            return _lines_of(self.path)[0]
        if self._lines is None:
            self._lines = _decode_lines(self._data)[0]
        return self._lines


def _excerpt(line: str, m) -> str:
    if len(line) <= 300:
        return line
    return "…" + line[max(0, m.start() - 100): m.end() + 100] + "…"


def _json_paths(obj, parts: list[str], prefix: str = "$"):
    if not parts:
        yield prefix, obj
        return
    head, rest = parts[0], parts[1:]
    if head == "*":
        items = obj.items() if isinstance(obj, dict) else enumerate(obj) if isinstance(obj, list) else []
        for k, v in items:
            yield from _json_paths(v, rest, f"{prefix}.{k}" if isinstance(obj, dict) else f"{prefix}[{k}]")
    elif isinstance(obj, dict) and head in obj:
        yield from _json_paths(obj[head], rest, f"{prefix}.{head}")


def _expect_ok(val, expect) -> bool:
    if expect is None:
        return True
    if expect == "nonempty":
        return val not in (None, "", [], {}, False)
    if expect is True:
        return val is True
    if expect == "rows>0":
        return True
    return val == expect


def _preview(v, n: int = 120) -> str:
    s = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
    return s if len(s) <= n else s[:n] + "…"


def _hit(ind: dict, **kw) -> dict:
    h = {"id": ind["id"], "kind": "indicator", "line": None, "loc": "", "key": None, "value": None, "text": "",
         "meaning": ind.get("meaning", ""), "basis": list(ind.get("basis", [])),
         "candidate": ind.get("verified") is False or bool(ind.get("candidate")), "match_type": ind.get("match_type", "")}
    h.update(kw)
    if h["candidate"] and "후보" not in h["meaning"]:
        h["meaning"] += " (후보 지표: 확인 전)"
    return h


def _apply_one(ind: dict, kind: str, blob: _Blob, cap: int) -> list[dict]:
    mt, match = ind.get("match_type"), ind.get("match", "")
    hits: list[dict] = []
    if mt == "regex":
        if kind not in ("text", "jsonl", "json", "xml"):
            return hits
        rx = re.compile(match)
        for i, line in enumerate(blob.lines(), 1):
            m = rx.search(line)
            if m:
                hits.append(_hit(ind, line=i, loc=f"L{i}", text=_excerpt(line, m)))
                if len(hits) >= cap:
                    break
    elif mt == "json_key":
        if kind != "json":
            return hits
        try:
            obj = json.loads(blob.data().decode(_detect_encoding(blob.data()[:4096]), errors="replace").lstrip("﻿"))
        except ValueError:
            return hits
        parts = match[2:].split(".") if match.startswith("$.") else [match]
        leaf = next((p for p in reversed(parts) if p != "*"), "")
        lines = blob.lines()
        for path, val in _json_paths(obj, parts):
            if not _expect_ok(val, ind.get("expect")):
                continue
            ln = next((i for i, s in enumerate(lines, 1) if f'"{leaf}"' in s), None)
            hits.append(_hit(ind, line=ln, loc=f"L{ln}" if ln else path, key=path, value=_preview(val)))
            if len(hits) >= 50:
                break
    elif mt == "path_exists":
        if blob.name == match or blob.name.endswith("/" + match):
            hits.append(_hit(ind, loc="(파일 있음)", key=match))
    elif mt == "tar_bytes":
        rx = re.compile(match)
        text = blob.data().decode("latin-1")
        seen: dict[str, list] = {}
        for m in rx.finditer(text):
            seen.setdefault(m.group(0), [m.start(), 0])[1] += 1
        for val, (off, n) in list(seen.items())[:cap]:
            hits.append(_hit(ind, loc=f"offset=0x{off:x}", key=ind.get("table"), value=val, text=f"{n}회 나타남"))
    elif mt == "sqlite_count":
        if kind != "sqlite" or blob.path is None:
            return hits
        try:
            with _db_conn(blob.path) as con:
                n = int(con.execute(ind.get("sql") or match).fetchone()[0] or 0)
        except sqlite3.DatabaseError:
            return hits
        if n > 0:
            hits.append(_hit(ind, loc="sql", key=ind.get("sql") or match, value=str(n), text=f"조건에 맞는 행 {n}개"))
    elif mt in ("sqlite_table", "sqlite_column", "sqlite_text"):
        if kind != "sqlite" or blob.path is None:
            return hits
        hits = _apply_sqlite(ind, blob.path, cap)
    return hits


def _apply_sqlite(ind: dict, path: Path, cap: int) -> list[dict]:
    mt, match = ind["match_type"], ind["match"]
    hits: list[dict] = []
    try:
        with _db_conn(path) as con:
            tabs = [t for t, _ in _tables(con)]
            if mt == "sqlite_table":
                if match in tabs:
                    n = con.execute(f"SELECT COUNT(*) FROM {_qid(match)}").fetchone()[0]
                    if n > 0 or ind.get("expect") != "rows>0":
                        hits.append(_hit(ind, loc=f"{match}:rows={n}", key=match, value=str(n)))
            elif mt == "sqlite_column":
                tbl, _, col = match.partition(".")
                if tbl in tabs:
                    cur = con.execute(f"SELECT rowid, {_qid(col)} FROM {_qid(tbl)}")
                    for rid, v in cur.fetchall():
                        if _expect_ok(v, ind.get("expect")):
                            hits.append(_hit(ind, loc=f"{tbl}:rowid={rid}", key=f"{tbl}.{col}", value=_preview(v)))
                            if len(hits) >= cap:
                                break
            else:
                rx = re.compile(match)
                for t in tabs:
                    try:
                        cols = [r[1] for r in con.execute(f"PRAGMA table_info({_qid(t)})")]
                        cur = con.execute(f"SELECT rowid, * FROM {_qid(t)}")
                    except sqlite3.DatabaseError:
                        continue
                    for row in cur:
                        for c, v in zip(cols, row[1:]):
                            if isinstance(v, (str, bytes)):
                                s = v if isinstance(v, str) else v.decode("latin-1")
                                m = rx.search(s)
                                if m:
                                    hits.append(_hit(ind, loc=f"{t}:rowid={row[0]}", key=c, text=_excerpt(s, m)))
                                    break
                        if len(hits) >= cap:
                            break
                    if len(hits) >= cap:
                        break
    except (sqlite3.DatabaseError, ValueError, OSError):
        return hits
    return hits


def _indicators_for(cats: list[dict], art_ids: set[str]) -> list[dict]:
    out = []
    for cat in cats:
        for ind in cat.get("rc_indicators", []):
            if ind.get("artifact") in art_ids:
                out.append(ind)
    for h in BUILTIN_HINTS:
        if art_ids.intersection(h["artifacts"]):
            out.append({"id": h["id"], "artifact": None, "match_type": h["kind"], "match": h["match"],
                        "meaning": h["meaning"], "basis": h["basis"], "candidate": h["candidate"]})
    return out


def _apply_indicators(inds: list[dict], kind: str, blob: _Blob, specific: bool) -> list[dict]:
    hits = []
    for ind in inds:
        sub = ind.get("file") or ind.get("file_glob")
        if sub:
            # 지표가 아티팩트 폴더 안의 특정 하위 파일을 가리킨다(정의 파일 2026-11-14.1)
            if not fnmatch.fnmatch(blob.name.lower(), sub.replace("\\", "/").rsplit("/", 1)[-1].lower()):
                continue
        elif not specific and ind.get("match_type") == "regex" and ind.get("scan") != "full":
            continue   # 디렉터리 하위로만 대응된 파일에는 정규식 지표를 적용하지 않는다(무관한 큰 파일 방지)
        try:
            hits.extend(_apply_one(ind, kind, blob, HITS_PER_INDICATOR))
        except (re.error, OSError, ValueError):
            continue
    return hits


# ---------------------------------------------------------------- 색인
def _entry(tag, rel, device, size, sha, kind, matches, matcher, evs, present, parent=None, member=None) -> dict:
    art_id = matches[0][2] if matches else None
    specific = bool(matches) and matches[0][0] == 2
    prod = None
    if art_id:
        prod = matcher.arts[art_id]["_product"]
    if evs and (not prod or prod == ""):
        cnt = defaultdict(int)
        for e in evs:
            cnt[e["product"]] += 1
        prod = max(cnt, key=cnt.get)
    if not prod:
        prod = "미상"
    rc_evs = [e for e in evs if _is_rc_event(e)]
    return {
        "tag": tag, "rel": rel, "device": device, "product": prod, "artifact_id": art_id, "category": _category(art_id),
        "size": size, "sha256": sha, "kind": kind, "parser": sorted({e["source_type"] for e in evs}),
        "event_count": len(evs), "rc_hits": 0, "rc_event_count": len(rc_evs), "hidden": False,
        "present": present, "parent": parent, "member": member, "_specific": specific,
        "_art_ids": [m[2] for m in matches],
    }


def build_index(case: Case, events_path, catalogs=None) -> list[dict]:
    """사건의 모든 원본 파일(과 tar 멤버)의 색인 항목 목록."""
    cats = _norm_catalogs(catalogs)
    matcher = _Matcher(cats)
    _, by_file = _load_events(events_path)
    out: list[dict] = []
    for src in case.sources:
        for rel, row in src.files():
            p = src.file_path(rel)
            present = p.is_file()
            try:
                size = int(row.get("size") or (p.stat().st_size if present else 0))
            except ValueError:
                size = 0
            head = _read_head(p) if present else b""
            kind = detect_kind(p.name, head) if present else detect_kind(p.name, b"")
            vrel = rel.replace("/", "\\")
            matches = matcher.match(src.device, vrel)
            evs = by_file.get((src.tag, _norm_rel(rel)), [])
            ent = _entry(src.tag, rel, src.device, size, row.get("sha256", "") or "", kind, matches, matcher, evs, present)
            if src.orig:
                ent["orig"] = src.display_path(rel)     # 원본 배치 수집본: 화면에는 원래 Windows 경로를 보인다
            inds = _indicators_for(cats, set(ent["_art_ids"]))
            if inds and present and kind != "tar" and size <= MAX_TEXT_BYTES:
                if ent["_specific"] or (kind in ("text", "jsonl", "json", "xml") and size <= 20 * 1024 * 1024):
                    ent["rc_hits"] = len(_apply_indicators(inds, kind, _Blob(p.name, path=p), ent["_specific"]))
            out.append(ent)
            if kind == "tar" and present:
                out.extend(_index_tar(src, rel, p, ent, matcher, cats, evs))
    for ent in out:
        spec = ent.pop("_specific")
        ent.pop("_art_ids")
        ent["hidden"] = bool(ent["event_count"] == 0 and not spec and _is_cache_like(ent["rel"]))
    return out


def _index_tar(src: Source, tar_rel: str, tar_path: Path, parent: dict, matcher, cats, tar_evs) -> list[dict]:
    res = []
    try:
        by_member = _tar_events_by_member(tar_path, tar_evs)
        with tarfile.open(tar_path) as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                sha, head = _member_sha(tf, m)
                kind = detect_kind(posixpath.basename(m.name), head)
                vrel = f"{tar_rel.replace('/', chr(92))}!{m.name}"
                matches = matcher.match(src.device, vrel)
                evs = by_member.get(m.name, [])
                ent = _entry(src.tag, f"{tar_rel}!{m.name}", src.device, m.size, sha, kind, matches, matcher, evs, True,
                             parent=tar_rel, member=m.name)
                inds = _indicators_for(cats, set(ent["_art_ids"]))
                if inds and ent["_specific"] and m.size <= 64 * 1024 * 1024:
                    data = tf.extractfile(m).read()
                    ent["rc_hits"] = len(_apply_indicators(inds, kind, _Blob(m.name, data=data), True))
                res.append(ent)
    except (tarfile.TarError, OSError):
        pass
    return res


# ---------------------------------------------------------------- 원본 보기
def view_raw(case: Case, tag: str, rel: str, mode: str = "auto", offset: int = 0, limit: int = 200, **opts) -> dict:
    """원본 보기. mode: auto, text, jsonl, json, sqlite, xml, tar, hex(binary). 잘못된 경로는 ValueError."""
    src, p, member = _resolve(case, tag, rel)
    offset, limit = max(0, int(offset)), max(1, int(limit))
    mode = {"binary": "hex"}.get(mode, mode)
    if member is None:
        res = _view_path(p, mode, offset, limit, opts, rel_for_tar=rel)
        res.update({"tag": tag, "rel": rel, "sha256": src.sha256_of(rel.replace("/", "\\"))})
        return res
    tmp = Path(tempfile.mkdtemp(prefix="rcrecon_view_"))
    try:
        with tarfile.open(p) as tf:
            fp = _extract_group(tf, member, tmp)
        res = _view_path(fp, mode, offset, limit, opts, rel_for_tar=rel)
        res.update({"tag": tag, "rel": rel, "sha256": hashlib.sha256(fp.read_bytes()).hexdigest().upper()})
        return res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _view_path(p: Path, mode: str, offset: int, limit: int, opts: dict, rel_for_tar: str) -> dict:
    size = p.stat().st_size
    head = _read_head(p)
    kind = detect_kind(p.name, head)
    use = {"hex": "binary"}.get(mode, mode)
    if use == "auto":
        use = kind
    if use not in KINDS:
        raise ValueError(f"알 수 없는 보기 방식: {mode}")
    base = {"kind": kind, "mode": use, "size": size, "name": p.name}
    fn = {"text": _view_text, "jsonl": _view_jsonl, "json": _view_json, "sqlite": _view_sqlite,
          "xml": _view_xml, "tar": _view_tar, "binary": _view_binary}[use]
    if use == "tar":
        base.update(fn(p, offset, limit, opts, rel_for_tar))
    else:
        base.update(fn(p, offset, limit, opts))
    return base


def _page_start(offset: int, limit: int, opts: dict) -> int:
    ln = opts.get("line")
    if ln:
        return max(0, int(ln) - 1 - limit // 3)
    return offset


def _view_text(p: Path, offset: int, limit: int, opts: dict) -> dict:
    lines, enc = _lines_of(p)
    offset = _page_start(offset, limit, opts)
    out = []
    for i in range(offset, min(len(lines), offset + limit)):
        t, cut = _cut(lines[i])
        out.append({"no": i + 1, "text": t, "truncated": cut, "length": len(lines[i])})
    return {"encoding": enc, "total_lines": len(lines), "offset": offset, "limit": limit, "lines": out,
            "has_more": offset + limit < len(lines), "focus_line": opts.get("line")}


_SUMMARY_KEYS = ("type", "subtype", "operation", "event", "kind", "role", "timestamp", "time", "ts", "uuid", "id")


def _summarize(rec) -> tuple[dict, list]:
    if not isinstance(rec, dict):
        return {"type": type(rec).__name__}, []
    s = {k: rec[k] for k in _SUMMARY_KEYS if k in rec and isinstance(rec[k], (str, int, float, bool))}
    for sub in ("payload", "message", "item"):
        v = rec.get(sub)
        if isinstance(v, dict):
            for k in ("type", "role"):
                if isinstance(v.get(k), str):
                    s[f"{sub}.{k}"] = v[k]
    return s, list(rec.keys())


def _view_jsonl(p: Path, offset: int, limit: int, opts: dict) -> dict:
    lines, enc = _lines_of(p)
    offset = _page_start(offset, limit, opts)
    recs = []
    for i in range(offset, min(len(lines), offset + limit)):
        raw = lines[i]
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
            summ, keys = _summarize(obj)
            valid = True
        except ValueError:
            summ, keys, valid = {}, [], False
        t, cut = _cut(raw)
        recs.append({"no": i + 1, "valid": valid, "summary": summ, "keys": keys, "raw": t, "truncated": cut, "length": len(raw)})
    return {"encoding": enc, "total_lines": len(lines), "offset": offset, "limit": limit, "records": recs,
            "has_more": offset + limit < len(lines), "focus_line": opts.get("line")}


def _pretty_page(text: str, offset: int, limit: int) -> dict:
    lines = text.split("\n")
    out = []
    for i in range(offset, min(len(lines), offset + limit)):
        t, cut = _cut(lines[i])
        out.append({"no": i + 1, "text": t, "truncated": cut})
    return {"total_lines": len(lines), "offset": offset, "limit": limit, "lines": out, "has_more": offset + limit < len(lines)}


def _view_json(p: Path, offset: int, limit: int, opts: dict) -> dict:
    if p.stat().st_size > 64 * 1024 * 1024:
        r = _view_text(p, offset, limit, opts)
        r["note"] = "64MB 를 넘어 정리하지 않고 텍스트로 보임"
        return r
    data = p.read_bytes()
    try:
        obj = json.loads(data.decode(_detect_encoding(data[:4096]), errors="replace").lstrip("﻿"))
    except ValueError as e:
        r = _view_text(p, offset, limit, opts)
        r["note"] = f"JSON 해석 실패({e}), 텍스트로 보임"
        return r
    top = list(obj.keys()) if isinstance(obj, dict) else [f"[{len(obj)}개 항목]"] if isinstance(obj, list) else []
    res = _pretty_page(json.dumps(obj, ensure_ascii=False, indent=2), offset, limit)
    res.update({"top_keys": top, "json_type": type(obj).__name__})
    return res


def _xml_rows(root) -> list[dict]:
    rows = []
    if root.tag == "map":
        for ch in root:
            val = ch.get("value")
            if val is None:
                if len(ch):
                    val = ", ".join((c.get("value") or c.text or "") for c in ch)
                else:
                    val = ch.text or ""
            rows.append({"key": ch.get("name", ch.tag), "type": ch.tag, "value": _jsafe(val)})
    else:
        def walk(el, path):
            name = el.get("name")
            here = f"{path}/{el.tag}" + (f"[{name}]" if name else "")
            if len(el) == 0:
                rows.append({"key": here, "type": el.tag, "value": _jsafe((el.text or "").strip() or el.get("value") or "")})
            for c in el:
                walk(c, here)
        walk(root, "")
    return rows[:2000]


def _view_xml(p: Path, offset: int, limit: int, opts: dict) -> dict:
    data = p.read_bytes()
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        r = _view_text(p, offset, limit, opts)
        r["note"] = f"XML 해석 실패({e}), 텍스트로 보임"
        return r
    ET.indent(root)
    res = _pretty_page(ET.tostring(root, encoding="unicode"), offset, limit)
    rows = _xml_rows(root)
    res.update({"root": root.tag, "table": rows, "table_total": len(rows)})
    return res


def _cell_rows(cur, n: int) -> list[list]:
    return [[_jsafe(v) for v in r] for r in cur.fetchmany(n)]


def _view_sqlite(p: Path, offset: int, limit: int, opts: dict) -> dict:
    version = opts.get("version")
    version = int(version) if version not in (None, "") else None
    table = opts.get("table")
    res: dict = {"wal": _wal_versions(p), "version": version, "table": table}
    try:
        with _db_conn(p, version) as con:
            tabs = _tables(con)
            names = [t for t, _ in tabs]
            if not table:
                lst = []
                for name, sql in tabs:
                    try:
                        n = con.execute(f"SELECT COUNT(*) FROM {_qid(name)}").fetchone()[0]
                    except sqlite3.DatabaseError:
                        n = None
                    cols = [r[1] for r in con.execute(f"PRAGMA table_info({_qid(name)})")]
                    lst.append({"name": name, "rows": n, "columns": cols, "schema": sql})
                res["tables"] = lst
                return res
            if table not in names:
                if version is not None and res["wal"] is not None:
                    res.update({"columns": [], "rows": [], "total_rows": 0, "offset": offset, "limit": limit,
                                "has_more": False, "note": "그 판에는 이 테이블이 아직 없음"})
                    return res
                raise ValueError(f"테이블이 없음: {table}")
            total = con.execute(f"SELECT COUNT(*) FROM {_qid(table)}").fetchone()[0]
            try:
                cur = con.execute(f"SELECT rowid AS rowid, * FROM {_qid(table)} LIMIT ? OFFSET ?", (limit, offset))
            except sqlite3.DatabaseError:
                cur = con.execute(f"SELECT * FROM {_qid(table)} LIMIT ? OFFSET ?", (limit, offset))
            cols = [c[0] for c in cur.description]
            res.update({"columns": cols, "rows": _cell_rows(cur, limit), "total_rows": total, "offset": offset,
                        "limit": limit, "has_more": offset + limit < total})
            return res
    except sqlite3.DatabaseError as e:
        raise ValueError(f"SQLite 를 열 수 없음: {e}")


def _view_tar(p: Path, offset: int, limit: int, opts: dict, rel: str) -> dict:
    items = []
    with tarfile.open(p) as tf:
        ms = tf.getmembers()
        total = len(ms)
        for m in ms[offset: offset + limit]:
            typ = "dir" if m.isdir() else "file" if m.isfile() else "link" if (m.issym() or m.islnk()) else "other"
            ent = {"name": m.name, "path": f"{rel.split('!', 1)[0]}!{m.name}", "size": m.size, "type": typ,
                   "mtime": datetime.fromtimestamp(m.mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            if typ == "file":
                ent["kind"] = detect_kind(posixpath.basename(m.name), tf.extractfile(m).read(4096))
            items.append(ent)
    return {"total_members": total, "offset": offset, "limit": limit, "members": items, "has_more": offset + limit < total}


def _view_binary(p: Path, offset: int, limit: int, opts: dict) -> dict:
    limit = min(limit, 65536)
    size = p.stat().st_size
    with open(p, "rb") as f:
        f.seek(min(offset, size))
        data = f.read(limit)
    rows = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        rows.append({"offset": f"{offset + i:08x}", "hex": " ".join(f"{b:02x}" for b in chunk),
                     "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)})
    res = {"total_size": size, "offset": offset, "limit": limit, "rows": rows, "has_more": offset + limit < size}
    if p.name.lower().endswith("-wal"):
        info = read_wal(p)
        res["wal"] = {"summary": info.summary(), "commits": info.commits}
    return res


# ---------------------------------------------------------------- 가공 보기
def _natural(s: str):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s)]


def _attr_summary(attrs: dict, n: int = 6) -> str:
    parts = []
    for k, v in attrs.items():
        if k == "raw_kind" or v in (None, ""):
            continue
        s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        parts.append(f"{k}={s[:60]}{'…' if len(s) > 60 else ''}")
        if len(parts) >= n:
            break
    return "; ".join(parts)


# 사건 종류의 한국어 이름과 묶음(해석 보기의 필터·색에 쓴다)
EVENT_GROUPS = ("수명주기", "입력", "승인", "실행", "결과", "연결·기기", "기타")
EVENT_LABELS: dict[str, tuple[str, str]] = {
    "rc_enabled": ("원격 제어 켬", "수명주기"), "rc_serving": ("원격 세션 받기 상태", "수명주기"),
    "rc_registered": ("원격 환경 등록", "수명주기"), "rc_folder_added": ("휴대폰 시작 허용 폴더 추가", "수명주기"),
    "rc_paired": ("페어링", "수명주기"), "rc_revoked": ("페어링 해제", "수명주기"),
    "session_started": ("세션 시작", "수명주기"), "session_ended": ("세션 종료", "수명주기"),
    "session_admitted_remote": ("원격 요청으로 세션 생성", "수명주기"), "session_bridge_connected": ("세션이 원격 브리지에 연결", "수명주기"),
    "app_quit": ("앱 종료", "수명주기"), "app_foreground": ("앱이 앞으로 나옴", "수명주기"),
    "user_prompt": ("사용자 프롬프트", "입력"), "prompt_enqueued": ("프롬프트 대기열 등록", "입력"),
    "prompt_dequeued": ("프롬프트 대기열 꺼냄", "입력"), "prompt_removed": ("프롬프트 대기열 제거", "입력"),
    "turn_started": ("턴 시작", "입력"), "local_input_logged": ("PC 화면 입력 로그", "입력"),
    "local_input_marker": ("PC 입력창 입력 표지", "입력"), "local_input_draft": ("PC 입력창 초안", "입력"),
    "remote_send_recorded": ("휴대폰 앱 전송 기록", "입력"), "app_server_request": ("앱 서버 요청", "입력"),
    "permission_requested": ("권한 요청", "승인"), "permission_resolved": ("권한 응답", "승인"),
    "uac_consent": ("UAC 동의", "승인"), "elevated_process": ("관리자 권한 프로세스", "승인"),
    "computer_use_granted": ("컴퓨터 사용 허용", "승인"), "allowlist_granted": ("허용 목록 추가(웹 출처·앱)", "승인"),
    "tool_call": ("도구 호출", "실행"), "tool_result": ("도구 실행 결과", "실행"), "process_created": ("프로세스 생성", "실행"),
    "file_event": ("파일 변경", "실행"), "network_conn": ("네트워크 연결", "실행"), "dns_query": ("DNS 조회", "실행"),
    "subagent_started": ("하위 에이전트 시작", "실행"), "scheduled_task_created": ("예약 작업 생성", "실행"),
    "assistant_message": ("에이전트 응답", "결과"), "session_preview_cached": ("휴대폰 세션 미리보기", "결과"),
    "session_state_cached": ("휴대폰 세션 상태", "결과"), "notification_posted": ("알림 표시", "결과"),
    "remote_thread_cached": ("휴대폰 원격 스레드 캐시", "결과"), "remote_thread_turn_cached": ("휴대폰 원격 스레드 턴", "결과"),
    "remote_client_seen": ("원격 클라이언트 연결", "연결·기기"), "remote_host_saved": ("휴대폰에 저장된 호스트", "연결·기기"),
    "remote_reconnect": ("휴대폰 원격 재연결", "연결·기기"), "client_connection_opened": ("앱 서버 연결 생성", "연결·기기"),
    "remote_session_listed": ("서버 원격 세션 목록 행", "연결·기기"),
    "source_coverage": ("원본 수집 범위", "기타"), "other": ("기타 기록", "기타"),
}
PARSED_ATTR_MAX = 400


def _attr_full(attrs: dict) -> dict:
    """해석 보기용 속성 전체(값은 PARSED_ATTR_MAX 자까지, 묶음 값은 JSON 문자열)."""
    out = {}
    for k, v in attrs.items():
        if v in (None, "") or k == "raw_kind":
            continue
        sv = v if isinstance(v, (str, int, float, bool)) else json.dumps(v, ensure_ascii=False)
        if isinstance(sv, str) and len(sv) > PARSED_ATTR_MAX:
            sv = sv[:PARSED_ATTR_MAX] + "…"
        out[k] = sv
        if len(out) >= 60:
            break
    return out


def view_parsed(case: Case, events_path, tag: str, rel: str) -> dict:
    """그 파일(또는 tar 멤버)에서 나온 사건을 시각순으로. loc 은 원본 보기와 맞물리는 값 그대로."""
    evs = _events_of(case, events_path, tag, rel)
    evs.sort(key=lambda e: (e["ts_utc"] == "", e["ts_utc"], _natural(e["source_ref"]["loc"])))
    rows, counts = [], defaultdict(int)
    for e in evs:
        loc = e["source_ref"]["loc"]
        a = e.get("attrs") or {}
        mline = re.match(r"^L(\d+)", loc)
        mrow = re.search(r"rowid=(\d+)", loc)
        counts[e["event"]] += 1
        rows.append({
            "eid": e["eid"], "ts_utc": e["ts_utc"], "ts_raw": e["ts_raw"], "event": e["event"], "raw_kind": a.get("raw_kind"),
            "source_type": e["source_type"], "device": e["device"], "product": e["product"], "loc": loc,
            "line": int(mline.group(1)) if mline else None, "row": int(mrow.group(1)) if mrow else None,
            "keys": e.get("keys") or {}, "attrs_summary": _attr_summary(a), "rc": _is_rc_event(e),
            "label": EVENT_LABELS.get(e["event"], (e["event"], "기타"))[0], "group": EVENT_LABELS.get(e["event"], ("", "기타"))[1],
            "meaning": _meaning_or_none(e), "attrs": _attr_full(a), "ts_basis": e.get("ts_basis") or ""})
    return {"tag": tag, "rel": rel, "count": len(rows), "by_event": dict(counts), "events": rows, "groups": list(EVENT_GROUPS)}


def _neutral(text: str) -> str:
    """판단 문구('수준 2', '(수준 2·3, ...)' 등)를 뺀 설명. ③ 아티팩트 분석은 사실만 보이고 판단은 ④ 가 한다."""
    t = re.sub(r"\s*\((?:[^()]*?)?수준[^()]*\)", "", text)
    t = re.sub(r"[,·]?\s*수준\s*\d(?:[·~,]\s*\d)*\s*(?:근거|지표)?", "", t)
    return re.sub(r"\s{2,}", " ", t).strip()


def _meaning_or_none(ev: dict):
    m, basis = _meaning(ev, "")
    if not basis and m.startswith("원격 제어와 관련된 사건(의미 설명 표에 없음"):
        return None
    return {"text": _neutral(m), "basis": basis}


# ---------------------------------------------------------------- 강조
def rc_highlights(case: Case, events_path, tag: str, rel: str, catalogs=None) -> list[dict]:
    """(가) 정의 파일 rc_indicators 적중 + (나) 원격 관련 사건. 줄 번호·행이 있으면 line/loc 으로 준다."""
    cats = _norm_catalogs(catalogs)
    matcher = _Matcher(cats)
    src, p, member = _resolve(case, tag, rel)
    base_rel = rel.partition("!")[0]
    vrel = base_rel.replace("/", "\\") + (f"!{member}" if member else "")
    matches = matcher.match(src.device, vrel)
    art_ids = {m[2] for m in matches}
    specific = bool(matches) and matches[0][0] == 2
    hits: list[dict] = []
    inds = _indicators_for(cats, art_ids)
    if inds:
        if member is None:
            kind = detect_kind(p.name, _read_head(p))
            if kind != "tar":
                hits = _apply_indicators(inds, kind, _Blob(p.name, path=p), specific)
        else:
            with tarfile.open(p) as tf:
                m = next((x for x in tf.getmembers() if x.isfile() and x.name == member), None)
                if m is not None and m.size <= 64 * 1024 * 1024:
                    data = tf.extractfile(m).read()
                    kind = detect_kind(posixpath.basename(member), data[:4096])
                    hits = _apply_indicators(inds, kind, _Blob(member, data=data), True)
    for h in hits:
        h["section"] = "원본 지표 적중"
    for e in _events_of(case, events_path, tag, rel):
        key = _rc_key(e)
        if key is None:
            continue
        text, basis = _meaning(e, key)
        loc = e["source_ref"]["loc"]
        mline = re.match(r"^L(\d+)", loc)
        hits.append({"id": key, "kind": "event", "section": "원격 관련 사건", "event": e["event"],
                     "raw_kind": (e.get("attrs") or {}).get("raw_kind"), "source_type": e["source_type"],
                     "eid": e["eid"], "ts_utc": e["ts_utc"], "line": int(mline.group(1)) if mline else None,
                     "loc": loc, "key": None, "value": None, "text": _detail(e), "meaning": text, "basis": basis,
                     "candidate": "후보" in text, "match_type": "event"})
    hits.sort(key=lambda h: (h["line"] is None, h["line"] or 0, h["kind"], _natural(h["loc"])))
    return hits


def rule_count(catalogs=None) -> dict:
    """강조에 쓰는 규칙 수(정의 파일 지표, 보조 규칙, 사건 의미 표 항목)."""
    cats = _norm_catalogs(catalogs)
    return {"indicators": sum(len(c.get("rc_indicators", [])) for c in cats), "builtin_hints": len(BUILTIN_HINTS),
            "event_meanings": len(EVENT_MEANINGS)}
