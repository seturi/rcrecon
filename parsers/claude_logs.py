"""Claude Desktop 로그 파서: main.log, remote-control.log (설계서 6.1절).

두 로그의 시각에는 시간대가 없다(KST). 사건 파일 timezones 의 파서 이름 키로 적용한다.
수집본 안의 위치는 manifest.csv 로 찾는다. 후보는 두 곳이다.
  localappdata_claude\\...\\logs\\<이름>.log
  pkg_AnthropicPBC.Claude_*\\LocalCache\\...\\logs\\<이름>.log
경로가 다른 같은 이름 파일은 각각 처리한다.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator

from parsers.base import Parser, Context, register

# ---------------------------------------------------------------------------
# 패턴 표 (실제 문구는 수집본 main.log / remote-control.log 에서 확인함)
# ---------------------------------------------------------------------------
# 공통 줄 머리: "2026-11-03 15:35:05[.540] [info] 본문"
LINE_HEAD = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) \[(\w+)\] (.*)$")

# 로그 위치: manifest 의 rel_path
LOG_LOCATION = r"^(?:localappdata_claude|pkg_(?:AnthropicPBC\.)?Claude_[^\\]+\\LocalCache)\\(?:.*\\)?logs\\{name}$"

# main.log
MAIN_SESSION_STARTED = re.compile(r"^Starting local session local_(?P<local>\S+) in (?P<cwd>.+)$")
MAIN_RC_VERDICT = re.compile(r"^\[rcAutoEnable\] verdict: (?P<rest>.*)$")
MAIN_RC_ENABLING = re.compile(r"^Enabling remote control for session local_(?P<local>\S+)\s*$")
MAIN_RC_URL = re.compile(r'^Remote control enabled: "https://claude\.ai/code/(?:session|cse)_(?P<cse>[^"/\s]+)"')
MAIN_BRIDGE_STATE = re.compile(r'^\[remote-control\] bridge_state: "(?P<state>[^"]*)"')
# 로컬 ID 와 원격 ID 를 함께 적은 줄. 어휘에 맞는 사건이 없어 other 로 남긴다(새 발견).
MAIN_RC_ATTACH = re.compile(
    r'^\[LocalSessionManager\] Remote Control attach for local_(?P<local>\S+) → (?P<result>\S+) '
    r'\(expected cse_(?P<cse>\S+), cli reported "(?:session|cse)_(?P<cli>[^"]+)"\)')
# 07 5.2절 추가 지표(규약 7.3절)
MAIN_SEND_MESSAGE = re.compile(
    r"^LocalSessions\.sendMessage: sessionId=local_(?P<local>[^\s,]+), messageLength=(?P<len>\d+)(?P<rest>.*)$")
MAIN_LOCAL_START = re.compile(r"^LocalSessions\.start:\s*$")
MAIN_STEER_FLUSH = re.compile(
    r"^\[LocalSessionManager\] flushed held steers \((?P<n>\d+) steer\(s\)\) for local_(?P<local>\S+)\s*$")
MAIN_POLL_WORK = re.compile(r"^\[sessions-api\] Poll received work: (?P<rest>.*)$")
MAIN_KEEP_AWAKE = re.compile(r"^\[keep-awake\] .*claims=(?P<claims>[^,)\s]+)")
# 09 2판(I-15, I-16, I-18)
MAIN_REG_ENV = re.compile(r"^\[sessions-api\] Registered environment: (?P<env>env_\S+)\s*$")
MAIN_ACK_WORK = re.compile(
    r"^\[sessions-api\] Acknowledging work (?:cse_|session_)(?P<cse>\S+) for environment (?P<env>env_\S+)\s*$")
MAIN_ENV_BRIDGE = re.compile(r"^\[sessions-api\] POST /v1/environments/bridge(?P<rest>.*)$")
MAIN_PERM_REQ = re.compile(
    r"^Emitted tool permission request (?P<req>\S+) for (?P<tool>\S+) in session local_(?P<local>\S+)\s*$")
MAIN_PERM_RESP = re.compile(
    r"^LocalSessions\.respondToToolPermission: requestId=(?P<req>[^,\s]+), decision=(?P<dec>[^,\s]+)(?P<rest>.*)$")
MAIN_PERM_MODE = re.compile(r"^\[permissionMode\] spawn local_(?P<local>\S+) (?P<rest>.*)$")
# 관련 단어가 있으나 사건이 아닌 것이 확인된 줄(unknown 으로 세지 않는다)
MAIN_RC_BENIGN = re.compile(
    r"^\[(?:bridge-ws|remote-tools-device|localMcpBridge|buddy|sessions-bridge|cliPluginBridge|"
    r"claude-in-chrome|sessions-api|keep-awake|rc-serve)\]"
    r"|^(?:Successfully run )?(?:Running )?onQuitCleanup: remote-control-serve")
# 관련 단어(대소문자 무시)
MAIN_RC_WORDS = re.compile(r"remote[ -]control|bridge|rcAuto|\brc\b|\[rc-", re.I)

# remote-control.log
RC_STATE = re.compile(r"^state (?P<a>\S+) → (?P<b>\S+) (?P<rest>.*)$")
RC_FOLDER_ADDED = re.compile(r"^folder added: (?P<cwd>.+)$")
RC_ADMITTED = re.compile(r"^admitted \((?P<mode>[^)]*)\) session=cse_(?P<cse>\S+)(?: .*?)?: (?P<cwd>.+)$")
RC_ATTACHED = re.compile(r"^attached \((?P<result>[^)]*)\) session=cse_(?P<cse>\S+) local=local_(?P<local>\S+)")
RC_QUIT = re.compile(r"^quit: (?P<rest>.*)$")
RC_SUMMARY = re.compile(r"^summary (?P<json>\{.*\})\s*$")
RC_REGISTERED = re.compile(r"^registered \((?P<mode>[^)]*)\) env=(?P<env>env_\S+)(?P<mid>.*?):\s+(?P<cwd>\S.*)$")
# 사건으로 만들지 않는 것이 확인된 줄
RC_BENIGN = re.compile(
    r"^(?:start identity=|no trust keys|intent |watch: |registered |session hold |"
    r"Remote Control start: |suspend: |"
    # 앱 종료·복원 뒤 정리 동작(09-1 6.2·13.2절). 스냅샷 복원 뒤 시계가 튀어 생긴 줄이라 시나리오 사실로 쓰지 않는다
    r"idle sweep: |stopping session \(|session ended \(|stopWork failed )")

KV = re.compile(r"(\w+)=(\S+)")
SUMMARY_KEYS = ("admitted", "register_ok", "polls")


def _kv(text: str) -> dict:
    out = {}
    for k, v in KV.findall(text):
        out[k] = {"true": True, "false": False}.get(v, v)
    return out


class _LogParser(Parser):
    product = "claude"
    device = "W"
    source_keys = ("win_full",)
    log_name = ""
    coverage = False   # True 이면 파일마다 source_coverage(첫 줄·마지막 줄 시각)를 낸다

    def find_logs(self, ctx: Context) -> list[str]:
        pat = re.compile(LOG_LOCATION.format(name=re.escape(self.log_name)), re.I)
        return sorted(rel for rel, _row in ctx.source.files() if pat.match(rel))

    def parse(self, ctx: Context) -> Iterator:
        rels = self.find_logs(ctx)
        if not rels:
            self.warn(f"{self.log_name}: manifest 에서 로그 위치를 찾지 못함")
        for rel in rels:
            p = ctx.source.file_path(rel)
            if not p.exists():
                self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                continue
            self.stats.files += 1
            tz_warned = False
            first = last = None   # (줄 번호, 원문 시각)
            with open(p, encoding="utf-8", errors="replace") as f:
                state = {}
                for n, line in enumerate(f, 1):
                    line = line.rstrip("\r\n")
                    self.stats.read += 1
                    m = LINE_HEAD.match(line)
                    if not m:
                        continue   # 이어지는 줄(여러 줄 객체 출력 등)
                    raw, _lvl, body = m.groups()
                    if first is None:
                        first = (n, raw)
                    last = (n, raw)
                    res = self.handle(body, state)
                    if res is None:
                        continue
                    event, keys, attrs, unknown = res
                    if unknown:
                        self.stats.unknown += 1
                    try:
                        ts_utc, err = ctx.norm.normalize(raw, self.device, self.name)
                    except ValueError as e:
                        if not tz_warned:
                            self.warn(f"{rel}: 시각을 정규화하지 못해 사건을 other 로 남김: {e}")
                            tz_warned = True
                        if event != "other":
                            attrs = {**attrs, "raw_kind": attrs.get("raw_kind", event)}
                        yield self.event(ctx, rel, f"L{n}", "other", ts_raw=raw,
                                         keys=keys, attrs=attrs)
                        continue
                    yield self.event(ctx, rel, f"L{n}", event, ts_raw=raw, ts_utc=ts_utc,
                                     ts_err_ms=err, ts_basis="log_line", keys=keys, attrs=attrs)
            if self.coverage and first is not None:
                yield self._coverage(ctx, rel, first, last, tz_warned)

    def _coverage(self, ctx, rel, first, last, tz_warned):
        """파일의 첫 줄·마지막 줄 시각. '이 로그에 sendMessage 줄이 없다'는 부재 판정의 범위 근거."""
        attrs = {"file": rel.rsplit("\\", 1)[-1], "first_line": first[0], "last_line": last[0]}
        loc = f"L{last[0]}"   # 파일 끝에서 내므로 마지막 줄 위치(정렬 유지). 첫 줄은 first_line
        try:
            s_utc, s_err = ctx.norm.normalize(first[1], self.device, self.name)
            e_utc, e_err = ctx.norm.normalize(last[1], self.device, self.name)
        except ValueError as e:
            if not tz_warned:
                self.warn(f"{rel}: source_coverage 시각을 정규화하지 못함: {e}")
            attrs.update(raw_kind="source_coverage", start_raw=first[1], end_raw=last[1])
            return self.event(ctx, rel, loc, "other", ts_raw=first[1], attrs=attrs)
        attrs.update(start=s_utc, end=e_utc, start_raw=first[1], end_raw=last[1])
        return self.event(ctx, rel, loc, "source_coverage", ts_raw=first[1], ts_utc=s_utc,
                          ts_err_ms=max(s_err, e_err), ts_basis="log_line", attrs=attrs)

    def handle(self, body: str, state: dict):
        """(event, keys, attrs, unknown 여부) 또는 None(사건 아님)."""
        raise NotImplementedError


@register
class ClaudeMainLog(_LogParser):
    name = "claude_main_log"
    log_name = "main.log"
    coverage = True
    supported_versions = "Claude Desktop 4.4212.0 (Windows)"

    def handle(self, body, state):
        prev = state.get("prev_local")
        m = MAIN_SESSION_STARTED.match(body)
        if m:
            state["prev_local"] = m["local"]
            return "session_started", {"local": m["local"]}, {"cwd": m["cwd"]}, False
        m = MAIN_RC_VERDICT.match(body)
        if m:
            kv = _kv(m["rest"])
            attrs = {"raw_kind": "rc_auto_enable_verdict", "enable": kv.get("enable"),
                     "source": kv.get("source"), "trigger": kv.get("trigger")}
            if prev:
                attrs["prev_local"] = prev
            if str(attrs.get("enable")).lower() != "true":
                # 비활성 판정은 원격 제어를 켠 사건이 아니다(메인 검토, 2026-11-04)
                return "other", {}, {"raw_kind": "rc_verdict_disabled", **attrs}, False
            return "rc_enabled", {}, attrs, False
        m = MAIN_RC_ENABLING.match(body)
        if m:
            return "rc_enabled", {"local": m["local"]}, {"raw_kind": "enabling_remote_control"}, False
        m = MAIN_RC_URL.match(body)
        if m:
            attrs = {"raw_kind": "remote_control_url"}
            if prev:
                attrs["prev_local"] = prev
            return "rc_enabled", {"cse": m["cse"]}, attrs, False
        m = MAIN_BRIDGE_STATE.match(body)
        if m:
            attrs = {"state": m["state"]}
            if prev:
                attrs["prev_local"] = prev
            return "session_bridge_connected", {}, attrs, False
        m = MAIN_RC_ATTACH.match(body)
        if m:
            return ("other", {"local": m["local"], "cse": m["cse"]},
                    {"raw_kind": "rc_attach", "result": m["result"],
                     "cli_reported": m["cli"]}, False)
        m = MAIN_SEND_MESSAGE.match(body)
        if m:
            kv = _kv(m["rest"])
            attrs = {"method": "sendMessage", "messageLength": int(m["len"]),
                     "priority": kv.get("priority")}
            for k in ("imageCount", "toolStates", "attachmentCount"):
                if str(kv.get(k, "")).isdigit():
                    attrs[k] = int(kv[k])
            return "local_input_logged", {"local": m["local"]}, attrs, False
        if MAIN_LOCAL_START.match(body):
            return "local_input_logged", {}, {"method": "start"}, False
        m = MAIN_STEER_FLUSH.match(body)
        if m:
            return ("local_input_logged", {"local": m["local"]},
                    {"method": "steer_flush", "steer_count": int(m["n"])}, False)
        m = MAIN_REG_ENV.match(body)
        if m:
            return "rc_registered", {"env": m["env"]}, {"raw_kind": "sessions_api_registered_environment"}, False
        m = MAIN_ACK_WORK.match(body)
        if m:
            return "other", {"cse": m["cse"], "env": m["env"]}, {"raw_kind": "acknowledging_work"}, False
        m = MAIN_ENV_BRIDGE.match(body)
        if m:
            attrs = {"raw_kind": "environments_bridge_post"}
            attrs.update({k: v for k, v in _kv(m["rest"]).items() if k == "max_sessions"})
            return "other", {}, attrs, False
        m = MAIN_PERM_REQ.match(body)
        if m:
            # 응답자는 이 줄로 알 수 없다(09 L3505)
            return ("permission_requested", {"local": m["local"]},
                    {"tool": m["tool"], "request_id": m["req"], "responder": None}, False)
        m = MAIN_PERM_RESP.match(body)
        if m:
            kv = _kv(m["rest"])
            attrs = {"decision": m["dec"], "request_id": m["req"], "responder": None}
            if "hasUpdatedInput" in kv:
                attrs["hasUpdatedInput"] = kv["hasUpdatedInput"]
            return "permission_resolved", {}, attrs, False
        m = MAIN_PERM_MODE.match(body)
        if m:
            kv = _kv(m["rest"])
            attrs = {"raw_kind": "permission_mode_spawn", "value": m["rest"]}
            for k in ("mode", "source", "provisional"):
                if k in kv:
                    attrs[k] = kv[k]
            return "other", {"local": m["local"]}, attrs, False
        m = MAIN_POLL_WORK.match(body)
        if m:
            kv = _kv(m["rest"])
            keys = {}
            sid = str(kv.get("sessionId") or kv.get("id") or "")
            if sid.startswith("local_"):
                keys["local"] = sid[6:]
            elif sid:
                keys["cse"] = re.sub(r"^(?:cse_|session_)", "", sid)
            attrs = {"raw_kind": "poll_received_work"}
            if kv.get("type"):
                attrs["type"] = kv["type"]
            return "other", keys, attrs, False
        m = MAIN_KEEP_AWAKE.match(body)
        if m:
            attrs = {"raw_kind": "keep_awake", "claims": m["claims"]}
            kv = _kv(body)
            if str(kv.get("id", "")).rstrip(",").isdigit():
                attrs["keep_awake_id"] = int(str(kv["id"]).rstrip(","))
            return "other", {}, attrs, False
        if MAIN_RC_WORDS.search(body) and not MAIN_RC_BENIGN.match(body):
            return "other", {}, {"raw_kind": "unmatched_rc_line", "text": body[:200]}, True
        return None


@register
class ClaudeRcLog(_LogParser):
    name = "claude_rc_log"
    log_name = "remote-control.log"
    supported_versions = "Claude Desktop 4.4212.0 (Windows)"

    def handle(self, body, state):
        m = RC_STATE.match(body)
        if m:
            kv = _kv(m["rest"])
            attrs = {"from": m["a"], "to": m["b"], "trigger": kv.get("trigger")}
            if m["b"] == "serving" and m["a"] != "serving":
                # 실제로 serving 상태에 들어간 전환만 rc_serving 이다. serving→serving 은 설정 재확인이다.
                return "rc_serving", {}, attrs, False
            return "other", {}, {"raw_kind": "state", **attrs}, False
        m = RC_FOLDER_ADDED.match(body)
        if m:
            return "rc_folder_added", {}, {"cwd": m["cwd"]}, False
        m = RC_ADMITTED.match(body)
        if m:
            return ("session_admitted_remote", {"cse": m["cse"]},
                    {"cwd": m["cwd"], "mode": m["mode"]}, False)
        m = RC_ATTACHED.match(body)
        if m:
            return ("other", {"cse": m["cse"], "local": m["local"]},
                    {"raw_kind": "rc_attached", "result": m["result"]}, False)
        m = RC_REGISTERED.match(body)
        if m:
            return "rc_registered", {"env": m["env"]}, {"cwd": m["cwd"], "mode": m["mode"]}, False
        m = RC_QUIT.match(body)
        if m:
            return "app_quit", {}, {"detail": m["rest"][:200]}, False
        m = RC_SUMMARY.match(body)
        if m:
            attrs = {"raw_kind": "summary"}
            try:
                j = json.loads(m["json"])
                for k in SUMMARY_KEYS:
                    attrs[k] = j.get(k)
            except ValueError:
                return "other", {}, {"raw_kind": "summary_unparsed"}, True
            return "other", {}, attrs, False
        if RC_BENIGN.match(body):
            return None
        return "other", {}, {"raw_kind": "unmatched_line", "text": body[:200]}, True
