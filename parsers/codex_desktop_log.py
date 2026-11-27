"""ChatGPT 데스크톱 앱(Codex 번들) 로그 파서: codex-desktop-*.log (규약 7.2절, 10 문서 5장).

위치(manifest 의 rel_path):
  pkg_OpenAI.Codex_<id>\\LocalCache\\Local\\Codex\\Logs\\<연>\\<월>\\<일>\\codex-desktop-<...>.log
앱 프로세스마다 파일이 새로 생기고 누적된다. 줄 시각은 UTC ISO(Z 포함)이므로 시간대 설정이 필요 없다.

만드는 사건
  response_routed method=turn/start|turn/steer        -> local_input_logged (thread=conversationId)
  host-app-server-manager Sending server response
      method=*requestApproval | *elicitation/request  -> permission_resolved (responder="W")
  [windows-review-request] reveal                     -> permission_requested (shown_on="W")
  response_routed method=remoteControl/enable         -> rc_enabled
  response_routed method=remoteControl/pairing/start  -> rc_paired
  response_routed method=remoteControl/client/revoke  -> rc_revoked
  파일마다                                            -> source_coverage (start, end, file)
관련 없는 줄은 사건으로 만들지 않고 stats.read 만 센다. 응답 본문은 decision/persist 만 뽑는다
(본문 전체, 계정 ID, 토큰은 넣지 않는다).
주의: response_routed 줄의 시각은 응답이 돌아온 시각이다. 요청 시각은 시각 - durationMs 이며
request_start_utc 속성으로 함께 남긴다.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Iterator

from core.timenorm import parse_utc, fmt_utc
from parsers.base import Parser, Context, register

# ---------------------------------------------------------------------------
# 패턴 표
# ---------------------------------------------------------------------------
LOG_LOCATION = re.compile(
    r"^pkg_OpenAI\.Codex_[^\\]+\\LocalCache\\Local\\Codex\\Logs\\\d{4}\\\d{2}\\\d{2}\\"
    r"codex-desktop-[^\\]+\.log$", re.I)
# "<UTC ISO>Z <수준> <본문>"
LINE_HEAD = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) (\w+) (.*)$")
# 입력 줄과 원격 제어 줄
ROUTED = re.compile(r"^\[AppServerConnection\] response_routed (?P<kv>.*)$")
INPUT_METHODS = ("turn/start", "turn/steer")
RC_METHODS = {
    "remoteControl/enable": "rc_enabled",
    "remoteControl/pairing/start": "rc_paired",
    "remoteControl/client/revoke": "rc_revoked",
}
# 승인 응답 줄(host-app-server-manager 만. electron-message-handler 의 같은 문구는 도구 응답이다)
SERVER_RESPONSE = re.compile(
    r"^\[host-app-server-manager\] Sending server response id=(?P<id>\S+) "
    r"method=(?P<method>\S+) response=(?P<resp>.*)$")
APPROVAL_METHOD = re.compile(r"(?:requestApproval|elicitation/request)$")
# 승인 창 표시
REVEAL = re.compile(r"^\[[^\]]+\] \[windows-review-request\] reveal requested (?P<kv>.*)$")

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
KV = re.compile(r"(\w+)=(\S+)")
_DEC = json.JSONDecoder()


def _kv(text: str) -> dict:
    return dict(KV.findall(text))


def _decision(resp_text: str):
    """응답 본문에서 (decision, persist, 해석 여부)만 뽑는다. 나머지 내용은 버린다."""
    try:
        obj, _ = _DEC.raw_decode(resp_text)
    except ValueError:
        return None, None, False
    if not isinstance(obj, dict):
        return None, None, False
    decision = obj.get("decision", obj.get("action"))
    if isinstance(decision, (dict, list)):
        decision = None     # 구조가 다른 결정은 문자열로 줄이지 않는다
    meta = obj.get("_meta")
    persist = meta.get("persist") if isinstance(meta, dict) else None
    return decision, persist, True


def _thread_keys(kv: dict) -> dict:
    cid = kv.get("conversationId")
    return {"thread": cid} if cid not in (None, "null") else {}


@register
class CodexDesktopLog(Parser):
    name = "codex_desktop_log"
    product = "codex"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "ChatGPT 데스크톱 앱(Windows, Codex 번들) 26.1106.6628.0"

    def find_logs(self, ctx: Context) -> list[str]:
        return sorted(rel for rel, _row in ctx.source.files() if LOG_LOCATION.match(rel))

    def parse(self, ctx: Context) -> Iterator:
        rels = self.find_logs(ctx)
        if not rels:
            self.warn("codex-desktop-*.log: manifest 에서 로그 위치를 찾지 못함")
        for rel in rels:
            p = ctx.source.file_path(rel)
            if not p.exists():
                self.warn(f"{rel}: manifest 에 있으나 파일이 없음")
                continue
            self.stats.files += 1
            fname = rel.rsplit("\\", 1)[-1]
            first = last = None          # (원본 시각, 정규화 시각, 오차)
            nlines = 0
            seen_head = False
            with open(p, encoding="utf-8", errors="replace") as f:
                for n, line in enumerate(f, 1):
                    nlines = n
                    line = line.rstrip("\r\n")
                    self.stats.read += 1
                    m = LINE_HEAD.match(line)
                    if not m:
                        if not seen_head and line.strip():
                            self.stats.unknown += 1   # 첫 시각 줄 앞의 형식 모를 줄
                        continue                       # 이어지는 줄
                    seen_head = True
                    raw, _lvl, body = m.groups()
                    try:
                        ts_utc, err = ctx.norm.normalize(raw, self.device, self.name)
                    except ValueError as e:
                        self.warn(f"{rel}: L{n} 시각을 정규화하지 못함: {e}")
                        self.stats.unknown += 1
                        continue
                    if first is None or ts_utc < first[1]:
                        first = (raw, ts_utc, err)
                    if last is None or ts_utc > last[1]:
                        last = (raw, ts_utc, err)
                    res = self.handle(body)
                    if res is None:
                        continue
                    event, keys, attrs = res
                    dur = attrs.get("durationMs")
                    if isinstance(dur, int):
                        attrs["request_start_utc"] = fmt_utc(
                            parse_utc(ts_utc) - timedelta(milliseconds=dur))
                    yield self.event(ctx, rel, f"L{n}", event, ts_raw=raw, ts_utc=ts_utc,
                                     ts_err_ms=err, ts_basis="log_line", keys=keys, attrs=attrs)
            # 파일 범위. 시각 줄이 없는 파일은 범위가 없음(start/end 가 null)으로 남긴다.
            attrs = {"file": fname, "start": first[1] if first else None,
                     "end": last[1] if last else None, "lines": nlines}
            if first:
                attrs["start_raw"], attrs["end_raw"] = first[0], last[0]
            yield self.event(ctx, rel, "L1", "source_coverage",
                             ts_raw=first[0] if first else "", ts_utc=first[1] if first else "",
                             ts_err_ms=first[2] if first else 0.0,
                             ts_basis="log_line" if first else "", keys={}, attrs=attrs)

    def handle(self, body: str):
        """(event, keys, attrs) 또는 None(사건 아님)."""
        m = ROUTED.match(body)
        if m:
            kv = _kv(m["kv"])
            method = kv.get("method", "")
            if method in INPUT_METHODS:
                attrs = {"method": method}
                mu = UUID_RE.search(kv.get("requestId", ""))
                if mu:   # N10: logs_2 TRACE 의 request_id 와 같은 값(조인 키)
                    attrs["request_id"] = mu.group(0)
                return "local_input_logged", _thread_keys(kv), attrs
            if method in RC_METHODS:
                attrs = {"method": method}
                dur = kv.get("durationMs", "")
                if dur.isdigit():
                    attrs["durationMs"] = int(dur)
                return RC_METHODS[method], {}, attrs
            return None
        m = SERVER_RESPONSE.match(body)
        if m and APPROVAL_METHOD.search(m["method"]):
            decision, persist, ok = _decision(m["resp"])
            attrs = {"method": m["method"], "decision": decision, "persist": persist,
                     "responder": "W", "id": m["id"]}
            if not ok:
                attrs["response_parsed"] = False
                self.stats.unknown += 1
            return "permission_resolved", {}, attrs
        m = REVEAL.match(body)
        if m:
            kv = _kv(m["kv"])
            return "permission_requested", _thread_keys(kv), {
                "method": kv.get("method"), "shown_on": "W", "requestId": kv.get("requestId")}
        return None
