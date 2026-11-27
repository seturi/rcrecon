"""Codex rollout 파서(규약 7.2절 rollout 행, 분석 문서 10 의 2장).

대상: dot_codex\\sessions\\<연>\\<월>\\<일>\\rollout-<KST 시각>-<스레드 ID>.jsonl (위치는 manifest 로 찾는다)

규칙 요약
- 시각은 레코드의 timestamp(UTC, Z). 파일 이름의 KST 시각은 쓰지 않는다. ts_basis=record.
- 키 thread 는 그 레코드가 실제로 속한 스레드이다. 하위 에이전트 자기 레코드는 하위 스레드 ID 이고,
  부모와의 연결은 session_started 의 attrs.parent_thread 로 남긴다.
- 하위 에이전트 rollout 은 session_meta.subagent_history_start_ordinal 앞의 레코드가 부모에서 복사된 것이다.
  그 복사 구간은 사건으로 만들지 않는다(ordinal 이 없으면 turn_id, 메시지 id 가 이미 나온 것을 건너뛴다).
- 사용자 메시지 turn_id 는 response_item.payload.internal_chat_message_metadata_passthrough.turn_id 에 있다.
- 본문은 SHA-256(UTF-8)과 앞 80자만 싣는다. 계정·사용자 ID(creator_*)는 싣지 않는다.
- 사건으로 만들지 않는 레코드: reasoning, token_count, token_usage_record, world_state, turn_context,
  thread_settings_applied, 도구 호출·결과의 response_item(같은 내용이 item_completed 로 대응됨),
  assistant 의 response_item message(AgentMessage 와 같은 내용). 종류를 모르면 other + stats.unknown.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Iterator

from core.event import Event
from parsers.base import Context, Parser, register

HEAD = 80
CMD_HEAD = 200
JUST_HEAD = 120

# 사건으로 만들지 않고 건너뛰는 레코드(분석 문서 2.2절 표의 나머지 종류)
SKIP_TOP = {"turn_context", "world_state", "token_usage_record", "inter_agent_communication_metadata"}
SKIP_EVENT_MSG = {"token_count", "thread_settings_applied"}
# CommandExecution 명령 앞의 셸 실행 파일 경로와 옵션(예: "C:\Program Files\PowerShell\7\pwsh.exe" -Command)
_SHELL_WRAP = re.compile(r'^\s*"?(?:[^"]*[\\/])?(pwsh|powershell|cmd)(?:\.exe)?"?\s+(?:-\w+\s+)*?(?:-Command|/c)\s+', re.I)
SKIP_RESPONSE_ITEM = {"reasoning", "function_call_output", "custom_tool_call_output", "additional_tools",
                      "agent_message", "function_call", "custom_tool_call"}  # 도구 호출은 별도로 권한 상승만 본다
TOOL_ITEMS = {"CommandExecution", "McpToolCall", "FileChange", "CollabAgentToolCall"}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def body_attrs(text: str) -> dict:
    return {"content_sha256": sha(text), "content_head": text[:HEAD], "content_len": len(text)}


def content_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") for b in content
                         if isinstance(b, dict) and isinstance(b.get("text"), str))
    return ""


_JUST_RE = re.compile(r"""justification\s*:\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`([^`]*)`)""")


def escalation(payload: dict):
    """response_item 의 도구 호출에서 require_escalated 요청을 찾아 (justification,) 를 돌려준다. 없으면 None."""
    t = payload.get("type")
    if t == "custom_tool_call":
        s = payload.get("input")
        if isinstance(s, str) and "require_escalated" in s:
            m = _JUST_RE.search(s)
            j = next((g for g in (m.groups() if m else ()) if g is not None), "")
            return j.replace('\\"', '"').replace("\\\\", "\\")
    elif t == "function_call":
        s = payload.get("arguments")
        if isinstance(s, str) and "require_escalated" in s:
            try:
                a = json.loads(s)
                j = a.get("justification") if isinstance(a, dict) else ""
            except ValueError:
                j = ""
            return j or ""
    return None


@register
class CodexRollout(Parser):
    name = "codex_rollout"
    product = "codex"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "ChatGPT 데스크톱 앱 26.1029~26.1106 에 번들된 codex 0.166.0-alpha.6, 0.167.0-alpha.4.1 의 rollout 형식"

    def parse(self, ctx: Context) -> Iterator[Event]:
        files = self._find(ctx)
        if not files:
            self.warn("dot_codex\\sessions 아래에 rollout-*.jsonl 이 없음")
            return
        self._seen_turns: set = set()
        self._seen_msgs: set = set()
        for rel in files:
            self.stats.files += 1
            yield from self._parse_file(ctx, rel)

    def _find(self, ctx: Context) -> list[str]:
        out = []
        for rel, row in ctx.source.files():
            parts = rel.replace("/", "\\").split("\\")
            if (len(parts) >= 3 and parts[0] == "dot_codex" and parts[1] == "sessions"
                    and parts[-1].startswith("rollout-") and parts[-1].endswith(".jsonl")):
                out.append("\\".join(parts))
        if not out:  # manifest 가 없으면 폴더를 직접 훑는다
            root = ctx.source.path / "dot_codex" / "sessions"
            if root.is_dir():
                out = [self.rel_of(ctx, p) for p in root.glob("*/*/*/rollout-*.jsonl")]
        return sorted(out)   # 파일 이름이 KST 시각으로 시작하므로 부모가 하위 에이전트보다 앞선다

    def _ts(self, ctx: Context, raw):
        if not raw or not isinstance(raw, str):
            return "", 0.0, ""
        try:
            ts, err = ctx.norm.normalize(raw, self.device, self.name)
            return ts, err, "record"
        except ValueError as e:
            self.warn(f"시각 정규화 실패 {raw!r}: {e}")
            return "", 0.0, ""

    def _mk(self, ctx, st, n, d, event, keys, attrs):
        raw = d.get("timestamp")
        ts, err, basis = self._ts(ctx, raw)
        return self.event(ctx, st["rel"], f"L{n}", event, ts_raw=raw if isinstance(raw, str) else "",
                          ts_utc=ts, ts_err_ms=err, ts_basis=basis, keys=keys, attrs=attrs)

    def _parse_file(self, ctx: Context, rel: str) -> Iterator[Event]:
        path = ctx.source.file_path(rel)
        # 파일 이름 끝의 UUID 가 스레드 ID(session_meta 가 있으면 그 값으로 바꾼다)
        m = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl$", path.name)
        st = {"rel": rel, "thread": m.group(1) if m else "", "hist_start": None, "copied": 0}
        with open(path, encoding="utf-8", newline="") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                self.stats.read += 1
                try:
                    d = json.loads(line)
                    if not isinstance(d, dict) or not isinstance(d.get("payload", {}), dict):
                        raise ValueError("객체가 아님")
                except ValueError:
                    self.stats.unknown += 1
                    yield self.event(ctx, rel, f"L{n}", "other", attrs={"raw_kind": "unparseable", "bytes": len(line)})
                    continue
                yield from self._record(ctx, st, n, d)

    # ---- 레코드 ----
    def _record(self, ctx, st, n, d):
        t = d.get("type")
        p = d.get("payload") or {}
        # 하위 에이전트 rollout 의 부모 복사 구간(부모의 session_meta 사본도 여기에 든다)
        o = d.get("ordinal")
        if (st["hist_start"] is not None and isinstance(o, int) and o < st["hist_start"]
                and not (t == "session_meta" and o == 0)):
            st["copied"] += 1
            return
        if t == "session_meta":
            yield self._session_meta(ctx, st, n, d, p)
            return
        pt = p.get("type")
        if t == "event_msg":
            if pt == "task_started":
                yield from self._task_started(ctx, st, n, d, p)
            elif pt == "item_completed":
                yield from self._item(ctx, st, n, d, p)
            elif pt == "task_complete":
                tid = p.get("turn_id")
                attrs = {"raw_kind": "task_complete"}
                for k in ("duration_ms", "time_to_first_token_ms", "completed_at"):
                    if k in p:
                        attrs[k] = p[k]
                if isinstance(p.get("last_agent_message"), str):
                    attrs.update(body_attrs(p["last_agent_message"]))
                yield self._mk(ctx, st, n, d, "other", self._keys(st, tid), attrs)
            elif pt in SKIP_EVENT_MSG:
                return
            else:
                self.stats.unknown += 1
                yield self._mk(ctx, st, n, d, "other", self._keys(st, p.get("turn_id")),
                               {"raw_kind": f"event_msg/{pt}"})
        elif t == "response_item":
            yield from self._response_item(ctx, st, n, d, p, pt)
        elif t in SKIP_TOP:
            return
        else:
            self.stats.unknown += 1
            yield self._mk(ctx, st, n, d, "other", self._keys(st, None), {"raw_kind": f"{t}"})

    @staticmethod
    def _uuid_version(cid):
        """client_id 의 UUID 버전(4, 7). 값 자체는 싣지 않는다(N3). 없거나 UUID 가 아니면 None."""
        if isinstance(cid, str) and re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-([0-9a-fA-F])[0-9a-fA-F]{3}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", cid):
            v = int(cid[14], 16)
            return v if v in (4, 7) else None
        return None

    @staticmethod
    def _keys(st, turn_id, **extra):
        k = {"thread": st["thread"]}
        if turn_id:
            k["turn_id"] = turn_id
        k.update({a: b for a, b in extra.items() if b})
        return k

    def _session_meta(self, ctx, st, n, d, p):
        if p.get("id"):
            st["thread"] = p["id"]
        hs = p.get("subagent_history_start_ordinal")
        if isinstance(hs, int) or (isinstance(hs, str) and hs.isdigit()):
            st["hist_start"] = int(hs)
        src = p.get("source")
        attrs = {"originator": p.get("originator"),
                 "source": json.dumps(src, ensure_ascii=False, sort_keys=True) if isinstance(src, (dict, list)) else src,
                 "thread_source": p.get("thread_source"), "cwd": p.get("cwd"),
                 "cli_version": p.get("cli_version")}
        parent = p.get("parent_thread_id")
        if not parent and isinstance(src, dict):
            parent = (((src.get("subagent") or {}).get("thread_spawn")) or {}).get("parent_thread_id")
        if parent:
            attrs["parent_thread"] = parent
        for k in ("forked_from_id", "agent_path", "agent_nickname", "model_provider"):
            if p.get(k):
                attrs[k] = p[k]
        if st["hist_start"] is not None:
            attrs["subagent_history_start_ordinal"] = st["hist_start"]
        attrs["thread_created"] = p.get("timestamp")
        return self._mk(ctx, st, n, d, "session_started", self._keys(st, None), attrs)

    def _task_started(self, ctx, st, n, d, p):
        ta = p.get("turn_attribution") or {}
        tid = ta.get("turn_id") or p.get("turn_id")
        if tid in self._seen_turns:
            return
        self._seen_turns.add(tid)
        attrs = {"turn_trigger": ta.get("turn_trigger"), "parent_turn_id": ta.get("parent_turn_id"),
                 "root_turn_id": ta.get("root_turn_id") or p.get("root_turn_id"),
                 "initiating_agent_path": ta.get("initiating_agent_path"),
                 "started_at": p.get("started_at"), "collaboration_mode_kind": p.get("collaboration_mode_kind")}
        # N1: 하위 에이전트 자기 턴은 부모에게서 이어받은 trigger 이므로 독립 근거가 아니다(R6)
        if ta.get("parent_turn_id") or ta.get("initiating_agent_path") == "/root":
            attrs["inherited_trigger"] = True
        yield self._mk(ctx, st, n, d, "turn_started", self._keys(st, tid), attrs)

    def _response_item(self, ctx, st, n, d, p, pt):
        if pt == "message":
            if p.get("role") != "user":
                return   # developer 지시, assistant 응답(AgentMessage 로 대응)
            mid = p.get("id")
            if mid and mid in self._seen_msgs:
                return
            if mid:
                self._seen_msgs.add(mid)
            meta = p.get("internal_chat_message_metadata_passthrough") or {}
            provs = [((x or {}).get("provenance") or {}).get("type") for x in meta.get("content_item_metadata") or []]
            ptype = provs[0] if provs and len(set(provs)) == 1 else (provs or None)
            text = content_text(p.get("content"))
            attrs = {"provenance_type": ptype, "create_time": meta.get("create_time"), "message_id": mid}
            attrs.update(body_attrs(text))
            keys = self._keys(st, meta.get("turn_id"))
            if ptype == "user":
                attrs["ends_with_newline"] = text.endswith(chr(10))   # N2: PC 입력은 개행으로 끝남(보조 지표)
                yield self._mk(ctx, st, n, d, "user_prompt", keys, attrs)
            else:
                # 하니스가 넣은 환경 문맥 등(provenance harness)은 사람 입력이 아니다.
                attrs["raw_kind"] = "harness_message"
                attrs.pop("content_head", None)
                yield self._mk(ctx, st, n, d, "other", keys, attrs)
        elif pt in ("function_call", "custom_tool_call"):
            j = escalation(p)
            if j is not None:
                meta = p.get("internal_chat_message_metadata_passthrough") or {}
                keys = self._keys(st, meta.get("turn_id"), tool_use_id=p.get("call_id"))
                attrs = {"justification": j[:JUST_HEAD], "sandbox_permissions": "require_escalated",
                         "tool": p.get("name")}
                yield self._mk(ctx, st, n, d, "permission_requested", keys, attrs)
        elif pt in SKIP_RESPONSE_ITEM:
            return
        else:
            self.stats.unknown += 1
            yield self._mk(ctx, st, n, d, "other", self._keys(st, None), {"raw_kind": f"response_item/{pt}"})

    def _item(self, ctx, st, n, d, p):
        it = p.get("item") or {}
        it_type = it.get("type")
        tid = p.get("turn_id")
        keys = self._keys(st, tid)
        if it_type == "UserMessage":
            cid = it.get("client_id")
            attrs = {"raw_kind": "user_message_item", "client_id_present": bool(cid),
                     "client_id_uuid_version": self._uuid_version(cid), "item_id": it.get("id")}
            if cid:   # codex_indexeddb 의 client_id_sha256 과 맞추는 조인 값(값 자체는 싣지 않는다)
                attrs["client_id_sha256"] = hashlib.sha256(str(cid).encode("utf-8")).hexdigest()
            text = content_text(it.get("content"))
            attrs["content_sha256"] = sha(text)
            yield self._mk(ctx, st, n, d, "other", keys, attrs)
        elif it_type == "AgentMessage":
            text = content_text(it.get("content"))
            attrs = body_attrs(text)
            if it.get("phase"):
                attrs["phase"] = it["phase"]
            yield self._mk(ctx, st, n, d, "assistant_message", keys, attrs)
        elif it_type in TOOL_ITEMS:
            yield self._mk(ctx, st, n, d, "tool_call", dict(keys, tool_use_id=it.get("id")), self._tool_attrs(it_type, it))
        elif it_type == "SubAgentActivity":
            attrs = {"kind": it.get("kind"), "agent_thread_id": it.get("agent_thread_id"),
                     "agent_path": it.get("agent_path"), "model": it.get("model")}
            if it.get("kind") == "started":
                yield self._mk(ctx, st, n, d, "subagent_started", dict(keys, tool_use_id=it.get("id")), attrs)
            else:
                yield self._mk(ctx, st, n, d, "other", keys, dict(attrs, raw_kind=f"SubAgentActivity/{it.get('kind')}"))
        elif it_type == "Reasoning":
            return   # 추론 본문은 보고 대상이 아니다
        elif it_type == "Extension":
            # 내장 확장 실행(예: kind=web.search)은 에이전트가 호스트에서 수행한 행위이므로 도구 호출로 낸다(메인 검토, 2026-11-13)
            k2 = dict(keys)
            if it.get("id"):
                k2["tool_use_id"] = it.get("id")
            yield self._mk(ctx, st, n, d, "tool_call", k2, {"raw_kind": "item/Extension", "item_type": "Extension",
                                                            "tool": f"Extension/{it.get('kind')}", "kind": it.get("kind"),
                                                            "status": it.get("status")})
        else:
            self.stats.unknown += 1
            yield self._mk(ctx, st, n, d, "other", keys, {"raw_kind": f"item/{it_type}"})

    @staticmethod
    def _tool_attrs(kind: str, it: dict) -> dict:
        a: dict = {"item_type": kind, "status": it.get("status")}
        if kind == "CommandExecution":
            cmd = it.get("command")
            s = " ".join(cmd) if isinstance(cmd, list) else (cmd if isinstance(cmd, str) else "")
            a["tool"] = "CommandExecution"
            # 셸 래퍼("C:\...\pwsh.exe" -Command)가 앞 150자가량을 차지해 실제 명령이 잘리므로, 래퍼를 떼어 따로 싣는다
            m = _SHELL_WRAP.match(s)
            if m:
                a["shell"] = m.group(1)
                s = s[m.end():]
                if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
                    s = s[1:-1]
            a["command"] = s[:CMD_HEAD]
            if len(s) > CMD_HEAD:
                a["command_len"] = len(s)
                a["command_tail"] = s[-CMD_HEAD:]   # 긴 명령의 끝부분(삭제·설치 명령이 뒤에 오는 경우가 많다)
            if "exit_code" in it:
                a["exit_code"] = it["exit_code"]
            if it.get("cwd"):
                a["cwd"] = it["cwd"]
        elif kind == "McpToolCall":
            a["tool"] = f"{it.get('server')}/{it.get('tool')}"
            args = it.get("arguments")
            s = json.dumps(args, ensure_ascii=False, sort_keys=True) if args is not None else ""
            a["arguments_head"] = s[:CMD_HEAD]
        elif kind == "FileChange":
            a["tool"] = "FileChange"
            ch = it.get("changes") if isinstance(it.get("changes"), dict) else {}
            a["paths"] = sorted(ch)[:10]
            a["change_count"] = len(ch)
            a["change_types"] = sorted({(v or {}).get("type") for v in ch.values() if isinstance(v, dict)} - {None})
        else:  # CollabAgentToolCall
            a["tool"] = f"CollabAgentToolCall/{it.get('tool')}"
            if it.get("receiver_thread_ids"):
                a["receiver_thread_ids"] = it["receiver_thread_ids"]
        return a
