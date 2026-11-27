"""Claude Code 세션 트랜스크립트 파서(설계서 6.1절 첫 두 행).

대상: dot_claude\\projects\\<폴더>\\<sessionId>.jsonl
      dot_claude\\projects\\<폴더>\\<sessionId>\\subagents\\agent-*.jsonl

규칙 요약
- 사건 시각은 레코드의 timestamp(ts_basis=record). timestamp 가 없는 레코드는 ts_utc 를 비운다.
- 한 레코드의 message.content 가 목록이면 블록마다 사건을 만들고 loc 을 L<줄>#b<블록번호>(0부터)로 적는다.
  블록이 하나뿐인 목록도 같은 형식이다. 문자열 content 는 L<줄>이다.
- thinking 블록은 사건으로 만들지 않는다(추론 본문은 보고 대상이 아니다).
- 본문은 SHA-256(UTF-8)과 앞 80자만 싣는다.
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
CMD_TAIL = 200
# 사건으로 직접 대응하는 레코드 종류(그 밖은 other + stats.unknown)
KNOWN_OTHER = {
    "attachment", "system", "api-request", "api-request-blob", "api-request-shape",
    "last-prompt", "atis-latch", "file-history-snapshot", "file-history-delta",
    "custom-title", "agent-name",   # S3 에서 확인(2026-11-04): 세션 제목·에이전트 이름 메타데이터
    "cost-state",                   # 앱 종료 때 끝에 붙는 비용 집계(09-1 2.2·12.2절)
}
# 도구 입력에서 요약에 쓸 필드(본문이 큰 content, new_string 등은 넣지 않는다)
INPUT_KEYS = ("command", "description", "file_path", "path", "pattern", "url", "query",
              "subagent_type", "app", "action", "name", "skill", "prompt")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def body_attrs(text: str) -> dict:
    return {"content_sha256": sha(text), "content_head": text[:HEAD], "content_len": len(text)}


def short_id(v: str) -> str:
    return "sha256:" + sha(v)[:12]


def block_text(c) -> str:
    """tool_result 등의 content(문자열 또는 블록 목록)에서 텍스트만 이어 붙인다."""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text")
    return ""


def summarize_input(name: str, inp) -> dict:
    out: dict = {"tool": name}
    if not isinstance(inp, dict):
        return out
    out["input_keys"] = sorted(inp.keys())
    for k in INPUT_KEYS:
        v = inp.get(k)
        if isinstance(v, str):
            lim = CMD_HEAD if k == "command" else HEAD if k == "prompt" else 120
            out[k if k != "prompt" else "prompt_head"] = v[:lim]
            if k == "command" and len(v) > CMD_HEAD:
                out["command_len"] = len(v)
                out["command_tail"] = v[-CMD_TAIL:]   # 긴 명령의 끝부분(삭제·설치 명령이 뒤에 오는 경우가 많다)
    return out


@register
class ClaudeTranscript(Parser):
    name = "claude_transcript"
    product = "claude"
    device = "W"
    source_keys = ("win_full",)
    supported_versions = "Claude Code 2.1.309 (Claude Desktop, Windows) 트랜스크립트 형식. 그 밖의 버전은 version 속성으로 확인"

    # ---- 진입 ----
    def parse(self, ctx: Context) -> Iterator[Event]:
        # manifest 가 있으면 그 목록에서 고른다(원본 배치 수집본도 가상 경로로 맞춰 준다). 없으면 폴더를 직접 훑는다
        main, sub = [], []
        for rel, _row in ctx.source.files():
            parts = rel.replace("/", "\\").split("\\")
            if len(parts) == 4 and parts[:2] == ["dot_claude", "projects"] and parts[3].endswith(".jsonl"):
                main.append(ctx.source.file_path(rel))
            elif (len(parts) == 6 and parts[:2] == ["dot_claude", "projects"] and parts[4] == "subagents"
                  and parts[5].startswith("agent-") and parts[5].endswith(".jsonl")):
                sub.append(ctx.source.file_path(rel))
        if main or sub:
            files = sorted(main) + sorted(sub)
        else:
            root = ctx.source.path / "dot_claude" / "projects"
            if not root.is_dir():
                self.warn(f"dot_claude\\projects 가 없음: {root}")
                return
            files = sorted(root.glob("*/*.jsonl")) + sorted(root.glob("*/*/subagents/agent-*.jsonl"))
        for p in files:
            self.stats.files += 1
            yield from self._parse_file(ctx, p, p.parent.name == "subagents")

    def _ts(self, ctx: Context, raw):
        if not raw or not isinstance(raw, str):
            return "", 0.0, ""
        try:
            ts, err = ctx.norm.normalize(raw, self.device, self.name)
            return ts, err, "record"
        except ValueError as e:
            self.warn(f"시각 정규화 실패 {raw!r}: {e}")
            return "", 0.0, ""

    def _parse_file(self, ctx: Context, path: Path, is_sub: bool) -> Iterator[Event]:
        rel = self.rel_of(ctx, path)
        agent_id = ""
        parent_session = ""
        meta = {}
        if is_sub:
            agent_id = path.stem[len("agent-"):]
            parent_session = path.parent.parent.name
            mp = path.with_suffix(".meta.json")
            if mp.exists():
                try:
                    meta = json.loads(mp.read_text(encoding="utf-8"))
                except (OSError, ValueError) as e:
                    self.warn(f"{mp.name} 읽기 실패: {e}")
        first = True
        with open(path, encoding="utf-8", newline="") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                self.stats.read += 1
                try:
                    d = json.loads(line)
                    if not isinstance(d, dict):
                        raise ValueError("객체가 아님")
                except ValueError:
                    self.stats.unknown += 1
                    yield self.event(ctx, rel, f"L{n}", "other",
                                     attrs={"raw_kind": "unparseable", "bytes": len(line)})
                    continue
                ctxv = {"rel": rel, "n": n, "sub": agent_id, "parent": parent_session, "meta": meta,
                        "first": first and is_sub}
                first = False
                yield from self._record(ctx, d, len(line), ctxv)

    # ---- 레코드 ----
    def _base_keys(self, d: dict, cv: dict) -> dict:
        k = {}
        sid = cv["parent"] or d.get("sessionId")
        if sid:
            k["cli_session"] = sid
        if d.get("promptId"):
            k["prompt_id"] = d["promptId"]
        if d.get("uuid"):
            k["uuid"] = d["uuid"]
        if d.get("parentUuid"):
            k["parent_uuid"] = d["parentUuid"]
        return k

    def _mk(self, ctx, cv, d, event, keys, attrs, loc=None, ts_raw=None):
        raw = d.get("timestamp") if ts_raw is None else ts_raw
        ts, err, basis = self._ts(ctx, raw)
        if cv["sub"]:
            attrs = dict(attrs, subagent=cv["sub"])
        return self.event(ctx, cv["rel"], loc or f"L{cv['n']}", event, ts_raw=raw if isinstance(raw, str) else "",
                          ts_utc=ts, ts_err_ms=err, ts_basis=basis, keys=keys, attrs=attrs)

    def _record(self, ctx, d, size, cv):
        t = d.get("type")
        if cv["first"]:
            # 하위 에이전트 파일의 첫 레코드(작업 지시 프롬프트)는 subagent_started 하나로 대응한다.
            yield self._subagent_started(ctx, d, cv)
            return
        if t == "queue-operation":
            yield from self._queue(ctx, d, cv)
        elif t == "user":
            yield from self._user(ctx, d, cv)
        elif t == "assistant":
            yield from self._assistant(ctx, d, cv)
        elif t == "bridge-session":
            yield from self._bridge(ctx, d, cv)
        else:
            yield self._other(ctx, d, size, cv)

    def _subagent_started(self, ctx, d, cv):
        keys = {"cli_session": cv["parent"], "agent_id": cv["sub"]}
        m = cv["meta"]
        if m.get("toolUseId"):
            keys["tool_use_id"] = m["toolUseId"]
        attrs = {"agent_file": f"agent-{cv['sub']}.jsonl", "subagent": cv["sub"]}
        for k in ("agentType", "description", "spawnDepth", "requestShape", "requestNonInteractive"):
            if k in m:
                attrs[k] = m[k]
        c = (d.get("message") or {}).get("content")
        if isinstance(c, str):
            attrs.update(body_attrs(c))
        if d.get("promptId"):
            keys["prompt_id"] = d["promptId"]
        ts, err, basis = self._ts(ctx, d.get("timestamp"))
        return self.event(ctx, cv["rel"], f"L{cv['n']}", "subagent_started", ts_raw=d.get("timestamp") or "",
                          ts_utc=ts, ts_err_ms=err, ts_basis=basis, keys=keys, attrs=attrs)

    def _queue(self, ctx, d, cv):
        op = d.get("operation")
        ev = {"enqueue": "prompt_enqueued", "dequeue": "prompt_dequeued", "remove": "prompt_removed"}.get(op)
        keys = self._base_keys(d, cv)
        if ev is None:
            self.stats.unknown += 1
            yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": f"queue-operation/{op}"})
            return
        attrs = {"raw_kind": f"queue-operation/{op}"}
        c = d.get("content")
        if isinstance(c, str):
            attrs.update(body_attrs(c))
        if op == "remove":
            attrs["reason"] = d.get("reason")
            for k in ("commandUuid", "deliveryId"):
                if d.get(k):
                    attrs[k] = d[k]
        yield self._mk(ctx, cv, d, ev, keys, attrs)

    def _user(self, ctx, d, cv):
        msg = d.get("message") or {}
        c = msg.get("content")
        keys = self._base_keys(d, cv)
        is_meta = bool(d.get("isMeta"))
        origin = (d.get("origin") or {}).get("kind")

        def prompt_attrs(text):
            tp = d.get("turnPosition") or {}
            a = {"promptSource": d.get("promptSource"), "permissionMode": d.get("permissionMode"),
                 "entrypoint": d.get("entrypoint"), "origin.kind": origin, "turnOrigin": d.get("turnOrigin"),
                 "cwd": d.get("cwd"), "version": d.get("version"), "userType": d.get("userType"),
                 "promptIndex": tp.get("promptIndex"), "turnIndex": tp.get("turnIndex")}
            if is_meta:
                a["isMeta"] = True
            if "queueSkipSlashCommands" in d:
                a["queueSkipSlashCommands"] = d["queueSkipSlashCommands"]
            if origin != "peer":
                # 보조 열(09 L461). 판정에 쓰지 않는다. 글자 차이는 휴대폰 쪽 단서일 뿐 없다고 PC 는 아니다.
                a["trailing_cr"] = ("crlf" if text.endswith("\r\n") else "cr" if text.endswith("\r") else "none")
                a["cr_count"] = text.count("\r")   # 본문 중간의 \r\n 도 센다(P08·P13 은 끝이 아니라 중간에 있다)
            a.update(body_attrs(text))
            return a

        def is_prompt():
            # 메타 주입(스킬 본문 등)은 프롬프트가 아니다. 하위 에이전트 핸드백(origin peer)은 프롬프트로 센다.
            return (not is_meta) or origin == "peer"

        if isinstance(c, str):
            if is_prompt():
                yield self._mk(ctx, cv, d, "user_prompt", keys, prompt_attrs(c))
            else:
                yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": "user/meta_text", **body_attrs(c)})
            return
        if not isinstance(c, list):
            self.stats.unknown += 1
            yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": "user/no_content"})
            return
        for i, b in enumerate(c):
            loc = f"L{cv['n']}#b{i}"
            bt = b.get("type") if isinstance(b, dict) else None
            if bt == "tool_result":
                k = dict(keys, tool_use_id=b.get("tool_use_id"))
                text = block_text(b.get("content"))
                a = {"is_error": bool(b.get("is_error", False)), **body_attrs(text)}
                yield self._mk(ctx, cv, d, "tool_result", k, a, loc)
                for g in self._grants(text):
                    ts, err = ctx.norm.normalize_epoch_ms(g["grantedAt"], self.device, 1.0)
                    ga = {"grantedAt": g["grantedAt"], "tier": g.get("tier"), "displayName": g.get("displayName"),
                          "bundleId": g.get("bundleId")}
                    ev = self.event(ctx, cv["rel"], loc, "computer_use_granted", ts_raw=str(g["grantedAt"]),
                                    ts_utc=ts, ts_err_ms=err, ts_basis="record", keys=k,
                                    attrs=dict(ga, **({"subagent": cv["sub"]} if cv["sub"] else {})))
                    yield ev
            elif bt == "text":
                text = b.get("text") or ""
                if is_prompt():
                    yield self._mk(ctx, cv, d, "user_prompt", keys, prompt_attrs(text), loc)
                else:
                    yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": "user/meta_text", **body_attrs(text)}, loc)
            else:
                self.stats.unknown += 1
                yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": f"user/block:{bt}"}, loc)

    @staticmethod
    def _grants(text: str):
        """tool_result 본문(JSON 문자열)의 granted 목록에서 grantedAt 이 있는 항목."""
        if "grantedAt" not in text:
            return []
        try:
            obj = json.loads(text)
        except ValueError:
            return []
        out = []
        for g in (obj.get("granted") or []) if isinstance(obj, dict) else []:
            if isinstance(g, dict) and isinstance(g.get("grantedAt"), (int, float)):
                out.append(g)
        return out

    def _assistant(self, ctx, d, cv):
        msg = d.get("message") or {}
        c = msg.get("content")
        keys = self._base_keys(d, cv)
        common = {}
        if msg.get("model"):
            common["model"] = msg["model"]
        if isinstance(c, str):
            yield self._mk(ctx, cv, d, "assistant_message", keys, dict(common, **body_attrs(c)))
            return
        if not isinstance(c, list):
            self.stats.unknown += 1
            yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": "assistant/no_content"})
            return
        for i, b in enumerate(c):
            loc = f"L{cv['n']}#b{i}"
            bt = b.get("type") if isinstance(b, dict) else None
            if bt == "tool_use":
                k = dict(keys, tool_use_id=b.get("id"))
                yield self._mk(ctx, cv, d, "tool_call", k, dict(common, **summarize_input(b.get("name"), b.get("input"))), loc)
            elif bt == "text":
                yield self._mk(ctx, cv, d, "assistant_message", keys, dict(common, **body_attrs(b.get("text") or "")), loc)
            elif bt in ("thinking", "redacted_thinking"):
                continue
            else:
                self.stats.unknown += 1
                yield self._mk(ctx, cv, d, "other", keys, {"raw_kind": f"assistant/block:{bt}"}, loc)

    def _bridge(self, ctx, d, cv):
        keys = self._base_keys(d, cv)
        bid = d.get("bridgeSessionId") or ""
        if bid:
            keys["cse"] = re.sub(r"^(cse_|session_)", "", bid)
        attrs = {"raw_kind": "bridge-session", "lastSequenceNum": d.get("lastSequenceNum")}
        for k in ("ownerAccountUuid", "ownerOrganizationUuid"):
            if d.get(k):
                attrs[k] = short_id(d[k])
        yield self._mk(ctx, cv, d, "session_bridge_connected", keys, attrs)

    def _other(self, ctx, d, size, cv):
        t = d.get("type")
        sub = d.get("subtype") or d.get("operation")
        raw_kind = f"{t}/{sub}" if sub else f"{t}"
        if t not in KNOWN_OTHER:
            self.stats.unknown += 1
        keys = self._base_keys(d, cv)
        attrs = {"raw_kind": raw_kind, "bytes": size}
        # 본문이 큰 레코드는 최상위의 짧은 스칼라 필드만 남긴다(본문·식별자는 넣지 않는다).
        skip = {"type", "sessionId", "timestamp", "uuid", "parentUuid", "promptId", "subtype",
                "operation", "content", "message", "lastPrompt"}
        for k, v in d.items():
            if k in skip or k.startswith("owner"):
                continue
            if isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= 128 and "@" not in v):
                attrs.setdefault(k, v)
        if t == "attachment":
            att = d.get("attachment")
            if isinstance(att, dict) and isinstance(att.get("type"), str):
                attrs["attachment_type"] = att["type"]
                if att["type"] == "remote_session_change":   # 09 L874-877 (수준 1 간접, 보조)
                    attrs["raw_kind"] = "remote_session_change"
                    if "sendUserFileHint" in att:
                        attrs["sendUserFileHint"] = att["sendUserFileHint"]
        elif t == "api-request":
            p = d.get("params") or {}
            if isinstance(p.get("model"), str):
                attrs["model"] = p["model"]
        elif t == "last-prompt" and isinstance(d.get("lastPrompt"), str):
            attrs.update(body_attrs(d["lastPrompt"]))
        elif t in ("custom-title", "agent-name"):
            for k in ("customTitle", "agentName", "title", "name"):
                if isinstance(d.get(k), str):
                    attrs.update(body_attrs(d[k]))
                    break
        ts_raw = d.get("timestamp")
        if not ts_raw:
            s = d.get("snapshot")
            if isinstance(s, dict):
                ts_raw = s.get("timestamp")
        if not ts_raw:
            b = d.get("backup")
            if isinstance(b, dict):
                ts_raw = b.get("backupTime")
        return self._mk(ctx, cv, d, "other", keys, attrs, ts_raw=ts_raw)
