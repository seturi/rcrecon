"""세션(Claude 트랜스크립트) 또는 스레드(Codex rollout) 본문을 대화창 형태로 다시 구성한다.

원본 파일은 읽기만 한다. 사용자 입력에는 판정 결과(출처·보낸 기기·라벨)를 붙인다.
메시지 종류(role): user(사람 입력), assistant(에이전트 응답), tool(도구 호출과 그 결과),
system(시스템·개발자 지시, 환경 정보 같은 주입 메시지), turn(턴 경계), thinking(추론 흔적).
"""
from __future__ import annotations

import json
from pathlib import Path

from analysis.artifacts import _resolve

TEXT_MAX = 20000      # 메시지 본문 최대 글자
TOOL_IO_MAX = 6000    # 도구 입력·출력 최대 글자
FILE_MAX = 200 * 1024 * 1024
CONV_TYPES = ("claude_transcript", "codex_rollout")


def _cut(s, n):
    if not isinstance(s, str):
        s = json.dumps(s, ensure_ascii=False, indent=1) if s is not None else ""
    return (s[:n] + f"\n… ({len(s) - n}자 더 있음)") if len(s) > n else s


def _lines(p: Path):
    with open(p, encoding="utf-8", errors="replace") as f:
        for no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield no, json.loads(line)
            except ValueError:
                continue


# ------------------------------------------------------------------ 원본 찾기
def find_files(events: list[dict], session: str) -> list[dict]:
    """그 세션·스레드의 대화 원본 파일(태그, 상대 경로, 파서). 파일 이름에 세션 ID 가 든 파일을 앞에 둔다."""
    seen = {}
    for e in events:
        if e.get("source_type") not in CONV_TYPES:
            continue
        k = e.get("keys") or {}
        if session not in (k.get("cli_session"), k.get("thread")):
            continue
        tag, _, rest = e["source_ref"]["path"].partition(":")
        seen.setdefault((tag, rest), e["source_type"])
    out = [{"tag": t, "rel": r, "source_type": st, "main": session in r.replace("\\", "/").rsplit("/", 1)[-1]}
           for (t, r), st in seen.items()]
    out.sort(key=lambda x: (not x["main"], x["rel"]))
    return out


# ------------------------------------------------------------------ Codex rollout
def _codex_text(content):
    parts, imgs = [], 0
    for c in content or []:
        if not isinstance(c, dict):
            continue
        t = c.get("type")
        if t in ("input_text", "output_text", "text"):
            parts.append(c.get("text") or "")
        elif t in ("input_image", "image"):
            imgs += 1
    return "".join(parts), imgs


def _codex(p: Path) -> list[dict]:
    msgs, calls = [], {}
    for no, o in _lines(p):
        typ, pl = o.get("type"), o.get("payload") or {}
        ts = o.get("timestamp") or ""
        pt = pl.get("type")
        meta = pl.get("internal_chat_message_metadata_passthrough") or {}
        turn = meta.get("turn_id") or pl.get("turn_id")
        if typ == "event_msg" and pt == "task_started":
            ta = pl.get("turn_attribution") or {}
            msgs.append({"line": no, "ts": ts, "role": "turn", "turn_id": pl.get("turn_id"), "trigger": ta.get("turn_trigger") or ""})
            continue
        if typ != "response_item":
            continue
        if pt == "message":
            text, imgs = _codex_text(pl.get("content"))
            kinds = meta.get("content_item_kinds") or []
            role = pl.get("role")
            if role == "user" and ("user.text" in kinds or not kinds):
                msgs.append({"line": no, "ts": ts, "role": "user", "text": _cut(text, TEXT_MAX), "images": imgs, "turn_id": turn})
            elif role == "assistant":
                msgs.append({"line": no, "ts": ts, "role": "assistant", "text": _cut(text, TEXT_MAX), "phase": pl.get("phase") or "", "turn_id": turn})
            else:
                msgs.append({"line": no, "ts": ts, "role": "system", "kind": ", ".join(kinds) or role or "", "text": _cut(text, TEXT_MAX)})
        elif pt in ("function_call", "custom_tool_call"):
            name = pl.get("name") or ""
            if pl.get("namespace"):
                name = f"{pl['namespace']}.{name}"
            arg = pl.get("arguments") if pt == "function_call" else pl.get("input")
            try:
                arg_obj = json.loads(arg) if isinstance(arg, str) and arg.strip().startswith("{") else arg
            except ValueError:
                arg_obj = arg
            m = {"line": no, "ts": ts, "role": "tool", "name": name, "input": _cut(arg_obj, TOOL_IO_MAX),
                 "summary": _tool_summary(name, arg_obj), "output": None, "out_line": None, "images": 0, "turn_id": turn}
            calls[pl.get("call_id")] = m
            msgs.append(m)
        elif pt in ("function_call_output", "custom_tool_call_output"):
            out = pl.get("output")
            text, imgs = _codex_text(out) if isinstance(out, list) else (out if isinstance(out, str) else json.dumps(out, ensure_ascii=False), 0)
            m = calls.get(pl.get("call_id"))
            if m is not None:
                m.update(output=_cut(text, TOOL_IO_MAX), out_line=no, images=imgs)
            else:
                msgs.append({"line": no, "ts": ts, "role": "tool", "name": "(호출 기록 없음)", "input": "", "summary": "",
                             "output": _cut(text, TOOL_IO_MAX), "out_line": no, "images": imgs, "turn_id": turn})
        elif pt == "reasoning":
            msgs.append({"line": no, "ts": ts, "role": "thinking", "text": _cut(" ".join(str(x.get("text", "")) for x in pl.get("summary") or [] if isinstance(x, dict)), 2000)})
        elif pt == "agent_message":
            text, _ = _codex_text(pl.get("content"))
            msgs.append({"line": no, "ts": ts, "role": "system", "kind": f"에이전트 간 메시지 {pl.get('author', '')} → {pl.get('recipient', '')}", "text": _cut(text, TEXT_MAX)})
    return msgs


# ------------------------------------------------------------------ Claude 트랜스크립트
SYSTEM_PREFIXES = ("<command-", "<local-command", "<system-reminder", "Caveat:", "<user-prompt-submit-hook", "[Request interrupted")


def _claude(p: Path) -> list[dict]:
    msgs, calls = [], {}
    for no, o in _lines(p):
        typ = o.get("type")
        if typ not in ("user", "assistant"):
            continue
        m = o.get("message") or {}
        ts = o.get("timestamp") or ""
        c = m.get("content")
        side = o.get("isSidechain")
        if typ == "user":
            if isinstance(c, str):
                items = [{"type": "text", "text": c}]
            else:
                items = c if isinstance(c, list) else []
            texts, imgs = [], 0
            for it in items:
                if not isinstance(it, dict):
                    continue
                if it.get("type") == "tool_result":
                    out = it.get("content")
                    otext, oimg = "", 0
                    if isinstance(out, list):
                        otext = "".join(x.get("text", "") for x in out if isinstance(x, dict) and x.get("type") == "text")
                        oimg = sum(1 for x in out if isinstance(x, dict) and x.get("type") == "image")
                    elif isinstance(out, str):
                        otext = out
                    cm = calls.get(it.get("tool_use_id"))
                    if cm is not None:
                        cm.update(output=_cut(otext, TOOL_IO_MAX), out_line=no, images=oimg, error=bool(it.get("is_error")))
                elif it.get("type") == "text":
                    texts.append(it.get("text") or "")
                elif it.get("type") == "image":
                    imgs += 1
            text = "\n".join(texts)
            if not text and not imgs:
                continue
            is_sys = bool(o.get("isMeta")) or text.lstrip().startswith(SYSTEM_PREFIXES)
            msgs.append({"line": no, "ts": ts, "role": "system" if is_sys else "user", "kind": "메타 입력" if is_sys else "",
                         "text": _cut(text, TEXT_MAX), "images": imgs, "sidechain": bool(side)})
        else:
            for it in c if isinstance(c, list) else []:
                if not isinstance(it, dict):
                    continue
                t = it.get("type")
                if t == "text" and (it.get("text") or "").strip():
                    msgs.append({"line": no, "ts": ts, "role": "assistant", "text": _cut(it["text"], TEXT_MAX), "sidechain": bool(side)})
                elif t == "tool_use":
                    cm = {"line": no, "ts": ts, "role": "tool", "name": it.get("name") or "", "input": _cut(it.get("input"), TOOL_IO_MAX),
                          "summary": _tool_summary(it.get("name") or "", it.get("input")), "output": None, "out_line": None, "images": 0,
                          "sidechain": bool(side)}
                    calls[it.get("id")] = cm
                    msgs.append(cm)
                elif t == "thinking":
                    msgs.append({"line": no, "ts": ts, "role": "thinking", "text": _cut(it.get("thinking") or "", 2000)})
    return msgs


def _tool_summary(name: str, inp) -> str:
    """도구 카드 한 줄 요약: 명령, 파일 경로, 검색어, 코드 앞부분 중 있는 것."""
    if isinstance(inp, dict):
        for k in ("command", "cmd", "file_path", "path", "pattern", "query", "url", "description", "prompt", "title", "code"):
            v = inp.get(k)
            if isinstance(v, list):
                v = " ".join(map(str, v))
            if isinstance(v, str) and v.strip():
                return v.strip().splitlines()[0][:200]
        return ", ".join(list(inp)[:5])
    if isinstance(inp, str):
        return inp.strip().splitlines()[0][:200] if inp.strip() else ""
    return ""


# ------------------------------------------------------------------ 조립
def build(case, events: list[dict], commands: list[dict], verdicts: list[dict], session: str, file_index: int = 0) -> dict:
    files = find_files(events, session)
    if not files:
        raise ValueError("이 세션의 대화 원본(트랜스크립트·rollout)을 찾지 못했습니다")
    f = files[min(max(file_index, 0), len(files) - 1)]
    src, p, member = _resolve(case, f["tag"], f["rel"])
    if member is not None:
        raise ValueError("tar 안의 대화 원본은 대화 보기로 열 수 없습니다")
    if p.stat().st_size > FILE_MAX:
        raise ValueError("대화 원본이 너무 커서 대화 보기로 열 수 없습니다")
    msgs = _codex(p) if f["source_type"] == "codex_rollout" else _claude(p)
    # 사용자 입력 줄 → 판정(라벨·출처·보낸 기기·확정 정도)
    ev_line = {}
    for e in events:
        if e["source_ref"]["path"] == f"{f['tag']}:{f['rel']}":
            loc = e["source_ref"].get("loc") or ""
            if loc.startswith("L") and loc[1:].isdigit():
                ev_line[e["eid"]] = int(loc[1:])
    vby = {v["cid"]: v for v in verdicts}
    by_line = {}
    for c in commands:
        ln = ev_line.get(c.get("prompt_eid")) or ev_line.get(c.get("enqueue_eid"))
        v = vby.get(c["cid"])
        if ln and v:
            by_line[ln] = {"cid": c["cid"], "label": v.get("label") or c.get("label"), "source": v.get("source"),
                           "device": (v.get("attribution") or {}).get("device") or v.get("device") or "",
                           "device_type": v.get("device_type") or "", "agreement": v.get("agreement") or ""}
    for m in msgs:
        if m["role"] == "user" and m["line"] in by_line:
            m["verdict"] = by_line[m["line"]]
    counts = {}
    for m in msgs:
        counts[m["role"]] = counts.get(m["role"], 0) + 1
    return {"session": session, "file": {"tag": f["tag"], "rel": f["rel"], "source_type": f["source_type"]},
            "files": [{"tag": x["tag"], "rel": x["rel"], "main": x["main"]} for x in files], "file_index": files.index(f),
            "counts": counts, "messages": msgs}


def image(case, tag: str, rel: str, line: int, index: int) -> str:
    """그 줄의 index 번째 그림을 data URL 로. 도구 출력·사용자 입력에 붙은 화면 캡처를 볼 때 쓴다."""
    src, p, member = _resolve(case, tag, rel)
    if member is not None:
        raise ValueError("tar 안의 원본은 열 수 없습니다")
    for no, o in _lines(p):
        if no != line:
            continue
        found = []

        def walk(x):
            if isinstance(x, dict):
                if x.get("type") in ("input_image", "image"):
                    if isinstance(x.get("image_url"), str):
                        found.append(x["image_url"])
                    elif isinstance(x.get("source"), dict) and x["source"].get("type") == "base64":
                        found.append(f"data:{x['source'].get('media_type', 'image/png')};base64,{x['source'].get('data', '')}")
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(o)
        if 0 <= index < len(found) and found[index].startswith("data:image/"):
            return found[index]
        raise ValueError("그 위치에 그림이 없습니다")
    raise ValueError("그 줄이 없습니다")


# ------------------------------------------------------------------ 휴대폰 원격 스레드 캐시(ChatGPT remote_threads.db)
def _phone_items(case, tag: str, rel: str, sequence: int):
    """tar 안 remote_threads.db(와 -wal)를 임시 폴더에 꺼내 그 행의 items 를 읽는다. tar 는 읽기만 한다."""
    import re
    import shutil
    import tarfile
    import tempfile
    from parsers.base import sqlite_copy
    src, p, member = _resolve(case, tag, rel)
    rx = re.compile(r"/databases/remote_threads\.db(-wal)?$")
    tmp = Path(tempfile.mkdtemp(prefix="rcrecon_conv_"))
    try:
        dbs = {}
        with tarfile.open(p) as tf:
            for m in tf.getmembers():
                mm = rx.search("/" + m.name.lstrip("/"))
                if mm and m.isfile():
                    dest = tmp / ("remote_threads.db" + (mm.group(1) or ""))
                    dest.write_bytes(tf.extractfile(m).read())
                    dbs[mm.group(1) or ""] = dest
        if "" not in dbs:
            raise ValueError("tar 안에 remote_threads.db 가 없습니다")
        paths = [dbs[""]] + ([dbs["-wal"]] if "-wal" in dbs and dbs["-wal"].stat().st_size else [])
        with sqlite_copy(paths) as con:
            row = con.execute("SELECT title, items FROM DBRemoteThread WHERE sequence=?", (sequence,)).fetchone()
        if not row:
            raise ValueError("그 스레드 행이 캐시에 없습니다")
        return row[0], json.loads(row[1] or "[]")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _phone_result(res):
    """도구 결과: 텍스트와 그림 수. 결과 문자열이 JSON 이면 안의 text·image 를 꺼내고, 캐시에서 잘렸으면 잘린 그림 수를 센다."""
    texts, imgs, cut = [], 0, 0
    for r in res if isinstance(res, list) else []:
        if not isinstance(r, dict):
            continue
        t = r.get("text") or ""
        try:
            obj = json.loads(t)
            for c in obj.get("content", []) if isinstance(obj, dict) else []:
                if c.get("type") == "text":
                    texts.append(c.get("text") or "")
                elif c.get("type") == "image":
                    imgs += 1
        except ValueError:
            n = t.count("/9j/") + t.count("iVBORw0")
            cut += n
            head = t.split('{"type":"image"', 1)[0]
            texts.append(head)
    return "\n".join(texts), imgs, cut


def build_phone(case, events: list[dict], commands: list[dict], verdicts: list[dict], thread: str) -> dict:
    from parsers.android_chatgpt_remote import _unwrap, uuid7_ms
    ev = next((e for e in events if e.get("event") == "remote_thread_cached" and (e.get("keys") or {}).get("thread") == thread), None)
    if ev is None:
        raise ValueError("이 스레드의 휴대폰 캐시를 찾지 못했습니다")
    tag, _, rel = ev["source_ref"]["path"].partition(":")
    loc = ev["source_ref"].get("loc") or ""
    seq = int(loc.rsplit("sequence=", 1)[-1]) if "sequence=" in loc else int((ev.get("attrs") or {}).get("sequence") or 0)
    title, items = _phone_items(case, tag, rel, seq)
    # 호스트 판정(같은 turn_id 의 명령)
    vby = {v["cid"]: v for v in verdicts}
    by_turn = {}
    for c in commands:
        v = vby.get(c["cid"])
        if c.get("turn_id") and v and c.get("turn_id") not in by_turn:
            by_turn[c["turn_id"]] = {"cid": c["cid"], "label": v.get("label") or c.get("label"), "source": v.get("source"),
                                     "device": (v.get("attribution") or {}).get("device") or v.get("device") or "",
                                     "device_type": v.get("device_type") or "", "agreement": v.get("agreement") or "", "host": True}
    msgs, last_turn = [], None
    for i, it in enumerate(items):
        ct = it.get("content") if isinstance(it, dict) else None
        if not isinstance(ct, dict):
            continue
        tid = str(it.get("turn_id") or "")
        ms = uuid7_ms(tid)
        from datetime import datetime, timezone
        ts = datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if ms else ""
        if tid != last_turn:
            msgs.append({"line": i, "ts": ts, "role": "turn", "turn_id": tid, "trigger": ""})
            last_turn = tid
        t = ct.get("_type")
        base = {"line": i, "ts": "", "turn_id": tid}
        if t == "user":
            text = "\n".join(str(x.get("text") or "") for x in ct.get("inputs") or [] if isinstance(x, dict) and x.get("_type") == "text")
            imgs = sum(1 for x in ct.get("inputs") or [] if isinstance(x, dict) and x.get("_type") != "text")
            m = dict(base, role="user", text=_cut(text, TEXT_MAX), images=0, attached=imgs)
            if tid in by_turn:
                m["verdict"] = by_turn[tid]
            msgs.append(m)
        elif t == "assistant":
            msgs.append(dict(base, role="assistant", text=_cut(ct.get("text") or "", TEXT_MAX), phase=ct.get("phase") or ""))
        elif t == "reasoning":
            txt = "\n".join(map(str, ct.get("text") or [])) if isinstance(ct.get("text"), list) else str(ct.get("text") or "")
            if txt.strip():
                msgs.append(dict(base, role="assistant", text=_cut(txt, TEXT_MAX), phase="commentary"))
        elif t == "command":
            cmd = _unwrap(ct.get("command")) if isinstance(ct.get("command"), str) else ct.get("command")
            out = f"(종료 코드 {ct.get('exit_code')})\n" + str(ct.get("output") or "") if ct.get("exit_code") is not None else str(ct.get("output") or "")
            msgs.append(dict(base, role="tool", name="명령", input=_cut(cmd, TOOL_IO_MAX), summary=_tool_summary("", cmd),
                             output=_cut(out, TOOL_IO_MAX), out_line=None, images=0, error=ct.get("status") == "failed"))
        elif t == "tool":
            text, imgs, cutn = _phone_result(ct.get("result"))
            name = "/".join(x for x in (ct.get("server"), ct.get("name")) if x)
            arg = ct.get("arguments") or ct.get("input")
            msgs.append(dict(base, role="tool", name=name or "도구", input=_cut(arg, TOOL_IO_MAX) if arg else "(캐시에 입력 없음)",
                             summary=_tool_summary(name, arg) or ct.get("status") or "", output=_cut(text, TOOL_IO_MAX), out_line=None,
                             images=0, images_cut=cutn + imgs, error=ct.get("status") == "failed"))
        else:
            msgs.append(dict(base, role="system", kind=str(t), text=_cut(ct, 4000)))
    counts = {}
    for m in msgs:
        counts[m["role"]] = counts.get(m["role"], 0) + 1
    return {"session": thread, "source": "phone", "title": title,
            "file": {"tag": tag, "rel": rel, "source_type": "android_chatgpt_remote", "loc": loc},
            "files": [{"tag": tag, "rel": rel, "main": True}], "file_index": 0, "counts": counts, "messages": msgs}
