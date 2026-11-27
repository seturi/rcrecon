"""행위 요약(12_아티팩트분석_일반포렌식.md 2~8장).

명령(프롬프트)마다 그 구간의 사건 `Command.events` 를 범주별 행위로 묶는다.
원격 입력이 호스트에서 무엇을 했는지(증거 수준 4)를 한눈에 보이기 위한 것이다.

분류 규칙은 이 파일 위쪽의 표(CATEGORIES, TOOL_RULES, SHELL_PATTERNS, IGNORED_TOOLS)에 모아 둔다.
- 도구 이름으로 범주를 정하고, 셸 명령(PowerShell, Bash, CommandExecution)은 명령문을 보고 설치·삭제·예약을 더한다.
  셸 명령은 언제나 `command` 에 들고, 명령문이 설치·삭제·예약을 가리키면 같은 근거로 그 범주에도 든다.
  그래서 한 명령이 여러 범주에 들 수 있고, 범주별 개수를 더한 값은 도구 호출 수와 같지 않다.
- 어느 범주에도 들지 않는 도구는 `other`, 진행 표시용 내부 도구는 버린다.
- 명령문·경로는 160자까지만 싣고, 토큰·이메일·사용자 폴더 이름은 가린다. 주소의 질의 문자열은 싣지 않는다.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA = 1
MAX_TEXT = 160        # 항목 요약의 최대 글자 수
MAX_ITEMS = 200       # 범주별 항목 수 상한(개수는 상한 없이 센다)

CATEGORIES = [
    ("command", "명령 실행"),
    ("file_change", "파일 작성·수정"),
    ("file_read", "읽기·검색"),
    ("delete", "삭제"),
    ("scheduled_task", "예약 작업"),
    ("screen", "화면 조작"),
    ("web", "웹 접근"),
    ("subagent", "하위 에이전트"),
    ("install", "설치·제거"),
    ("approval", "승인"),
    ("other", "기타"),
]
CAT_KO = dict(CATEGORIES)

# 도구 이름 -> 범주. 위에서부터 처음 맞는 규칙을 쓴다. 셸 도구는 SHELL_TOOLS 에서 따로 다룬다.
TOOL_RULES = [
    ("file_change", re.compile(r"^(Write|Edit|MultiEdit|NotebookEdit)$")),
    ("file_read", re.compile(r"^(Read|Grep|Glob|LS|NotebookRead)$")),
    ("web", re.compile(r"^(WebSearch|WebFetch|Extension/web\.search|mcp__Claude_Browser__.*|mcp__Claude_in_Chrome__.*)$")),
    ("subagent", re.compile(r"^(Agent|Task|CollabAgentToolCall(/.*)?)$")),
    ("scheduled_task", re.compile(r"^(mcp__scheduled-tasks__(create|update|delete)_scheduled_task|codex_app/automation_update)$")),
    ("screen", re.compile(r"^(mcp__computer-use__.*)$")),
]
SHELL_TOOLS = {"PowerShell", "Bash", "CommandExecution"}
CODEX_JS_TOOL = "cua_repl/js"       # 화면 조작, 주소가 있으면 웹 접근
FILECHANGE_TOOL = "FileChange"
# 사람이 본 행위가 아닌 진행 표시·내부 전달 도구는 요약에서 뺀다.
IGNORED_TOOLS = re.compile(r"^(mcp__ccd_turn__.*|SubagentHandback|TodoWrite)$")

# 셸 명령문 -> 추가 범주
SHELL_PATTERNS = [
    ("install", re.compile(
        r"\b(winget|choco|scoop)\s+(install|uninstall|remove|upgrade)\b"
        r"|\b(pip3?|python\s+-m\s+pip)\s+(install|uninstall)\b|\bnpm\s+(install|i|uninstall|remove)\b"
        r"|\bmsiexec\b|\bapt(-get)?\s+(install|remove)\b"
        r"|\b(Add|Remove)-AppxPackage\b|\b(Install|Uninstall)-(Package|Module)\b", re.I)),
    ("delete", re.compile(
        r"(?<![\w.\-])(Remove-Item|rm|del|erase|rmdir|rd|ri)(?![\w.\-])"
        r"|DeleteDirectory|DeleteFile|\.Delete\(|::Delete\(|rmtree|\bgit\s+clean\b", re.I)),
    ("scheduled_task", re.compile(r"\bschtasks(\.exe)?\s+/(create|delete|change)\b|\b(Un)?Register-ScheduledTask\b|\bcrontab\b", re.I)),
]

# 승인과 관련된 사건
APPROVAL_EVENTS = {"permission_requested", "permission_resolved", "uac_consent", "computer_use_granted", "allowlist_granted"}

_WRAP = re.compile(r"^.*?\b(?:pwsh|powershell)(?:\.exe)?\"?\s+(?:-\w+\s+)*?-Command\s+", re.I | re.S)
_URL = re.compile(r"https?://[^\s\"'\\)]+")
_MASKS = [
    (re.compile(r"\b(?:sk|pk|ghp|gho|ghs|xox[abprs])[-_][A-Za-z0-9_\-]{10,}"), "<토큰>"),
    (re.compile(r"\bAKIA[0-9A-Z]{12,}\b"), "<토큰>"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"), "<토큰>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer <토큰>"),
    (re.compile(r"(?i)\b(token|password|passwd|secret|api[_-]?key|authorization)(\s*[=:]\s*)[^\s\"';&|]+"), r"\1\2<값>"),
    (re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+"), "<이메일>"),
    (re.compile(r"(?i)([A-Z]:[\\/]Users[\\/])[^\\/\s\"']+"), r"\1<사용자>"),
    (re.compile(r"(?i)(/Users/|/home/)[^/\s\"']+"), r"\1<사용자>"),
]


def clean(s, n: int = MAX_TEXT) -> str:
    """항목에 싣는 글: 공백 정리, 비밀값 가리기, 앞 n자만."""
    s = re.sub(r"\s+", " ", str(s if s is not None else "")).strip()
    for rx, rep in _MASKS:
        s = rx.sub(rep, s)
    return s if len(s) <= n else s[:n - 1] + "…"


def _url(s) -> str:
    """주소에서 질의 문자열과 조각을 뺀다."""
    m = _URL.search(str(s or ""))
    if not m:
        return ""
    u = m.group(0).rstrip(".,;")
    return u.split("?")[0].split("#")[0] + ("?…" if "?" in u else "")


def _short_tool(tool: str) -> str:
    return tool.split("__")[-1] if tool.startswith("mcp__") else tool


def _ref(e) -> str:
    return f"{e.source_ref.path}:{e.source_ref.loc}"


def shell_text(a: dict) -> str:
    c = a.get("command") or ""
    return _WRAP.sub("", c, count=1) if a.get("tool") == "CommandExecution" else c


def tool_category(tool: str) -> str:
    if tool in SHELL_TOOLS:
        return "command"
    for cat, rx in TOOL_RULES:
        if rx.match(tool):
            return cat
    return "other"


class _Acc:
    def __init__(self):
        self.cats = {k: {"count": 0, "items": []} for k, _ in CATEGORIES}
        self._approvals: dict = {}

    def add(self, cat, summary, e, tool="", sub=False, **extra):
        c = self.cats[cat]
        it = {"summary": clean(summary), "ref": _ref(e), "ts": e.ts_utc, "tool": tool, "sub": bool(sub)}
        if cat == "approval":
            # 같은 원본 파일의 같은 승인 기록이 되풀이되면(Codex 앱 로그의 reveal 요청 등) 한 항목으로 묶고 횟수만 적는다.
            key = (it["summary"], e.source_ref.path)
            prev = self._approvals.get(key)
            if prev is not None:
                prev["repeat"] = prev.get("repeat", 1) + 1
                return prev
            self._approvals[key] = it
        c["count"] += 1
        it.update({k: v for k, v in extra.items() if v})
        if len(c["items"]) < MAX_ITEMS:
            c["items"].append(it)
        return it


def _is_sub(e, cmd) -> bool:
    if e.attrs.get("subagent"):
        return True
    t = e.keys.get("thread")
    return bool(t and cmd.cli_session and t != cmd.cli_session)


def _shell(acc, e, cmd, sub):
    a = e.attrs
    text = shell_text(a)
    it = acc.add("command", text, e, a.get("tool", ""), sub)
    code = a.get("exit_code")
    if code not in (None, "", 0, "0"):
        it["exit_code"] = code
    # 범주 판정은 명령의 앞부분과 끝부분을 함께 본다(긴 명령은 파서가 앞·끝 200자만 싣는다)
    tail = str(a.get("command_tail") or "")
    for cat, rx in SHELL_PATTERNS:
        if rx.search(text):
            acc.add(cat, text, e, a.get("tool", ""), sub)
        elif tail and rx.search(tail):
            acc.add(cat, "… " + tail, e, a.get("tool", ""), sub)   # 끝부분에서만 보이면 끝부분을 보인다


def _screen_summary(a) -> str:
    h = str(a.get("arguments_head") or "")
    m = re.search(r'"title":\s*"([^"]*)"', h)
    if m:
        return "화면 조작: " + m.group(1)
    m = re.search(r'"completion_summary":\s*"([^"]*)"', h)
    if m:
        return "화면 조작 마침: " + m.group(1)
    calls = list(dict.fromkeys(re.findall(r"\.(\w+)\(", h)))[:4]
    return "화면 조작: " + (", ".join(calls) if calls else h)


def _tool_call(acc, e, cmd, sub, backups):
    a = e.attrs
    tool = a.get("tool") or ""
    if not tool or IGNORED_TOOLS.match(tool):
        return
    if tool in SHELL_TOOLS:
        _shell(acc, e, cmd, sub)
        return
    if tool == FILECHANGE_TOOL:
        paths = _as_list(a.get("paths"))
        types = _as_list(a.get("change_types"))
        for i, p in enumerate(paths or [""]):
            t = types[i] if i < len(types) else (types[0] if types else "")
            if t == "delete":
                acc.add("delete", f"파일 삭제: {p}", e, tool, sub)
            else:
                acc.add("file_change", f"{ {'add': '새 파일', 'update': '수정'}.get(t, t or '변경') }: {p}", e, tool, sub)
        return
    if tool == CODEX_JS_TOOL:
        h = str(a.get("arguments_head") or "")
        if re.search(r"createBrowserTab|\.navigate\(|goto\(", h) and _url(h):
            acc.add("web", "열기: " + _url(h), e, tool, sub)
        else:
            acc.add("screen", _screen_summary(a), e, tool, sub)
        return
    cat = tool_category(tool)
    if cat == "file_change":
        it = acc.add(cat, f"{tool} {a.get('file_path', '')}", e, tool, sub)
        backups[e.keys.get("uuid", "")] = it
    elif cat == "file_read":
        it = acc.add(cat, f"{tool} " + (a.get("file_path") or " ".join(x for x in (a.get("path"), a.get("pattern")) if x)), e, tool, sub)
    elif cat == "web":
        if tool == "WebSearch":
            s = "검색: " + str(a.get("query") or "")
        elif tool == "Extension/web.search":
            s = "웹 검색(검색어는 기록에 없음)"
        elif _url(a.get("url")):
            s = "열기: " + _url(a.get("url"))
        else:
            s = "브라우저 " + _short_tool(tool)
        acc.add(cat, s, e, tool, sub)
    elif cat == "subagent":
        if tool in ("Agent", "Task"):
            acc.add(cat, f"하위 에이전트 시작 요청: {a.get('description') or a.get('prompt_head') or ''}", e, tool, sub,
                    tool_use_id=e.keys.get("tool_use_id"))
        else:
            acc.add(cat, f"하위 에이전트 호출: {tool.split('/', 1)[-1]}", e, tool, sub)
    elif cat == "scheduled_task":
        if tool == "codex_app/automation_update":
            h = str(a.get("arguments_head") or "")
            mode = (re.search(r'"mode":\s*"(\w+)"', h) or [None, ""])[1]
            status = (re.search(r'"status":\s*"(\w+)"', h) or [None, ""])[1]
            name = (re.search(r'"name":\s*"([^"]*)"', h) or [None, ""])[1]
            ko = {"create": "만들기", "update": "바꾸기", "delete": "지우기"}.get(mode, mode or "호출")
            acc.add(cat, f"예약 작업 {ko}" + (f", 상태 {status}" if status else "") + (f": {name}" if name else ""), e, tool, sub, kind=mode)
        else:
            mode = tool.split("__")[-1].split("_")[0]
            ko = {"create": "만들기", "update": "바꾸기", "delete": "지우기"}.get(mode, mode)
            acc.add(cat, f"예약 작업 {ko}: " + str(a.get("title") or a.get("description") or a.get("taskId") or ""), e, tool, sub, kind=mode)
    elif cat == "screen":
        extra = f" {a['app']}" if a.get("app") else ""
        acc.add(cat, f"화면 조작: {_short_tool(tool)}{extra}", e, tool, sub)
    else:
        extra = a.get("skill") or a.get("query") or ""
        acc.add("other", f"{_short_tool(tool)} {extra}".strip(), e, tool, sub)


def _as_list(v) -> list:
    if isinstance(v, list):
        return v
    if isinstance(v, str) and v.startswith("["):
        try:
            return json.loads(v.replace("'", '"'))
        except ValueError:
            return re.findall(r"'((?:[^'\\]|\\.)*)'", v)
    return [v] if v else []


def command_behaviors(cmd) -> dict:
    """명령 하나의 범주별 행위. {범주: {count, items:[{summary, ref, ts, tool, sub}], truncated}} (빈 범주는 뺀다)."""
    acc = _Acc()
    backups: dict = {}
    sched_create = []
    sub_started: dict = {}
    for e in cmd.events:
        a = e.attrs
        sub = _is_sub(e, cmd)
        ev = e.event
        if ev == "tool_call":
            n0 = acc.cats["scheduled_task"]["count"]
            _tool_call(acc, e, cmd, sub, backups)
            if acc.cats["scheduled_task"]["count"] > n0 and acc.cats["scheduled_task"]["items"]:
                it = acc.cats["scheduled_task"]["items"][-1]
                if it.get("kind") == "create":
                    sched_create.append(it)
            tu = e.keys.get("tool_use_id")
            if tu and a.get("tool") in ("Agent", "Task"):
                sub_started[tu] = acc.cats["subagent"]["items"][-1] if acc.cats["subagent"]["items"] else None
        elif ev == "subagent_started":
            tu = e.keys.get("tool_use_id")
            call = sub_started.get(tu)
            if call is not None:
                call.setdefault("more", []).append(_ref(e))
                call["summary"] = clean("하위 에이전트 시작: " + str(a.get("description") or a.get("agentType") or ""))
            else:
                acc.add("subagent", "하위 에이전트 시작: " + str(a.get("description") or a.get("agent_path") or a.get("agentType") or ""),
                        e, "subagent_started", sub, started=True)
        elif ev == "scheduled_task_created":
            tgt = sched_create[0] if sched_create else None
            if tgt is not None:
                tgt.setdefault("more", []).append(_ref(e))
            else:
                acc.add("scheduled_task", "예약 작업 정의 파일 생성: " + str(a.get("task_name") or a.get("skill_name") or ""), e, ev, sub, kind="create")
        elif ev == "other" and a.get("raw_kind") == "desktop_scheduled_tasks":
            acc.add("scheduled_task", f"예약 작업 목록 파일: {a.get('scheduled_task_count', '?')}개", e, ev, sub, kind="state")
        elif ev == "file_event":
            act = str(a.get("action") or "")
            if act in ("recycle", "delete", "deleted"):
                acc.add("delete", ("휴지통 이동: " if act == "recycle" else "삭제: ") + str(a.get("original_path") or a.get("path") or ""), e, ev, sub)
        elif ev == "other" and a.get("raw_kind") == "file-history-delta":
            it = backups.get(e.keys.get("uuid", "")) or backups.get(a.get("messageId", ""))
            if it is not None:
                it["backup"] = True
                it.setdefault("more", []).append(_ref(e))
            else:
                acc.add("file_change", "이전 판 백업 추적: " + str(a.get("trackingPath") or ""), e, "file-history", sub, backup=True)
        elif ev in APPROVAL_EVENTS:
            acc.add("approval", _approval_summary(e), e, ev, sub)
    for c in acc.cats.values():
        c["truncated"] = c["count"] > len(c["items"])
    return {k: v for k, v in acc.cats.items() if v["count"]}


def _approval_summary(e) -> str:
    a = e.attrs
    ev = e.event
    if ev == "permission_requested":
        what = a.get("tool") or a.get("method") or ""
        return "승인 요청: " + " ".join(x for x in (str(what), str(a.get("justification") or "")) if x)
    if ev == "permission_resolved":
        return "승인 결과: " + " ".join(str(x) for x in (a.get("decision"), a.get("op")) if x)
    if ev == "allowlist_granted":
        what = "웹 출처 허용" if a.get("allow_kind") == "origin" else "화면 조작 앱 허용"
        return f"{what}(허용 목록): {a.get('target') or ''}"
    if ev == "computer_use_granted":
        return f"화면 조작 허용: {a.get('displayName') or a.get('bundleId') or ''} ({a.get('tier') or '-'})"
    return "UAC 동의 " + " ".join(str(a[k]) for k in ("image", "process", "result") if a.get(k))


def build_behaviors(cmds, verdicts, case=None) -> dict:
    vmap = {v.cid: v for v in verdicts}
    out = []
    for c in cmds:
        if c.kind != "human":
            continue
        v = vmap.get(c.cid)
        beh = command_behaviors(c)
        out.append({
            "cid": c.cid, "label": c.label, "source": getattr(v, "source", ""), "host_source": getattr(v, "host_source", ""),
            "enqueue_utc": c.enqueue.ts_utc, "content_head": clean(c.enqueue.attrs.get("content_head") or "", 80),
            "n_events": len(c.events), "categories": beh,
            "counts": {k: x["count"] for k, x in beh.items()},
        })
    return {"schema": SCHEMA, "product": getattr(case, "product", ""),
            "categories": [{"id": k, "name": n} for k, n in CATEGORIES],
            "limits": {"text": MAX_TEXT, "items_per_category": MAX_ITEMS},
            "commands": out}


def write_behaviors(out_dir, cmds, verdicts, case=None) -> dict:
    doc = build_behaviors(cmds, verdicts, case)
    (Path(out_dir) / "behaviors.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return doc
