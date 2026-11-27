"""명령 묶기(설계서 9장).

제품마다 명령의 단위가 다르다.
- Claude: 트랜스크립트의 prompt_enqueued 하나가 명령 하나이다(하위 에이전트 파일의 사건은 제외).
  enqueue 본문이 user_prompt 와 같으면 그 프롬프트에 대응시키고, 같은 본문의 prompt_removed(absorbed_mid_turn)가
  있으면 끼어들기(steer)로 표시해 그 시점에 실행 중이던 명령의 하위 명령으로 둔다.
- Codex: rollout 의 user_prompt 하나가 명령 하나이다(주 스레드만). 앞선 메시지와 같은 turn_id 를 가진 메시지는
  새 턴을 만들지 않고 합쳐진 끼어들기(steer)이다(10_아티팩트분석_Codex.md 2.4절).
- 시스템 입력(하위 에이전트 보고, 환경 정보 주입 등)은 kind=system 으로 둔다.
- 명령의 구간은 그 명령의 시작 시각부터 다음 사람 명령 시작 전까지이다. 이 구간 안의 사건을 명령에 붙인다.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.event import Event

DEFAULT_SYSTEM_PREFIXES = ("<task-notification", "<agent-message")


@dataclass
class Command:
    cid: str
    cli_session: str              # 세션 키 값(Claude 는 CLI sessionId, Codex 는 thread ID)
    kind: str                     # human, steer, system
    enqueue: Event                # 명령 시작 사건(Claude: prompt_enqueued, Codex: user_prompt)
    prompt: Event | None = None
    removed: Event | None = None
    parent: str = ""              # steer 이면 흡수한 명령
    start: str = ""
    end: str = ""
    index: int = 0
    label: str = ""
    turn_id: str = ""             # Codex 턴 ID
    events: list = field(default_factory=list)

    def brief(self) -> dict:
        return {"cid": self.cid, "label": self.label, "kind": self.kind, "cli_session": self.cli_session,
                "turn_id": self.turn_id, "parent": self.parent, "enqueue_utc": self.enqueue.ts_utc,
                "start": self.start, "end": self.end, "content_head": self.enqueue.attrs.get("content_head"),
                "prompt_eid": self.prompt.eid if self.prompt else "", "enqueue_eid": self.enqueue.eid}


def session_key(e: Event) -> str:
    return e.keys.get("cli_session") or e.keys.get("thread") or ""


def build_commands(events: list[Event], system_prefixes=DEFAULT_SYSTEM_PREFIXES, product: str = "claude") -> list[Command]:
    if product == "codex":
        return _build_codex(events, system_prefixes)
    return _build_claude(events, system_prefixes)


def _label_and_span(cmds: list[Command], sess: str, sess_end: str):
    """사람 명령에 순번과 구간을, 끼어들기에 부모를 붙인다."""
    n = 0
    last = None
    for c in cmds:
        c.start = c.start or (c.prompt or c.enqueue).ts_utc
    for j, c in enumerate(cmds):
        c.cid = f"{sess[:8]}-{j+1:02d}"
    humans = [c for c in cmds if c.kind == "human"]
    def _body(c):
        a = c.enqueue.attrs
        return a.get("content_sha256") or a.get("content_head")

    for c in cmds:
        if c.kind == "human":
            if last is not None and last.kind == "human" and _body(c) and _body(c) == _body(last):
                # 바로 앞 사람 명령과 본문이 같은 재입력(Codex S4 P10 재입력, 10 12.5.1절): 새 순번을 주지 않는다
                c.index = last.index
                c.label = last.label.rstrip("r") + "r"
                continue
            n += 1
            c.index = n
            c.label = f"P{n:02d}"
            last = c
        elif c.kind == "steer":
            if not c.parent:
                c.parent = last.cid if last else ""
            par = next((x for x in cmds if x.cid == c.parent), last)
            c.label = (par.label if par else "P00") + "i"
            c.index = par.index if par else 0
            c.end = c.removed.ts_utc if c.removed else c.start
        else:
            c.label = "SYS"
            c.end = c.start
    for i, c in enumerate(humans):
        c.end = humans[i + 1].start if i + 1 < len(humans) else sess_end


def _build_claude(events, system_prefixes) -> list[Command]:
    tr = [e for e in events if e.source_type == "claude_transcript" and not e.attrs.get("subagent")]
    by_sess: dict[str, list[Event]] = {}
    for e in tr:
        c = e.keys.get("cli_session")
        if c:
            by_sess.setdefault(c, []).append(e)
    out: list[Command] = []
    for sess, evs in sorted(by_sess.items()):
        evs.sort(key=lambda e: (e.ts_utc, e.source_ref.loc))
        prompts = [e for e in evs if e.event == "user_prompt"]
        removed = [e for e in evs if e.event == "prompt_removed"]
        cmds: list[Command] = []
        for e in evs:
            if e.event != "prompt_enqueued":
                continue
            h = e.attrs.get("content_sha256")
            head = (e.attrs.get("content_head") or "").lstrip()
            pr = next((p for p in prompts if p.attrs.get("content_sha256") == h and p.ts_utc >= e.ts_utc), None)
            rm = next((r for r in removed if r.attrs.get("content_sha256") == h and r.ts_utc >= e.ts_utc), None)
            if head.startswith(tuple(system_prefixes)) or (pr and pr.attrs.get("origin.kind") == "peer"):
                kind = "system"
            elif pr is None and rm is not None:
                kind = "steer"
            else:
                kind = "human"
            if pr is not None:
                prompts.remove(pr)
            if rm is not None:
                removed.remove(rm)
            cmds.append(Command("", sess, kind, e, pr, rm))
        _label_and_span(cmds, sess, evs[-1].ts_utc if evs else "")
        out.extend(cmds)
    return out


def _build_codex(events, system_prefixes) -> list[Command]:
    roll = [e for e in events if e.source_type == "codex_rollout"]
    sub_threads = {e.keys.get("thread") for e in roll
                   if e.event == "session_started" and e.attrs.get("parent_thread")}
    by_sess: dict[str, list[Event]] = {}
    for e in roll:
        t = e.keys.get("thread")
        if t and t not in sub_threads:
            by_sess.setdefault(t, []).append(e)
    out: list[Command] = []
    for sess, evs in sorted(by_sess.items()):
        evs.sort(key=lambda e: (e.ts_utc, e.source_ref.loc))
        cmds: list[Command] = []
        by_turn: dict[str, Command] = {}
        for e in evs:
            if e.event != "user_prompt":
                continue
            head = (e.attrs.get("content_head") or "").lstrip()
            tid = e.keys.get("turn_id", "")
            if head.startswith(tuple(system_prefixes)) or e.attrs.get("provenance_type") not in (None, "user"):
                c = Command("", sess, "system", e, e, turn_id=tid)
            elif tid and tid in by_turn:
                c = Command("", sess, "steer", e, e, turn_id=tid)
                c.parent = "@" + tid
            else:
                c = Command("", sess, "human", e, e, turn_id=tid)
                if tid:
                    by_turn[tid] = c
            cmds.append(c)
        _label_and_span_codex(cmds, sess, evs[-1].ts_utc if evs else "")
        out.extend(cmds)
    return out


def _label_and_span_codex(cmds, sess, sess_end):
    for j, c in enumerate(cmds):
        c.cid = f"{sess[:8]}-{j+1:02d}"
    turn_cid = {c.turn_id: c.cid for c in cmds if c.kind == "human" and c.turn_id}
    for c in cmds:
        if c.kind == "steer" and c.parent.startswith("@"):
            c.parent = turn_cid.get(c.parent[1:], "")
    _label_and_span(cmds, sess, sess_end)


def attach_events(cmds: list[Command], events: list[Event]):
    """사람 명령 구간 안의 W 사건을 명령에 붙인다. 하위 에이전트 스레드의 사건은 부모 스레드로 본다."""
    parent_of = {e.keys.get("thread"): e.attrs.get("parent_thread") for e in events
                 if e.event == "session_started" and e.keys.get("thread") and e.attrs.get("parent_thread")}
    humans = sorted([c for c in cmds if c.kind == "human"], key=lambda c: c.start)
    for e in events:
        if not e.ts_utc or e.device != "W":
            continue
        sess = session_key(e)
        sess = parent_of.get(sess, sess)
        for c in humans:
            if sess and sess != c.cli_session:
                continue
            if c.start <= e.ts_utc < (c.end or "9999"):
                c.events.append(e)
                break
