"""세션 키 그래프(설계서 8장).

식별자(cli:<UUID>, local:<ID>, cse:<ID>)를 노드로, 같은 세션임을 보이는 근거를 간선으로 둔다.
간선 종류
- record    : 한 원본 레코드 안에 두 식별자가 함께 있음(가장 강함)
- adjacent  : 같은 로그 파일에서 바로 앞 줄의 세션과 이어짐(main.log 의 prev_local)
- cwd_time  : 작업 폴더가 같고 시작 시각이 가까움(간접)
기기 사이 연결 키
- direct    : 같은 식별자 값이 W 와 A 양쪽 원본에 있음(예: cse)
- indirect  : 시각 구간 겹침 등 대조가 필요한 근거
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from core.event import Event
from core.timenorm import diff_ms

ID_KEYS = ("cli_session", "local", "cse", "thread")
PREFIX = {"cli_session": "cli", "local": "local", "cse": "cse", "thread": "thread"}
HOST_KEYS = ("env",)   # 호스트 단위 키: 세션을 합치는 데 쓰지 않고 기기 쌍 표로 따로 낸다
CWD_TIME_MAX_MS = 15_000


def node(k: str, v: str) -> str:
    return f"{PREFIX[k]}:{v}"


@dataclass
class Edge:
    a: str
    b: str
    kind: str
    eid: str
    ref: str
    note: str = ""


@dataclass
class SessionGroup:
    gid: str
    nodes: set = field(default_factory=set)
    edges: list = field(default_factory=list)
    devices_by_node: dict = field(default_factory=dict)   # node -> {"W", "A"}

    def ids(self, kind: str) -> list:
        p = PREFIX[kind] + ":"
        return sorted(n[len(p):] for n in self.nodes if n.startswith(p))

    def cross_device(self) -> dict:
        direct = [n for n, d in self.devices_by_node.items() if {"W", "A"} <= d]
        return {"direct": sorted(direct)}

    def to_dict(self) -> dict:
        return {
            "gid": self.gid, "cli_session": self.ids("cli_session"), "local": self.ids("local"),
            "cse": self.ids("cse"), "thread": self.ids("thread"),
            "edges": [vars(e) for e in self.edges],
            "devices_by_node": {k: sorted(v) for k, v in self.devices_by_node.items()},
            "cross_device": self.cross_device(),
        }


class _UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[rb] = ra


def build_groups(events: list[Event]) -> tuple[list[SessionGroup], dict]:
    """세션 그룹 목록과 {node: gid} 를 돌려준다."""
    uf = _UF()
    edges: list[Edge] = []
    devs: dict[str, set] = defaultdict(set)

    def ref(e):
        return f"{e.source_ref.path}:{e.source_ref.loc}"

    for e in events:
        ns = [node(k, e.keys[k]) for k in ID_KEYS if e.keys.get(k)]
        for n in ns:
            uf.find(n)
            devs[n].add(e.device)
        for i in range(1, len(ns)):
            uf.union(ns[0], ns[i])
            edges.append(Edge(ns[0], ns[i], "record", e.eid, ref(e), e.attrs.get("raw_kind", e.event)))
        prev = e.attrs.get("prev_local")
        if prev and e.keys.get("cse"):
            a, b = node("local", prev), node("cse", e.keys["cse"])
            uf.union(a, b)
            edges.append(Edge(a, b, "adjacent", e.eid, ref(e), "main.log 바로 앞 session_started"))

    # cwd_time: Desktop 세션 시작(local, cwd)과 트랜스크립트 첫 프롬프트(cli_session, cwd)
    starts = [e for e in events if e.event == "session_started" and e.keys.get("local") and e.attrs.get("cwd")]
    firsts = {}
    for e in events:
        if e.event == "user_prompt" and e.keys.get("cli_session") and e.attrs.get("cwd") and e.ts_utc:
            c = e.keys["cli_session"]
            if c not in firsts or e.ts_utc < firsts[c].ts_utc:
                firsts[c] = e
    for s in starts:
        for c, f in firsts.items():
            if _norm_path(s.attrs["cwd"]) != _norm_path(f.attrs["cwd"]) or not s.ts_utc:
                continue
            gap = diff_ms(f.ts_utc, s.ts_utc)
            if 0 <= gap <= CWD_TIME_MAX_MS + s.ts_err_ms:
                a, b = node("local", s.keys["local"]), node("cli_session", c)
                if uf.find(a) != uf.find(b):
                    uf.union(a, b)
                    edges.append(Edge(a, b, "cwd_time", s.eid, ref(s),
                                      f"작업 폴더 일치, 첫 프롬프트까지 {gap/1000:.1f}초"))

    groups: dict[str, SessionGroup] = {}
    for n in list(uf.p):
        r = uf.find(n)
        g = groups.setdefault(r, SessionGroup(gid=""))
        g.nodes.add(n)
        g.devices_by_node[n] = devs.get(n, set())
    for ed in edges:
        groups[uf.find(ed.a)].edges.append(ed)
    out = []
    for i, (r, g) in enumerate(sorted(groups.items(), key=lambda kv: sorted(kv[1].nodes)[0])):
        g.gid = f"G{i+1}"
        out.append(g)
    index = {n: g.gid for g in out for n in g.nodes}
    return out, index


def session_summaries(groups: list[SessionGroup], index: dict, events: list[Event], cmds) -> list[dict]:
    """세션 그룹마다 제목·작업 폴더·소속 명령(cid)을 붙인 목록(sessions.json). 명령은 cli_session 또는
    thread 노드로 그룹을 찾는다. 제목과 작업 폴더는 PC 원본을 먼저 쓰고, 없으면 휴대폰 원본을 쓴다."""
    info: dict[str, dict] = {g.gid: {"title": "", "title_device": "", "title_source": "", "cwd": "", "cids": []} for g in groups}
    best: dict[str, tuple] = {}
    for e in sorted(events, key=lambda x: (x.device != "W", x.ts_utc or "")):
        gid = next((index.get(node(k, e.keys[k])) for k in ID_KEYS if e.keys.get(k)), None)
        if not gid:
            continue
        d = info[gid]
        cand = _title_candidate(e)
        if cand:
            rank, t, src = cand
            cur = best.get(gid)
            # 순위가 높으면(숫자가 작으면) 바꾸고, 같은 순위면 더 나중 값(이름을 바꾼 경우)을 쓴다
            if cur is None or rank < cur[0] or (rank == cur[0] and (e.ts_utc or "") >= cur[1]):
                best[gid] = (rank, e.ts_utc or "", t, e.device, src)
        c = e.attrs.get("cwd")
        if not d["cwd"] and isinstance(c, str) and c and e.device == "W":
            d["cwd"] = c
    for gid, (_r, _t, t, dev, src) in best.items():
        info[gid].update(title=t, title_device=dev, title_source=src)
    for c in cmds:
        cs = c.cli_session
        gid = index.get(node("cli_session", cs)) or index.get(node("thread", cs)) if cs else None
        if gid:
            info[gid]["cids"].append(c.cid)
    return [dict(g.to_dict(), **info[g.gid]) for g in groups]


def _title_candidate(e: Event):
    """세션 제목 후보 (순위, 제목, 출처). 앱이 붙인 제목을 첫 프롬프트보다 앞에 둔다.
    0: Codex session_index.jsonl thread_name, 1: Claude 트랜스크립트 custom-title·Code 탭 세션 파일 title,
    2: 휴대폰 원격 스레드 캐시 title, 3: 그 밖의 title 값(Codex state_5 threads.title 은 첫 프롬프트)."""
    a = e.attrs or {}
    rk = a.get("raw_kind") or ""
    def ok(v):
        return isinstance(v, str) and v.strip()
    if ok(a.get("thread_name_head")):
        return 0, a["thread_name_head"].strip(), "session_index"
    if rk == "custom-title" and ok(a.get("content_head")):
        return 1, a["content_head"].strip(), "custom-title"
    if e.source_type == "claude_desktop" and ok(a.get("title_head")):
        return 1, a["title_head"].strip(), "세션 파일"
    if e.event == "remote_thread_cached" and ok(a.get("title")):
        return 2, a["title"].strip(), "휴대폰 캐시"
    t = a.get("title_head") or a.get("title")
    if ok(t):
        return 3, t.strip(), e.source_type
    return None


def _norm_path(p: str) -> str:
    return p.replace("/", "\\").rstrip("\\").lower()


def host_pairs(events: list[Event]) -> list[dict]:
    """환경 ID(env)가 어느 기기의 어느 원본에 나타나는지 모은다. W 와 A 양쪽에 있으면 기기 쌍의 직접 키이다."""
    by_env: dict[str, dict] = {}
    for e in events:
        v = e.keys.get("env")
        if not v:
            continue
        d = by_env.setdefault(v, {"env": v, "devices": set(), "refs": [], "events": set()})
        d["devices"].add(e.device)
        d["events"].add(e.event)
        if len(d["refs"]) < 20:
            d["refs"].append(f"{e.device} {e.source_ref.path}:{e.source_ref.loc}")
    out = []
    for v, d in sorted(by_env.items()):
        out.append({"env": v, "devices": sorted(d["devices"]), "events": sorted(d["events"]),
                    "direct_pair_key": {"W", "A"} <= d["devices"], "refs": d["refs"]})
    return out
