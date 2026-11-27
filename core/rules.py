"""판정 규칙 엔진(설계서 10장).

규칙 파일의 각 규칙은 type 으로 평가기를 고르고 params 로 매개변수를 받는다.
평가 결과(Finding)는 적용됨(applied), 적용 불가(not_applicable: 필요한 원본 없음 또는 수집 범위 밖),
불성립(not_met) 가운데 하나이며, 적용된 경우 결론과 근거 사건을 가진다.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from core.commands import Command
from core.linker import SessionGroup
from core.timenorm import diff_ms

LEVEL_RANK = {"direct": 3, "cross_device": 2, "circumstantial": 1, "context": 0}
HOST_SOURCES = ("win_full", "win_evt", "win_evtjson")


@dataclass
class Finding:
    rule: str
    level: str
    status: str            # applied, not_met, not_applicable
    conclusion: str = ""   # remote, local, host_presence
    detail: str = ""
    evidence: list = field(default_factory=list)   # [eid, ...]
    refs: list = field(default_factory=list)       # ["source:path:loc", ...]
    values: dict = field(default_factory=dict)
    host_only: bool = False   # 이 규칙이 PC 원본만으로 평가되는가(07 6.2절 조합 H)
    candidate: bool = False   # 규칙 파일에서 후보로 표시된 규칙인가
    independent: bool = True  # 확정 판단(독립 원본 2개 일치)에 세는 원본인가. 클라이언트가 정한 값은 세지 않는다(10-2)


@dataclass
class Verdict:
    cid: str
    label: str
    source: str            # remote, local, system, undetermined, conflict
    device: str            # A, W, "" (remote 이면 A 또는 원격 일반)
    top_level: str
    findings: list
    notes: list = field(default_factory=list)
    host_source: str = ""  # PC 원본 규칙만으로 낸 결론(remote, local, undetermined, conflict)
    host_level: str = ""   # 그 결론의 최고 근거 단계
    agreement: str = ""    # confirmed(독립 원본 2개 이상 일치), single(원본 1개, 후보), conflict, none(09 12.2절 4단계)
    agreement_rules: list = field(default_factory=list)
    device_type: str = ""  # 원격 클라이언트 종류(예: Android). 특정 기기 귀속이 아니다(10 12.5.2절)
    attribution: dict = field(default_factory=dict)  # 특정 기기 귀속: {"device": "A", "unit": "prompt"|"connection", "rules": [...]}


def load_rules(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _ref(e):
    return f"{e.source_ref.path}:{e.source_ref.loc}"


class Engine:
    def __init__(self, ruleset: dict, events, groups: list[SessionGroup], node_index: dict,
                 cmds: list[Command], case):
        self.rs = ruleset
        self.events = events
        self.groups = groups
        self.node_index = node_index
        self.cmds = cmds
        self.case = case
        self.have = {s.key for s in case.sources}
        self.by_type = {}
        for e in events:
            self.by_type.setdefault(e.event, []).append(e)
        self.pkg = case.android_package or "com.anthropic.claude"

    # ---------- 보조 ----------
    def group_of(self, cli: str) -> SessionGroup | None:
        gid = self.node_index.get(f"cli:{cli}") or self.node_index.get(f"thread:{cli}")
        return next((g for g in self.groups if g.gid == gid), None)

    def first_human(self, cli: str) -> Command | None:
        hs = [c for c in self.cmds if c.cli_session == cli and c.kind == "human"]
        return min(hs, key=lambda c: c.start) if hs else None

    def _missing(self, rule) -> list:
        return [k for k in rule.get("requires", []) if k not in self.have]

    # ---------- 평가 ----------
    def evaluate(self) -> list[Verdict]:
        verdicts = []
        for c in self.cmds:
            if c.kind == "system":
                f = Finding("SYS", "direct", "applied", "system", "시스템 입력(하위 에이전트 보고, 자동 주입 등)",
                            [c.enqueue.eid], [_ref(c.enqueue)], host_only=True)
                verdicts.append(Verdict(c.cid, c.label, "system", "", "direct", [f], [], "system", "direct"))
                continue
            fs = []
            for rule in self.rs["rules"]:
                if rule.get("scope") == "case":
                    continue
                host_only = all(k in HOST_SOURCES for k in rule.get("requires", []))
                miss = self._missing(rule)
                if miss:
                    fs.append(Finding(rule["id"], rule["level"], "not_applicable",
                                      detail=f"필요한 원본 없음: {', '.join(miss)}", host_only=host_only,
                                      candidate=bool(rule.get("candidate"))))
                    continue
                fn = getattr(self, "r_" + rule["type"])
                f = fn(rule, c)
                if f is not None:
                    f.host_only = host_only
                    f.candidate = bool(rule.get("candidate"))
                    f.independent = rule.get("independent", True)
                    fs.append(f)
            v = self._combine(c, fs)
            hv = self._combine(c, [f for f in fs if f.host_only])
            v.host_source, v.host_level = hv.source, hv.top_level
            self._agreement(v)
            self._attribution(v)
            verdicts.append(v)
        return verdicts

    @staticmethod
    def _agreement(v):
        """직접 근거끼리 독립 원본 몇 개가 같은 결론을 냈는가(09 12.2절 4단계: 두 원본 일치=확정, 하나=후보).
        클라이언트가 정한 값처럼 독립 원본이 아닌 규칙(independent=false)은 세지 않는다(09-2 12장, 10-2 14장)."""
        direct = [f for f in v.findings if f.status == "applied" and f.level == "direct"
                  and f.conclusion in ("remote", "local") and f.independent]
        concl = {f.conclusion for f in direct}
        if not direct:
            v.agreement = "none"
        elif len(concl) > 1:
            v.agreement = "conflict"
        else:
            v.agreement = "confirmed" if len({f.rule for f in direct}) >= 2 else "single"
        v.agreement_rules = sorted({f.rule for f in direct})

    @staticmethod
    def _attribution(v):
        """특정 기기 귀속은 프롬프트·연결 단위 직접 키가 있을 때만 단다. 기기 종류(Android)는 귀속이 아니다."""
        att = [f for f in v.findings if f.status == "applied" and f.values.get("attribution")]
        types = {f.values.get("device_type") for f in v.findings if f.status == "applied" and f.values.get("device_type")}
        v.device_type = ",".join(sorted(t for t in types if t))
        if att:
            units = sorted({f.values["attribution"] for f in att})
            devs = sorted({f.values.get("device", "A") for f in att})
            v.attribution = {"device": ",".join(devs), "unit": units[0] if len(units) == 1 else ",".join(units),
                             "rules": sorted({f.rule for f in att})}
            bases = sorted({f.values["basis"] for f in att if f.values.get("basis")})
            if bases:
                v.attribution["basis"] = ",".join(bases)
            if v.source == "remote":
                v.device = ",".join(devs)

    def _combine(self, c: Command, fs: list[Finding]) -> Verdict:
        src_f = [f for f in fs if f.status == "applied" and f.conclusion in ("remote", "local")
                 and f.level != "context"]
        concl = {f.conclusion for f in src_f}
        notes = [f"{f.rule}: {f.detail}" for f in fs if f.status == "applied"
                 and (f.conclusion in ("host_presence", "session_remote_input", "other_device_hint")
                      or f.level == "context")]
        if not src_f:
            return Verdict(c.cid, c.label, "undetermined", "", "", fs, notes)
        if len(concl) > 1:
            # 정황 근거만 반대쪽이면 모순이 아니라 보강 불일치로 두고, 높은 단계 근거끼리 다르면 모순이다
            top = max(LEVEL_RANK[f.level] for f in src_f)
            tops = {f.conclusion for f in src_f if LEVEL_RANK[f.level] == top}
            if len(tops) > 1:
                return Verdict(c.cid, c.label, "conflict", "", "", fs, notes)
            concl = tops
        best = max(src_f, key=lambda f: LEVEL_RANK[f.level])
        out = concl.pop()
        devs = {f.values.get("device") for f in src_f if f.conclusion == out and f.values.get("device")
                and f.values.get("attribution")}
        dev = "W" if out == "local" else (devs.pop() if len(devs) == 1 else "")
        return Verdict(c.cid, c.label, out, dev, best.level, fs, notes)

    # ----- 세션 규칙 -----
    def _first_only(self, rule, c):
        if rule.get("applies_to") == "first_command":
            fh = self.first_human(c.cli_session)
            return fh is not None and fh.cid == c.cid
        return True

    def r_session_admitted_remote(self, rule, c):
        if not self._first_only(rule, c):
            return None
        g = self.group_of(c.cli_session)
        cses = set(g.ids("cse")) if g else set()
        adm = [e for e in self.by_type.get("session_admitted_remote", []) if e.keys.get("cse") in cses]
        ft = self._first_turn_events(g)
        if adm and not ft:
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           f"admitted session=cse_{adm[0].keys['cse']}", [e.eid for e in adm],
                           [_ref(e) for e in adm])
        return Finding(rule["id"], rule["level"], "not_met",
                       detail="admitted 줄 없음" if not adm else "trigger=first_turn 판정이 함께 있음")

    def _first_turn_events(self, g):
        if g is None:
            return []
        locs = set(g.ids("local"))
        return [e for e in self.by_type.get("rc_enabled", [])
                if e.attrs.get("trigger") == "first_turn" and e.attrs.get("prev_local") in locs]

    def r_session_first_turn(self, rule, c):
        if not self._first_only(rule, c):
            return None
        g = self.group_of(c.cli_session)
        ft = self._first_turn_events(g)
        if ft:
            gap = abs(diff_ms(ft[0].ts_utc, c.enqueue.ts_utc)) if ft[0].ts_utc else None
            ok = gap is not None and gap <= rule.get("params", {}).get("max_gap_ms", 15000) + ft[0].ts_err_ms
            if ok:
                return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                               f"trigger=first_turn, enqueue 와 {gap/1000:.1f}초 차이", [ft[0].eid], [_ref(ft[0])],
                               {"first_turn_gap_ms": gap})
            return Finding(rule["id"], rule["level"], "not_met", detail=f"first_turn 판정과 시각 차이 큼({gap})")
        return Finding(rule["id"], rule["level"], "not_met", detail="trigger=first_turn 판정 없음")

    def r_bridge_record_absent(self, rule, c):
        if not self._first_only(rule, c):
            return None
        g = self.group_of(c.cli_session)
        rc_on = bool(g and g.ids("cse"))
        n = sum(1 for e in self.by_type.get("session_bridge_connected", [])
                if e.source_type == "claude_transcript" and e.keys.get("cli_session") == c.cli_session)
        if rc_on and n == 0:
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           "원격 제어가 연결된 세션인데 bridge-session 레코드 0개", values={"bridge_records": 0})
        return Finding(rule["id"], rule["level"], "not_met",
                       detail=f"bridge-session 레코드 {n}개" if rc_on else "원격 제어 연결 흔적 없음",
                       values={"bridge_records": n})

    def _desktop_sessions(self, c):
        return [e for e in self.by_type.get("other", [])
                if e.attrs.get("raw_kind") == "desktop_session" and e.keys.get("cli_session") == c.cli_session]

    def r_session_steered_flag(self, rule, c):
        if not self._first_only({"applies_to": "first_command"}, c):
            return None      # 세션 단위 사실은 첫 명령에만 한 번 싣는다
        ds = self._desktop_sessions(c)
        if not ds:
            return Finding(rule["id"], rule["level"], "not_applicable", detail="Code 탭 세션 파일 없음")
        v = ds[0].attrs.get("steeredByRemoteClient")
        if v is True:
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           "steeredByRemoteClient=true(세션 단위)", [ds[0].eid], [_ref(ds[0])])
        return Finding(rule["id"], rule["level"], "not_met", detail=f"steeredByRemoteClient={v}")

    def r_session_not_steered(self, rule, c):
        ds = self._desktop_sessions(c)
        if not ds:
            return Finding(rule["id"], rule["level"], "not_applicable", detail="Code 탭 세션 파일 없음")
        e = ds[0]
        connected = bool(e.keys.get("cse"))
        if connected and e.attrs.get("steeredByRemoteClient") is False:
            # false 는 마지막 상태일 뿐이라 원격 입력이 없었다고 할 수 없다(09-2 4장 C1). 정황으로 낮춘다
            return Finding(rule["id"], rule.get("params", {}).get("connected_level", rule["level"]), "applied",
                           rule["conclusion"], "원격 제어 연결 세션, steeredByRemoteClient=false(마지막 상태)",
                           [e.eid], [_ref(e)])
        if not connected and e.attrs.get("steeredByRemoteClient") is False:
            # 원격 제어에 한 번도 연결되지 않은 세션에는 원격 입력이 들어올 수 없다
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           "원격 제어 미연결(bridgeSessionIds 없음), steeredByRemoteClient=false", [e.eid], [_ref(e)])
        if not connected:
            return Finding(rule["id"], rule["level"], "not_met", detail="원격 제어 연결 흔적 없음, steered 값 미상")
        return Finding(rule["id"], rule["level"], "not_met", detail="steeredByRemoteClient=true")

    def r_session_spawn_flag(self, rule, c):
        if not self._first_only(rule, c):
            return None
        ds = self._desktop_sessions(c)
        if not ds:
            return Finding(rule["id"], rule["level"], "not_applicable", detail="Code 탭 세션 파일 없음")
        sp = ds[0].attrs.get("remoteControlSpawn")
        if sp:
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           "remoteControlSpawn 있음", [ds[0].eid], [_ref(ds[0])])
        return Finding(rule["id"], rule["level"], "not_met", detail="remoteControlSpawn 없음")

    # ----- 프롬프트 규칙 -----
    def r_app_foreground_at(self, rule, c):
        t = c.enqueue.ts_utc
        fg = sorted([e for e in self.by_type.get("app_foreground", [])
                     if e.keys.get("pkg", self.pkg) == self.pkg and e.ts_utc and e.ts_utc <= t],
                    key=lambda e: e.ts_utc)
        if not fg:
            return Finding(rule["id"], rule["level"], "not_applicable", detail="enqueue 이전 전면 전환 기록 없음")
        last = fg[-1]
        st = str(last.attrs.get("state", "")).lower()
        if "resum" in st or "foreground" in st:
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           f"마지막 전환 {last.ts_utc} {st}", [last.eid], [_ref(last)])
        return Finding(rule["id"], rule["level"], "not_met", detail=f"마지막 전환 {last.ts_utc} {st}")

    # ----- 명령 규칙 -----
    def r_host_presence(self, rule, c):
        if c.kind != "human":
            return None
        # computer use 승인은 응답 기기가 기록되지 않아 PC 현장의 근거가 아니다(09 L2733, L3505). UAC 만 쓴다
        hits = [e for e in c.events if e.event == "uac_consent"]
        if hits:
            return Finding(rule["id"], rule["level"], "applied", rule["conclusion"],
                           ", ".join(f"{e.event} {e.ts_utc[11:23]}" for e in hits),
                           [e.eid for e in hits], [_ref(e) for e in hits])
        return Finding(rule["id"], rule["level"], "not_met", detail="PC 전용 승인 사건 없음")


def _cov_ts(e, k) -> str:
    return e.attrs.get(k + "_utc") or e.attrs.get(k)


# ---------------------------------------------------------------------------
# 두 제품 공용 평가기(2026-11-13). Engine 에 메서드로 붙인다.
# ---------------------------------------------------------------------------

def _near(events, t, window_ms):
    out = []
    for e in events:
        if e.ts_utc:
            d = abs(diff_ms(e.ts_utc, t))
            if d <= window_ms + e.ts_err_ms:
                out.append((d, e))
    return [e for _, e in sorted(out, key=lambda x: x[0])]


def _covered(self, source_type, t):
    for e in self.by_type.get("source_coverage", []):
        if e.source_type != source_type:
            continue
        st, en = e.attrs.get("start"), e.attrs.get("end")
        if st and en and st <= t <= en:
            return e
    return None


def r_prompt_flag(self, rule, c):
    """레코드 필드 하나로 출처를 판정한다(Claude queueSkipSlashCommands, Codex client_id_present)."""
    p = rule.get("params", {})
    if c.kind not in p.get("kinds", ["human"]):
        return Finding(rule["id"], rule["level"], "not_applicable", detail=f"{c.kind} 명령에는 적용하지 않음")
    if p.get("raw_kind"):
        cands = [e for e in self.by_type.get(p.get("event", "other"), [])
                 if e.attrs.get("raw_kind") == p["raw_kind"] and e.keys.get("turn_id") == c.turn_id
                 and e.keys.get("thread", c.cli_session) == c.cli_session]
        near = _near(cands, c.start, p.get("window_ms", 5000))
        src = near[0] if near else None
    else:
        src = c.prompt
    if src is None:
        return Finding(rule["id"], rule["level"], "not_applicable", detail="필드를 담은 레코드 없음")
    v = src.attrs.get(p["field"])
    if v is True:
        concl = p.get("true_means")
    elif v is False or (v is None and p.get("absent_as_false")):
        concl = p.get("false_means")
    else:
        return Finding(rule["id"], rule["level"], "not_met", detail=f"{p['field']}={v}")
    vals = {"field": p["field"], "value": v}
    if concl == "remote" and p.get("device"):
        vals["device"] = p["device"]
    lvl = rule["level"]
    det = f"{p['field']}={v}"
    if not (v is True) and p.get("false_level"):
        # 키가 없다는 사실은 반대 결론의 증명이 아니다(09 R5: 다른 원본으로 보강해야 함)
        lvl = p["false_level"]
    if p.get("desktop_session_only") and not self._desktop_sessions(c):
        # 터미널 CLI 세션에는 로컬 입력에도 이 표지가 붙는 경로가 있다(09-2 2.6절). 단독 근거로 쓰지 않는다
        lvl, det = "circumstantial", det + "(Code 탭 세션 파일 없음: 터미널 CLI 세션일 수 있어 정황으로만 씀)"
    return Finding(rule["id"], lvl, "applied", concl, det, [src.eid], [_ref(src)], vals)


def r_local_input_log(self, rule, c):
    """PC 화면 입력이 앱 로그에 남는지로 판정한다. 있으면 로컬, 로그 범위 안인데 없으면 원격(부재 판정)."""
    p = rule.get("params", {})
    st = p["source_type"]
    logs = [e for e in self.by_type.get("local_input_logged", []) if e.source_type == st]
    t = c.enqueue.ts_utc
    first = self.first_human(c.cli_session)
    is_first = first is not None and first.cid == c.cid and c.kind == "human"
    if c.kind == "steer":
        methods, window = p.get("methods_steer", []), p.get("steer_window_ms", 30000)
    elif is_first and p.get("methods_first"):
        methods, window = p["methods_first"], p.get("first_window_ms", 15000)
    else:
        methods, window = p.get("methods", []), p.get("window_ms", 1000)
    g = self.group_of(c.cli_session)
    locals_ = set(g.ids("local")) if g else set()

    def same_session(e):
        if p.get("match") == "thread":
            return e.keys.get("thread") == c.cli_session
        return not e.keys.get("local") or e.keys.get("local") in locals_

    cands = [e for e in logs if e.attrs.get("method") in methods and same_session(e)]
    if p.get("match_length"):
        n = c.enqueue.attrs.get("content_len")
        if n is not None:
            cands = [e for e in cands if e.attrs.get("messageLength") in (None, n)]
    hit = _near(cands, t, window)
    if hit:
        e = hit[0]
        return Finding(rule["id"], rule["level"], "applied", "local",
                       f"{e.attrs.get('method')} 줄, {abs(diff_ms(e.ts_utc, t)) / 1000:.1f}초 차이",
                       [e.eid], [_ref(e)], {"method": e.attrs.get("method")})
    if is_first and p.get("remote_first_raw_kind"):
        rk = [e for e in self.by_type.get("other", []) if e.attrs.get("raw_kind") == p["remote_first_raw_kind"]]
        h2 = _near(rk, t, window)
        if h2:
            return Finding(rule["id"], rule["level"], "applied", "remote",
                           f"{p['remote_first_raw_kind']} 줄(원격 첫 입력 경로)", [h2[0].eid], [_ref(h2[0])])
    cov = _covered(self, st, t)
    if cov is None:
        return Finding(rule["id"], rule["level"], "not_applicable", detail=f"{st} 수집 범위 밖")
    if p.get("absence_requires_rc") and not (g and g.ids("cse")):
        # 줄 없음 = 원격은 원격 제어가 켜진 세션에만 적용한다(09-2 5.6절)
        return Finding(rule["id"], rule["level"], "not_applicable", detail="원격 제어가 연결되지 않은 세션이라 부재 판정을 하지 않음")
    ok = p.get("absence_origin_kinds")
    if ok and c.prompt is not None and c.prompt.attrs.get("origin.kind") not in ok:
        # 예약 작업·동료 세션 전송도 이 줄을 남기지 않는다(09-2 5.5절 M6). 사람 입력에만 적용한다
        return Finding(rule["id"], rule["level"], "not_applicable",
                       detail=f"origin.kind={c.prompt.attrs.get('origin.kind')}: 사람 입력이 아니라 부재 판정을 하지 않음")
    return Finding(rule["id"], rule["level"], "applied", "remote",
                   f"{st} 범위 안인데 PC 입력 줄 없음({'/'.join(methods)})", [cov.eid], [_ref(cov)],
                   {"absence": True})


def r_turn_trigger(self, rule, c):
    """Codex 턴 속성(turn_attribution.turn_trigger)으로 판정한다. 끼어들기는 부모 턴의 속성이므로 적용하지 않는다."""
    p = rule.get("params", {})
    if c.kind != "human":
        return Finding(rule["id"], rule["level"], "not_applicable", detail="끼어들기는 새 턴을 만들지 않음")
    ts = [e for e in self.by_type.get("turn_started", []) if e.keys.get("turn_id") == c.turn_id]
    if not ts:
        return Finding(rule["id"], rule["level"], "not_met", detail="같은 turn_id 의 task_started 없음")
    trig = ts[0].attrs.get("turn_trigger")
    dev_map = p.get("device_map", {"remote_android": "A"})
    if trig in p.get("local_values", ["composer"]):
        return Finding(rule["id"], rule["level"], "applied", "local", f"turn_trigger={trig}",
                       [ts[0].eid], [_ref(ts[0])], {"turn_trigger": trig})
    if trig and str(trig).startswith(p.get("remote_prefix", "remote")):
        vals = {"turn_trigger": trig}
        if dev_map.get(trig):
            vals["device_type"] = dev_map[trig]   # 기기 종류(Android). 특정 기기가 아니다(10 12.5.2절)
        return Finding(rule["id"], rule["level"], "applied", "remote", f"turn_trigger={trig}",
                       [ts[0].eid], [_ref(ts[0])], vals)
    return Finding(rule["id"], rule["level"], "not_met", detail=f"turn_trigger={trig}")


def r_session_trigger_summary(self, rule, c):
    """스레드 안에 원격 턴이 하나라도 있으면 그 스레드에서 원격 제어가 행사되었다(세션 단위 사실)."""
    first = self.first_human(c.cli_session)
    if first is None or first.cid != c.cid:
        return None
    ts = [e for e in self.by_type.get("turn_started", []) if e.keys.get("thread") == c.cli_session
          and not e.attrs.get("inherited_trigger")]   # 하위 에이전트가 이어받은 턴은 독립 근거가 아니다(10 R6)
    rem = [e for e in ts if str(e.attrs.get("turn_trigger", "")).startswith("remote")]
    if rem:
        kinds = sorted({str(e.attrs.get("turn_trigger")) for e in rem})
        return Finding(rule["id"], rule["level"], "applied", "session_remote_input",
                       f"원격 턴 {len(rem)}/{len(ts)}개({', '.join(kinds)})", [rem[0].eid], [_ref(rem[0])])
    return Finding(rule["id"], rule["level"], "not_met", detail=f"원격 턴 0/{len(ts)}개")


for _fn in (r_prompt_flag, r_local_input_log, r_turn_trigger, r_session_trigger_summary):
    setattr(Engine, _fn.__name__, _fn)



# ---------------------------------------------------------------------------
# 09·10 2판 평가기(2026-11-21)
# ---------------------------------------------------------------------------

def r_remote_send_match(self, rule, c):
    """휴대폰 Sentry 의 메시지 UUID 가 호스트 사람 프롬프트 uuid 와 같으면 그 프롬프트를 이 휴대폰에 귀속한다
    (09 10.5.6: 프롬프트 단위 직접 키). 일치가 없으면 판정 불가이며 반대 결론을 내지 않는다(09 L8059)."""
    p = rule.get("params", {})
    kinds = set(p.get("kinds", ["send_succeeded"]))
    if c.kind != "human" or c.prompt is None:
        return Finding(rule["id"], rule["level"], "not_applicable", detail="사람 프롬프트 레코드가 없다(끼어들기 등, 09 L1080)")
    uid = c.prompt.keys.get("uuid")
    hits = [e for e in self.by_type.get("remote_send_recorded", [])
            if e.attrs.get("kind") in kinds and uid and e.keys.get("uuid") == uid]
    if hits:
        e = hits[0]
        return Finding(rule["id"], rule["level"], "applied", "remote",
                       f"휴대폰 Sentry {e.attrs.get('kind')} 의 메시지 UUID 가 이 프롬프트 uuid 와 같다", [e.eid], [_ref(e)],
                       {"device": p.get("device", "A"), "attribution": "prompt", "kind": e.attrs.get("kind")})
    cov = [e for e in self.by_type.get("source_coverage", []) if e.attrs.get("kind") == "sentry_breadcrumbs"]
    inside = any(e.attrs.get("start") and e.attrs.get("end") and e.attrs["start"] <= c.enqueue.ts_utc <= e.attrs["end"]
                 for e in cov)
    return Finding(rule["id"], rule["level"], "not_applicable",
                   detail=("Sentry 기록 범위 안이지만 일치하는 UUID 없음(다른 기기 가능)" if inside
                           else "Sentry 기록 범위 밖(순환 기록이라 지워졌을 수 있음)"), values={"in_range": inside})


def r_remote_send_absent_hint(self, rule, c):
    """기록 범위 안에서 send_succeeded 없이 message_sent 만 있으면, 이 휴대폰이 보내지 않은 원격 입력일 수 있다
    (09 L8058, [추론]). 출처를 정하지 않는 맥락 정보이다."""
    if c.kind != "human":
        return None
    t = c.enqueue.ts_utc
    near = [e for e in self.by_type.get("remote_send_recorded", []) if e.ts_utc and abs(diff_ms(e.ts_utc, t)) <= 2000]
    kinds = {e.attrs.get("kind") for e in near}
    if "message_sent" in kinds and "send_succeeded" not in kinds:
        e = next(e for e in near if e.attrs.get("kind") == "message_sent")
        return Finding(rule["id"], rule["level"], "applied", "other_device_hint",
                       "이 시각에 message_sent 만 있고 send_succeeded 가 없다(다른 기기의 입력일 수 있음, 추론)",
                       [e.eid], [_ref(e)])
    return None


def r_connection_group(self, rule, c):
    """Codex 원격 입력이 들어온 앱 서버 연결(process_uuid, connection_id)을 붙인다(10 12.5.2절: 판정 단위는 연결 묶음).
    호스트에는 기기 이름이 없으므로 연결은 묶음 표시일 뿐이다. 휴대폰 FFS 의 재연결 기록이 그 연결의 생성 시각과
    맞으면 그 연결을 수집한 휴대폰에 귀속한다(연결 단위)."""
    p = rule.get("params", {})
    t = c.enqueue.ts_utc
    reqs = [e for e in self.by_type.get("app_server_request", [])
            if e.attrs.get("method") in ("turn/start", "turn/steer") and e.ts_utc and -p.get("after_ms", 500)
            <= diff_ms(t, e.ts_utc) <= p.get("before_ms", 2000)]
    if not reqs:
        return Finding(rule["id"], rule["level"], "not_applicable", detail="대응하는 app-server 요청 줄 없음(지워졌을 수 있음)")
    e = min(reqs, key=lambda x: abs(diff_ms(t, x.ts_utc)))
    key = (e.keys.get("process_uuid"), e.attrs.get("connection_id"))
    vals = {"connection": f"{(key[0] or '?')[:8]}:{key[1]}", "request_id_kind": e.attrs.get("request_id_kind"),
            "request_seq": e.attrs.get("request_seq"), "carved": bool(e.attrs.get("carved"))}
    if key[1] == 0 or e.attrs.get("request_id_kind") == "str":
        return Finding(rule["id"], rule["level"], "applied", "local", f"연결 {vals['connection']}(데스크톱 연결)",
                       [e.eid], [_ref(e)], vals)
    att = _connection_attribution(self, p).get(key)
    if att:
        vals.update({"device": "A", "attribution": "connection", "basis": att["basis"]})
        if att.get("reconnect"):
            vals["matched_reconnect"] = att["reconnect"]
        return Finding(rule["id"], rule["level"], "applied", "remote", f"연결 {vals['connection']}: {att['detail']}",
                       [e.eid] + att["eids"], [_ref(e)] + att["refs"], vals)
    return Finding(rule["id"], rule["level"], "applied", "remote", f"연결 {vals['connection']}(원격 연결, 기기 미정)",
                   [e.eid], [_ref(e)], vals)


def _connection_attribution(self, p):
    """연결 묶음을 수집한 휴대폰(A)에 귀속한다(10 12.5.4절). 사건마다 한 번 계산한다.
    1) 휴대폰 A 재연결 기록과 연결 생성 시각이 창 안에서 맞고 후보가 하나면 귀속.
    2) 후보가 여럿이면 요청 번호 연속성(이미 A 로 귀속된 연결의 마지막 번호 + 1 = 이 연결의 initialize 번호)으로 가른다.
       가르지 못하면 귀속하지 않는다(연결 6·7 이 0.151초 차이로 열린 S4 사례).
    3) 귀속된 연결의 initialize 번호가 다른 원격 연결의 마지막 번호 + 1 이면 그 연결도 귀속한다(근거: 요청 번호 연속성).
       이 연속성은 앱 판에 따라 성립하지 않을 수 있다(12.3절 7항)."""
    cache = getattr(self, "_conn_att_cache", None)
    if cache is not None:
        return cache
    win = p.get("reconnect_window_ms", 1000)
    conns = {}
    for e in self.by_type.get("app_server_request", []):
        k = (e.keys.get("process_uuid"), e.attrs.get("connection_id"))
        if k[1] in (None, 0):
            continue
        c = conns.setdefault(k, {"seqs": [], "init": None, "opened": None})
        if isinstance(e.attrs.get("request_seq"), int):
            c["seqs"].append(e.attrs["request_seq"])
            if e.attrs.get("method") == "initialize":
                c["init"] = e.attrs["request_seq"]
    for o in self.by_type.get("client_connection_opened", []):
        k = (o.keys.get("process_uuid"), o.attrs.get("connection_id"))
        if k in conns and o.ts_utc:
            conns[k]["opened"] = o
    recon = [r for r in self.by_type.get("remote_reconnect", []) if r.device == "A" and r.ts_utc]
    out = {}

    def last(k):
        return max(conns[k]["seqs"]) if conns[k]["seqs"] else None

    changed = True
    while changed:
        changed = False
        for r in recon:
            cand = [k for k, c in conns.items() if k not in out and c["opened"] is not None
                    and abs(diff_ms(r.ts_utc, c["opened"].ts_utc)) <= win]
            if any(k2 in out and abs(diff_ms(r.ts_utc, conns[k2]["opened"].ts_utc)) <= win
                   for k2 in conns if conns[k2]["opened"] is not None):
                continue   # 이 재연결 기록은 이미 다른 연결에 쓰였다
            basis = "reconnect_time"
            if len(cand) > 1:
                cont = [k for k in cand if conns[k]["init"] and conns[k]["init"] > 1 and any(
                    last(a) is not None and last(a) + 1 == conns[k]["init"] for a in out if a[0] == k[0])]
                if len(cont) != 1:
                    continue
                cand, basis = cont, "reconnect_time+request_seq"
            if len(cand) == 1:
                k = cand[0]
                o = conns[k]["opened"]
                d = abs(diff_ms(r.ts_utc, o.ts_utc)) / 1000
                det = f"연결 생성이 휴대폰 A 재연결 기록과 {d:.2f}초 안에서 맞는다"
                if basis != "reconnect_time":
                    det += f"(같은 시각대의 다른 연결과는 요청 번호 연속성 {conns[k]['init']}로 가름)"
                out[k] = {"basis": basis, "reconnect": r.ts_utc, "detail": det,
                          "eids": [o.eid, r.eid], "refs": [_ref(o), _ref(r)]}
                changed = True
        for k, c in conns.items():
            if k in out or not c["seqs"]:
                continue
            nxt = [a for a in out if a[0] == k[0] and conns[a]["init"] and conns[a]["init"] == last(k) + 1]
            if len(nxt) == 1:
                out[k] = {"basis": "request_seq_continuity", "detail":
                          f"요청 번호 {last(k)} 다음 번호 {last(k) + 1}로 A 의 연결 {nxt[0][1]} 이 시작됨(요청 번호 연속성)",
                          "eids": [], "refs": []}
                changed = True
    self._conn_att_cache = out
    return out


def _norm_text(t) -> str:
    return " ".join(str(t or "").split())


def _common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def r_input_draft(self, rule, c):
    """PC 입력창 초안(Local Storage composer-draft:*)의 문구가 프롬프트와 앞부분에서 같으면 PC 입력이다(09-1 9.2.5절 P1).
    초안이 없으면 판정하지 않는다(P2: 초안은 남지 않을 수 있다). 세션 생성 전 키(epitaxy-draft)는 세션의 첫 프롬프트에만 쓴다."""
    p = rule.get("params", {})
    if c.kind != "human":
        return Finding(rule["id"], rule["level"], "not_applicable", detail="사람 프롬프트가 아니다")
    head = _norm_text((c.prompt or c.enqueue).attrs.get("content_head"))
    if not head:
        return Finding(rule["id"], rule["level"], "not_applicable", detail="프롬프트 본문 앞부분이 없다")
    g = self.group_of(c.cli_session)
    locals_ = set(g.ids("local")) if g else set()
    first = self.first_human(c.cli_session)
    is_first = first is not None and first.cid == c.cid
    need = p.get("min_prefix", 20)
    best = None
    for e in self.by_type.get("local_input_draft", []):
        scope = e.attrs.get("draft_scope")
        if scope == "session" and e.keys.get("local") not in locals_:
            continue
        if scope == "pre_session" and not is_first:
            continue
        if scope == "pre_session" and e.ts_utc and c.enqueue.ts_utc and e.ts_utc > c.enqueue.ts_utc:
            continue                       # 보낸 뒤에 쓴 초안은 이 프롬프트의 것이 아니다
        d = _norm_text(e.attrs.get("text_head"))
        k = _common_prefix(head, d)
        if k >= min(need, len(head), len(d)) and k >= 8 and (best is None or k > best[1]):
            best = (e, k)
    if best:
        e, k = best
        return Finding(rule["id"], rule["level"], "applied", "local",
                       f"PC 입력창 초안({e.attrs.get('draft_key')}, {e.attrs.get('record_state')})의 문구가 프롬프트 앞 {k}자와 같다",
                       [e.eid], [_ref(e)], {"draft_scope": e.attrs.get("draft_scope"), "prefix_len": k})
    has_any = any(e.keys.get("local") in locals_ for e in self.by_type.get("local_input_draft", []))
    return Finding(rule["id"], rule["level"], "not_met",
                   detail="대응하는 입력창 초안 없음(판정 보류)" + ("" if has_any else ", 이 세션 키의 초안이 하나도 없음"))


def _session_rows(self, c):
    g = self.group_of(c.cli_session)
    cses = set(g.ids("cse")) if g else set()
    rows = [e for e in self.by_type.get("remote_session_listed", []) if e.keys.get("cse") in cses]
    rows.sort(key=lambda e: (e.attrs.get("in_latest_snapshot") is True, e.ts_utc or ""), reverse=True)
    return rows


def r_session_list_origin(self, rule, c):
    """서버 세션 목록(IndexedDB react-query 캐시)에서 이 PC 세션 행의 origin·태그(09-1 9.1.5절 I2·I4).
    origin android + remote-control-mobile 이면 휴대폰이 세션을 시작했으므로 첫 프롬프트는 원격 입력이다.
    목록은 계정 단위라 이 PC 세션 ID(세션 파일 bridgeSessionIds)와 맞는 행만 쓴다."""
    first = self.first_human(c.cli_session)
    if c.kind != "human" or first is None or first.cid != c.cid:
        return Finding(rule["id"], rule["level"], "not_applicable", detail="세션 첫 프롬프트에만 적용")
    rows = _session_rows(self, c)
    if not rows:
        return Finding(rule["id"], rule["level"], "not_applicable", detail="이 세션의 서버 세션 목록 행 없음")
    e = rows[0]
    origin, tags = e.attrs.get("origin"), e.attrs.get("tags") or []
    vals = {"origin": origin, "tags": tags, "environment_id": e.attrs.get("environment_id")}
    if origin == "android" and "remote-control-mobile" in tags:
        return Finding(rule["id"], rule["level"], "applied", "remote",
                       "서버 세션 목록에서 이 세션이 origin android, 태그 remote-control-mobile(휴대폰이 시작)", [e.eid], [_ref(e)],
                       dict(vals, device_type="Android"))
    return Finding(rule["id"], rule["level"], "not_met",
                   detail=f"origin {origin}, 태그 {', '.join(tags) or '-'}(PC가 시작한 세션, 이후 입력 출처는 판정하지 않음)", values=vals)


for _fn in (r_input_draft, r_session_list_origin):
    setattr(Engine, _fn.__name__, _fn)

for _fn in (r_remote_send_match, r_remote_send_absent_hint, r_connection_group):
    setattr(Engine, _fn.__name__, _fn)
