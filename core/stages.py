"""단계 배치: 명령별 단계×증거 행렬(설계서 9장, 03 설계 6.3절).

칸 값: confirmed(확인됨), partial(부분적), no_evidence(증거 없음), not_applicable(해당 없음).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.commands import Command
from core.timenorm import diff_ms
from core.rules import Verdict

STAGES = ("delivery", "approval", "execution", "result")
LABEL_KO = {"delivery": "전달", "approval": "승인", "execution": "실행", "result": "결과",
            "confirmed": "확인됨", "partial": "부분적", "no_evidence": "증거 없음", "not_applicable": "해당 없음"}
APPROVAL_EVENTS = ("permission_requested", "permission_resolved", "uac_consent", "elevated_process",
                   "computer_use_granted")
OS_EXEC_EVENTS = ("process_created", "file_event", "network_conn", "dns_query")


@dataclass
class Cell:
    stage: str
    value: str
    refs: list = field(default_factory=list)
    note: str = ""
    device: str = ""        # 승인 단계: 응답한 기기


def _ref(e):
    return f"{e.source_ref.path}:{e.source_ref.loc}"


def build_matrix(cmds: list[Command], verdicts: list[Verdict], events, groups, node_index, case) -> list[dict]:
    vmap = {v.cid: v for v in verdicts}
    have = {s.key for s in case.sources}
    l2 = [e for e in events if e.event in ("session_state_cached", "session_preview_cached")]
    ctx = {"product": case.product, 
           "app_log_cov": [e for e in events if e.event == "source_coverage" and e.source_type == "codex_desktop_log"],
           "pkg": case.android_package}
    rows = []
    humans = [c for c in cmds if c.kind == "human"]
    last_by_sess = {}
    for c in humans:
        if c.cli_session not in last_by_sess or c.start > last_by_sess[c.cli_session].start:
            last_by_sess[c.cli_session] = c
    for c in cmds:
        if c.kind == "system":
            continue
        v = vmap.get(c.cid)
        g_id = node_index.get(f"cli:{c.cli_session}")
        g = next((x for x in groups if x.gid == g_id), None)
        cses = set(g.ids("cse")) if g else set()
        cells = [
            _delivery(c, v),
            _approval(c, ctx),
            _execution(c, have),
            _result(c, cses, l2, last_by_sess.get(c.cli_session)),
        ]
        rows.append({"cid": c.cid, "label": c.label, "kind": c.kind, "enqueue_utc": c.enqueue.ts_utc,
                     "content_head": c.enqueue.attrs.get("content_head"),
                     "source": v.source if v else "", "source_device": v.device if v else "",
                     "source_level": v.top_level if v else "",
                     "cells": [vars(x) for x in cells]})
    return rows


def _delivery(c, v):
    refs = [_ref(c.enqueue)] + ([_ref(c.prompt)] if c.prompt else [])
    if v is None or v.source == "undetermined":
        return Cell("delivery", "partial", refs, "전달 기록은 있으나 입력 출처를 판정하지 못함")
    if v.source == "conflict":
        return Cell("delivery", "partial", refs, "입력 출처 근거가 서로 모순됨")
    top = [f for f in v.findings if f.status == "applied" and f.conclusion == v.source and f.level == v.top_level]
    refs += [r for f in top for r in f.refs]
    return Cell("delivery", "confirmed", refs,
                f"출처 {v.source}({v.device or '-'}), 근거 {', '.join(f.rule for f in top)}")


def _approval(c, ctx):
    """승인 칸. 승인 사건마다 응답 기기를 정하고(W, A, 원격, 미상) 명령 단위로 합친다.

    - UAC: 보안 데스크톱이라 PC 에서만 응답(관찰기록 06 4절).
    - Claude computer use 접근 승인: 시각만 있고 응답 기기는 남지 않음(PC 에만 표시).
    - Codex: 앱 로그 Sending server response(responder=W)가 있으면 PC 승인. logs_2 승인 연산(responder 미상)은
      1.5초 안에 PC 응답 줄이 없고 앱 로그 범위 안이면 원격 승인이며, 1초 안쪽 앞에 휴대폰 탭이 있으면 A 이다
      (10_아티팩트분석_Codex.md 5.3절, 9.1절).
    """
    if c.kind == "steer":
        return Cell("approval", "not_applicable", note="끼어들기 입력, 부모 명령에서 다룸")
    ev = [e for e in c.events if e.event in APPROVAL_EVENTS]
    if not ev:
        if ctx["product"] == "codex":
            return Cell("approval", "not_applicable", note="승인 요청 흔적 없음(샌드박스 안 실행은 승인을 요구하지 않음)")
        mode = (c.prompt.attrs.get("permissionMode") if c.prompt else "") or ""
        if mode in ("auto", "bypassPermissions", "acceptEdits"):
            return Cell("approval", "not_applicable", note=f"권한 모드 {mode}, 승인 요청 흔적 없음")
        if any(e.event == "tool_call" for e in c.events):
            return Cell("approval", "no_evidence", note=f"권한 모드 {mode or '미상'}에서 도구를 썼으나 승인 기록 없음")
        return Cell("approval", "not_applicable", note="도구 사용 없음")

    parts, devices, confirmed, refs = [], set(), False, []
    kinds = {e.event for e in ev}
    if "uac_consent" in kinds:
        ok = "elevated_process" in kinds
        confirmed |= ok
        devices.add("W")
        parts.append("UAC: PC 에서만 응답" + ("" if ok else "(관리자 권한 자식 미확인)"))
        refs += [_ref(e) for e in ev if e.event in ("uac_consent", "elevated_process")][:4]
    if "computer_use_granted" in kinds:
        devices.add("미상")
        parts.append("computer use 접근 승인: 응답 기기 기록 없음(09 L2733, L3505)")
        refs += [_ref(e) for e in ev if e.event == "computer_use_granted"][:2]
    pc_resp = [e for e in ev if e.event == "permission_resolved" and e.attrs.get("responder") == "W"]
    ops = [e for e in ev if e.event == "permission_resolved" and e.attrs.get("responder") in (None, "")]
    if pc_resp:
        confirmed = True
        devices.add("W")
        scope = sorted({str(e.attrs.get("persist")) for e in pc_resp})
        parts.append(f"앱 로그 PC 승인 응답 {len(pc_resp)}건(persist {', '.join(scope)})")
        refs += [_ref(e) for e in pc_resp[:3]]
    if ops:
        remote_ops = 0
        for op in ops:
            if any(abs(diff_ms(r.ts_utc, op.ts_utc)) <= 1500 for r in pc_resp if r.ts_utc and op.ts_utc):
                continue
            covered = any(cv.attrs.get("start") and cv.attrs.get("end") and
                          cv.attrs["start"] <= op.ts_utc <= cv.attrs["end"] for cv in ctx["app_log_cov"])
            if covered:
                remote_ops += 1
        if remote_ops:
            # 원격 승인의 기기는 호스트로도 휴대폰 FFS 로도 정하지 못한다(10 6.7.2 L12, 12.5절).
            confirmed = True
            devices.add("원격")
            parts.append(f"승인 연산 {remote_ops}건에 PC 응답 줄 없음(원격 승인, 기기 미상)")
            refs += [_ref(e) for e in ops[:3]]
    if ctx["product"] == "codex" and not (pc_resp or ops) and kinds <= {"permission_requested"}:
        return Cell("approval", "no_evidence", [_ref(e) for e in ev[:3]], "승인 요청은 있으나 응답 기록 없음")
    if not parts:
        return Cell("approval", "partial", [_ref(e) for e in ev[:3]], "승인 관련 사건 있음, 응답 기기 미상")
    dev = ",".join(sorted(devices))
    return Cell("approval", "confirmed" if confirmed else "partial", refs, "; ".join(parts), dev)


def _execution(c, have):
    if c.kind == "steer":
        return Cell("execution", "not_applicable", note="끼어들기 입력, 실행은 부모 명령에 포함")
    tools = [e for e in c.events if e.event == "tool_call"]
    osev = [e for e in c.events if e.event in OS_EXEC_EVENTS]
    if not tools:
        return Cell("execution", "not_applicable", note="도구 사용 없음(E0 응답)")
    refs = [_ref(e) for e in tools[:5]] + [_ref(e) for e in osev[:5]]
    names = sorted({str(e.attrs.get("tool") or e.attrs.get("name") or "?") for e in tools})
    # 실행 결과 기록: Claude 는 같은 tool_use_id 의 tool_result, Codex 는 item_completed 의 status 가 있는 도구 항목.
    # 비휘발성 호스트 기록만으로 수준 4 를 입증한다(09-1 15.1절, 10-1 14.1절). OS 계측(Sysmon)은 보강 근거이다
    res_ids = {e.keys.get("tool_use_id") for e in c.events if e.event == "tool_result" and e.keys.get("tool_use_id")}
    # Codex 도구 항목은 item_completed 레코드에서만 나오므로 그 자체가 완료 기록이다(웹 검색 등은 status 가 없다)
    done = [e for e in tools if (e.keys.get("tool_use_id") in res_ids) or e.attrs.get("status") or e.source_type == "codex_rollout"]
    base = f"도구 호출 {len(tools)}개({', '.join(names)}), 실행 결과 기록 {len(done)}개"
    if osev:
        return Cell("execution", "confirmed", refs, f"{base}, OS 사건 {len(osev)}개")
    if len(done) == len(tools):
        why = "OS 계측 원본 없음" if "win_evtjson" not in have else "대응하는 OS 사건 없음"
        return Cell("execution", "confirmed", refs, f"{base}({why}, 호스트 기록만으로 확인)")
    why = "OS 계측 원본(win_evtjson) 없음" if "win_evtjson" not in have else "대응하는 OS 사건 없음"
    return Cell("execution", "partial", refs, f"{base}, 결과 기록이 없는 호출 {len(tools) - len(done)}개, {why}")


def _result(c, cses, l2, last_cmd):
    if c.kind == "steer":
        return Cell("result", "not_applicable", note="끼어들기 입력, 결과는 부모 명령에 포함")
    msgs = [e for e in c.events if e.event == "assistant_message"]
    if not msgs:
        return Cell("result", "no_evidence", note="호스트 응답 기록 없음")
    refs = [_ref(msgs[-1])]
    mine = [e for e in l2 if e.keys.get("cse") in cses]
    if last_cmd is not None and last_cmd.cid == c.cid:
        prev = [e for e in mine if e.event == "session_preview_cached" and e.ts_utc and e.ts_utc >= c.start]
        if prev:
            return Cell("result", "confirmed", refs + [_ref(prev[0])],
                        "호스트 응답과 Android L2 세션 미리보기(마지막 응답 요약, 갱신 시각이 이 명령 이후)")
    if mine:
        return Cell("result", "partial", refs, "호스트 응답 있음. Android 결과 흔적은 세션 단위(L2)로만 남음")
    return Cell("result", "partial", refs, "호스트 응답만 있음(Android 결과 흔적 없음)")
