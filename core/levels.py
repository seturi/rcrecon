"""증거 수준 모델(07_방향조정_호스트기반식별.md 3장).

원격 제어에 관한 주장을 수준 0~5 로 나누고, 사건마다 각 수준이 입증되었는지 판정한다.
수준마다 PC 원본만으로 입증되는지(host_only)를 함께 적어, 휴대폰을 확보하지 못한 상황(조합 H)과 비교한다.

상태 값: established(입증), partial(일부만 입증), not_established(근거 없음)
"""
from __future__ import annotations

from core.rules import HOST_SOURCES

CLAIMS = {   # 원고 [표 33] 의 주장과 같은 문구
    0: "계정·기기의 존재",
    1: "원격 제어가 가능한 상태",
    2: "특정 세션에서 원격 제어 사용",
    3: "각 프롬프트 또는 승인의 로컬·원격 구별",
    4: "입력으로 실행된 행위",
    5: "입력한 원격 기기의 특정",
}
L1_EVENTS = ("rc_enabled", "rc_serving", "rc_registered", "session_bridge_connected", "rc_paired")
DEVICE_TYPE_CLIENTS = ("codex_chatgpt_android_remote",)


def _ref(e):
    return f"{e.source_ref.path}:{e.source_ref.loc}"


def _lv(n, status, evidence, host_only, note=""):
    return {"level": n, "claim": CLAIMS[n], "status": status, "host_only": host_only,
            "evidence": evidence[:12], "note": note}


def compute_levels(case, events, verdicts, matrix, pairs, groups) -> dict:
    W = [e for e in events if e.device == "W"]
    have_android = any(s.key not in HOST_SOURCES for s in case.sources)
    out = []

    # 0: 서비스
    prod = [e for e in W if e.product == case.product]
    out.append(_lv(0, "established" if prod else "not_established",
                   [f"{case.product} 호스트 사건 {len(prod)}개"] if prod else [], True))

    # 1: 가능 상태
    l1 = [e for e in W if e.event in L1_EVENTS and str(e.attrs.get("enable", "true")).lower() != "false"]
    l1 += [e for e in W if e.attrs.get("raw_kind") == "mobile_connected_flag" and e.attrs.get("value") is True]
    l1 += [e for e in W if e.attrs.get("raw_kind") == "desktop_session" and e.keys.get("cse")]
    # 서버 세션 목록에서 이 PC 세션(연결 그래프의 cse)에 remote-control-sdk 태그가 있으면 원격 제어 등록(09-1 9.1.5절 I1)
    pc_cse = {n for g in groups for n in g.ids("cse")}
    l1 += [e for e in W if e.event == "remote_session_listed" and e.keys.get("cse") in pc_cse
           and "remote-control-sdk" in (e.attrs.get("tags") or [])]
    kinds = sorted({e.attrs.get("raw_kind") or e.event for e in l1})
    out.append(_lv(1, "established" if l1 else "not_established",
                   [f"{k}" for k in kinds] + [_ref(e) for e in l1[:4]], True))

    # 2: 행사(세션 단위)
    sess_f = [f for v in verdicts for f in v.findings
              if f.status == "applied" and f.conclusion == "session_remote_input"]
    host_remote = [v for v in verdicts if v.host_source == "remote"]
    surf = [e for e in W if e.attrs.get("raw_kind") == "claude_json_remote_control"
            and e.attrs.get("remoteControlSurfacesSeen")]
    ev2 = [f"{f.rule}: {f.detail}" for f in sess_f]
    if host_remote:
        ev2.append(f"PC 원본만으로 원격 판정된 명령 {len(host_remote)}개")
    if surf:
        ev2.append(f"remoteControlSurfacesSeen={surf[0].attrs['remoteControlSurfacesSeen']}(설치 단위 보강)")
    st2 = "established" if (sess_f or host_remote) else ("partial" if surf else "not_established")
    out.append(_lv(2, st2, ev2, True))

    # 3: 입력별 출처
    humans = [v for v in verdicts if v.source != "system"]
    host_det = [v for v in humans if v.host_source in ("remote", "local")]
    sys_n = sum(v.source == "system" for v in verdicts)
    cand = sorted({f.rule for v in host_det for f in v.findings if f.status == "applied" and f.host_only
                   and f.candidate})
    if humans and len(host_det) == len(humans):
        st3 = "established"
    elif host_det:
        st3 = "partial"
    else:
        st3 = "not_established"
    ev3 = [f"PC 원본만으로 판정된 사람 입력 {len(host_det)}/{len(humans)}개",
           f"원격 {sum(v.host_source == 'remote' for v in host_det)}, 로컬 {sum(v.host_source == 'local' for v in host_det)}, "
           f"시스템 {sys_n}"]
    out.append(_lv(3, st3, ev3, True, f"후보 규칙 사용: {', '.join(cand)}" if cand else ""))

    # 4: 원격 입력의 실행
    remote_ids = {v.cid for v in verdicts if v.source == "remote"}
    rows = [r for r in matrix if r["cid"] in remote_ids and r["kind"] == "human"]
    ex = [r for r in rows if r["cells"][2]["value"] in ("confirmed", "partial")]
    conf = [r for r in rows if r["cells"][2]["value"] == "confirmed"]
    if not rows:
        st4 = "not_established"
    elif len(conf) == len([r for r in rows if r["cells"][2]["value"] != "not_applicable"]):
        st4 = "established"
    else:
        st4 = "partial"
    out.append(_lv(4, st4, [f"원격 명령 {len(rows)}개 중 실행 확인 {len(conf)}, 부분 {len(ex) - len(conf)}"], True))

    # 5: 원격 기기(09 12.1절·10 11.1절 H+M 칸). 근거 단위를 나눈다.
    #   기기 쌍(env 양쪽 일치), 프롬프트 단위 귀속(Sentry UUID), 연결 단위 귀속(재연결 기록) → 입증
    #   세션 단위(세션·스레드 ID 양쪽: 휴대폰이 그 세션을 열람함, 입력 여부 모름) → 보조
    #   기기 종류(remote_android, client_name, remoteControlSurfacesSeen) → 일부
    #   계정 단위 목록(recent_sessions)은 쓰지 않는다(09 L8361).
    pair_keys, prompt_att, conn_att, session_keys, dev_type = [], [], [], [], []
    humans_remote = [v for v in verdicts if v.source == "remote"]
    for v in verdicts:
        att = getattr(v, "attribution", None) or {}
        if att:
            (prompt_att if "prompt" in att.get("unit", "") else conn_att).append(
                f"{v.label} → {att.get('device')}({'/'.join(att.get('rules', []))})")
        if getattr(v, "device_type", ""):
            dev_type.append(f"{v.label} 기기 종류 {v.device_type}")
    for p in pairs:
        if p["direct_pair_key"]:
            pair_keys.append(f"환경 ID {p['env']} 가 PC 와 휴대폰 양쪽에 있음(기기 쌍)")
    for g in groups:
        for n in g.cross_device()["direct"]:
            session_keys.append(f"세션 키 {n} 가 양쪽에 있음(휴대폰이 그 세션을 열람함, 입력 여부는 모름)")
    for e in W:
        if e.event == "remote_client_seen" and e.attrs.get("client_name") in DEVICE_TYPE_CLIENTS:
            dev_type.append(f"호스트 logs_2 client_name={e.attrs['client_name']}(연결한 적 있음)")
    if surf:
        dev_type.append(f"remoteControlSurfacesSeen={surf[0].attrs['remoteControlSurfacesSeen']}")
    attributed = len({x.split(' → ')[0] for x in prompt_att + conn_att})
    if pair_keys or prompt_att or conn_att:
        st5, host5 = "established", False
    elif session_keys or dev_type:
        st5, host5 = "partial", not session_keys
    else:
        st5, host5 = "not_established", True
    unit = [u for u, xs in (("기기 쌍", pair_keys), ("프롬프트 단위", prompt_att), ("연결 단위", conn_att),
                            ("세션 단위(보조)", session_keys), ("기기 종류", dev_type)) if xs]
    note5 = f"근거 단위: {', '.join(unit) or '없음'}."
    if humans_remote:
        note5 += f" 원격 입력 {len(humans_remote)}개 중 특정 기기에 귀속된 입력 {attributed}개, 나머지는 기기 미정."
    if st5 == "partial" and not session_keys:
        note5 += " 기기 종류만 확인되며 특정 기기는 휴대폰 FFS 가 필요하다."
    if st2 != "established" and st5 != "not_established":
        st5 = "partial"
        note5 = "기기 쌍의 결합은 확인되나 이 사건에서 원격 제어 행사(수준 2)가 없음. " + note5
    if not have_android and st5 != "established":
        note5 += " 휴대폰 원본이 사건에 없음."
    ev5 = sorted(set(pair_keys)) + prompt_att[:6] + conn_att[:6] + sorted(set(session_keys))[:3] + sorted(set(dev_type))[:3]
    out.append(_lv(5, st5, ev5, host5, note5))
    out[-1]["units"] = unit
    out[-1]["attributed_inputs"] = attributed
    out[-1]["remote_inputs"] = len(humans_remote)

    max_est = max([l["level"] for l in out if l["status"] == "established"], default=-1)
    max_host = max([l["level"] for l in out if l["status"] == "established" and l["host_only"]], default=-1)
    return {"case_id": case.case_id, "product": case.product, "combo": getattr(case, "combo", None),
            "sources": [s.tag for s in case.sources], "levels": out,
            "max_established": max_est, "max_established_host_only": max_host}
