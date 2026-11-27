"""원격제어 분석의 교차기기 정보, 수명주기 타임라인, 휴대폰 단독 사실(docs/UI_v2_설계.md 5장 4).

세 함수 모두 이미 만들어진 사건(events)과 판정(verdicts, matrix 등)만 읽고 새 판정을 만들지 않는다.
결과는 사실과 근거 참조(source_ref)로 이루어지며, 추정에는 그 근거와 한계를 함께 적는다.
"""
from __future__ import annotations


from core.timenorm import diff_ms

# 수명주기 사건과 화면 설명
LIFECYCLE = {
    "rc_enabled": "원격 제어 켬·활성화",
    "rc_serving": "원격 세션 받기 상태(serving)",
    "rc_registered": "원격 환경 등록(Codex 등록 행 시각은 원격 제어가 켜진 채 앱이 마지막으로 시작한 시각)",
    "rc_folder_added": "휴대폰 시작 허용 폴더 추가",
    "rc_paired": "페어링",
    "rc_revoked": "페어링 해제·거부",
    "session_admitted_remote": "원격 요청으로 세션 생성",
    "session_bridge_connected": "세션이 원격 브리지에 연결",
    "remote_host_saved": "휴대폰에 호스트 저장",
    "remote_client_seen": "원격 클라이언트 연결",
    "remote_reconnect": "휴대폰 원격 세션 재연결",
    "client_connection_opened": "앱 서버 연결 생성",
    "app_quit": "앱 종료",
}
LIFECYCLE_RAW = {
    "remote_session_service": "휴대폰 원격 세션 서비스(호스트 또는 클라우드, 입력 근거 아님)",
    "mobile_connected_flag": "중계 서버 연결 이력 표지(휴대폰 연결 아님)",
    "relay_connected": "PC가 원격 제어 중계 서버에 연결(휴대폰 접속 아님)",
    "auto_environment_settled": "휴대폰의 원격 대상이 자동 정리됨(PC 환경이 사라졌을 수 있음)",
    "last_host_target": "휴대폰의 마지막 원격 대상",
    "remote_connection_closed": "원격 연결 하나가 닫힘",
    "host_last_connection": "휴대폰의 호스트별 마지막 연결",
    "surfaces_first_seen_range": "원격 클라이언트 종류가 처음 기록된 범위",
    "setting_rc1": "RC1 설정(새 세션 원격 연결)",
    "rc_attach": "세션을 원격 세션에 연결",
}


# 수명주기 단계(타임라인의 줄). 1 설정·대기, 2 등록·페어링, 3 세션 생성·연결, 4 연결 유지, 5 종료·해제
STAGE = {
    "rc_enabled": 1, "rc_serving": 1, "rc_folder_added": 1, "setting_rc1": 1, "relay_connected": 1,
    "rc_registered": 2, "rc_paired": 2, "remote_host_saved": 2, "last_host_target": 2,
    "session_admitted_remote": 3, "session_bridge_connected": 3, "rc_attach": 3, "remote_session_service": 3,
    "remote_client_seen": 4, "remote_reconnect": 4, "client_connection_opened": 4, "host_last_connection": 4,
    "mobile_connected_flag": 4, "surfaces_first_seen_range": 4,
    "rc_revoked": 5, "remote_connection_closed": 5, "app_quit": 5, "auto_environment_settled": 5,
}


def _ref(e):
    return f"{e.source_ref.path}:{e.source_ref.loc}"


def _brief(e, label):
    kind = e.attrs.get("raw_kind") if e.event == "other" else e.event
    return {"stage": STAGE.get(kind, 4), "ts_utc": e.ts_utc, "ts_err_ms": e.ts_err_ms, "device": e.device, "product": e.product,
            "event": e.event, "label": label, "keys": e.keys,
            "detail": {k: v for k, v in e.attrs.items()
                       if k in ("state", "trigger", "enable", "cwd", "display_name", "machine_name", "server_name",
                                "client_name", "directory", "method", "message", "mode", "from", "to", "value",
                                "backend", "updated_at", "last_connection_used_at")},
            "ref": _ref(e), "source_type": e.source_type}


def lifecycle(events) -> list[dict]:
    """두 기기의 원격 제어 수명주기 사건을 시각순으로 합친다. 같은 원본 줄이 여러 번 나오면 하나만 둔다."""
    out, seen = [], set()
    for e in events:
        label = LIFECYCLE.get(e.event)
        if e.event == "other":
            label = LIFECYCLE_RAW.get(e.attrs.get("raw_kind"))
        if e.event == "rc_enabled" and str(e.attrs.get("enable", "true")).lower() == "false":
            continue
        if not label:
            continue
        k = (e.source_type, e.event, e.ts_utc, tuple(sorted(e.keys.items())))
        if k in seen:
            continue
        seen.add(k)
        out.append(_brief(e, label))
    out.sort(key=lambda x: (x["ts_utc"] == "", x["ts_utc"]))
    return out


def cross_analysis(case, events, verdicts, matrix, pairs, groups) -> dict:
    """PC 와 휴대폰 증거가 모두 있을 때 교차로 얻는 정보."""
    out: dict = {}

    # 1) 기기 쌍 키
    keys = []
    for p in pairs:
        if p["direct_pair_key"]:
            keys.append({"kind": "env", "value": p["env"], "basis": "환경 ID 가 PC 와 휴대폰 원본 양쪽에 있음",
                         "refs": p["refs"][:6]})
    for g in groups:
        for n in g.cross_device()["direct"]:
            keys.append({"kind": n.split(":", 1)[0], "value": n.split(":", 1)[1],
                         "basis": "세션·스레드 ID 가 PC 와 휴대폰 원본 양쪽에 있음", "refs": []})
    names_w = {e.attrs.get("server_name") or e.attrs.get("machine") for e in events
               if e.device == "W" and (e.attrs.get("server_name") or e.attrs.get("machine"))}
    names_a = {e.attrs.get("display_name") or e.attrs.get("machine_name") for e in events
               if e.device == "A" and (e.attrs.get("display_name") or e.attrs.get("machine_name"))}
    for n in sorted(names_w & names_a):
        keys.append({"kind": "pc_name", "value": n, "basis": "PC 이름이 양쪽에 같음(보조: 이름은 겹칠 수 있음)", "refs": []})
    out["device_pair_keys"] = keys

    # 2) 프롬프트 단위 귀속(휴대폰 FFS): Sentry UUID 일치(Claude), 재연결 기록과 연결 생성(Codex)
    att = []
    for v in verdicts:
        a2 = getattr(v, "attribution", None) or {}
        if a2:
            att.append({"label": v.label, "device": a2.get("device"), "unit": a2.get("unit"), "rules": a2.get("rules"),
                        "basis": a2.get("basis", "")})
    remote = [v.label for v in verdicts if v.source == "remote"]
    out["attribution"] = {"attributed": att, "remote_inputs": len(remote),
                          "unattributed": [l for l in remote if l not in {x["label"] for x in att}],
                          "note": "보낸 기기를 특정하지 못한 원격 입력은 '기기 미확인'으로 표시합니다. 확보하지 못한 다른 기기에서 보냈을 수 있습니다."}
    hints = [{"label": v.label, "note": f.detail} for v in verdicts for f in v.findings
             if f.status == "applied" and f.conclusion == "other_device_hint"]
    out["other_device_hints"] = hints
    groups_c = {}
    for v in verdicts:
        for f in v.findings:
            if f.rule == "X-C1" and f.status == "applied" and f.values.get("connection"):
                groups_c.setdefault(f.values["connection"], []).append(v.label)
    out["connection_groups"] = [{"connection": k, "inputs": ls} for k, ls in groups_c.items()]

    # 3) 시계: 측정값만 싣는다. 탭 기반 상한은 검증 결과(validation)에 있다
    out["clock"] = {"measured_offsets_ms": {d: (case.clock.get(d) or {}).get("offset_ms") for d in ("W", "A")}}

    # 4) 판정 비교: PC 단독 판정과 교차 판정
    diffs = []
    for v in verdicts:
        if v.source == "system":
            continue
        if v.host_source and v.host_source != v.source:
            diffs.append({"label": v.label, "host_only": v.host_source, "cross": v.source,
                          "note": "PC 원본만 쓴 판정과 휴대폰 근거를 더한 판정이 다름"})
    out["consistency"] = {"host_vs_cross_differs": diffs,
                          "agreement": {v.label: getattr(v, "agreement", "") for v in verdicts if v.source != "system"}}

    # 5) 승인 기기
    appr = []
    for r in matrix:
        c = r["cells"][1]
        if c["value"] in ("confirmed", "partial") and c.get("device"):
            appr.append({"label": r["label"], "device": c["device"], "value": c["value"], "note": c["note"]})
    out["approvals"] = appr

    # 6) 휴대폰에서 열람한 세션과 응답 수신
    host_cse = {x for g in groups for x in g.ids("cse")}
    host_threads = {x for g in groups for x in g.ids("thread")}
    viewed = []
    for e in events:
        if e.device != "A":
            continue
        if e.event == "session_state_cached" and e.attrs.get("version_status") == "final":
            viewed.append({"kind": "cse", "id": e.keys.get("cse"), "on_host": e.keys.get("cse") in host_cse,
                           "title_head": e.attrs.get("title_head"), "updated_at": e.attrs.get("updated_at"),
                           "worker_status": e.attrs.get("worker_status"), "ref": _ref(e)})
        if e.attrs.get("raw_kind") == "breadcrumb_thread":
            viewed.append({"kind": "thread", "id": e.keys.get("thread"), "on_host": e.keys.get("thread") in host_threads,
                           "ref": _ref(e)})
    out["mobile_viewed_sessions"] = viewed
    out["result_delivery"] = [{"label": r["label"], "note": r["cells"][3]["note"]} for r in matrix
                              if r["cells"][3]["value"] == "confirmed"]
    return out


def phone_threads(events, commands=None) -> list:
    """휴대폰에서 열어 본 원격 스레드(remote_threads.db)와 그 턴. commands(명령 요약 목록)가 있으면
    같은 turn_id 의 호스트 명령 라벨을 붙인다. 입력 출처는 이 기록으로 정하지 않는다(10-1 9.5절)."""
    by_turn = {}
    for c in commands or []:
        if c.get("turn_id"):
            by_turn.setdefault(c["turn_id"], c.get("label"))
    turns = {}
    for e in events:
        if e.event == "remote_thread_turn_cached":
            turns.setdefault(e.keys.get("thread"), []).append(e)
    out = []
    for e in events:
        if e.event != "remote_thread_cached":
            continue
        th = e.keys.get("thread")
        rows = []
        for t in sorted(turns.get(th, []), key=lambda x: x.ts_utc or ""):
            a = t.attrs
            tid = t.keys.get("turn_id")
            rows.append({"turn_id": tid, "ts_utc": t.ts_utc, "user_head": a.get("user_text_head"),
                         "commands": (a.get("commands") or [])[:5], "command_count": a.get("command_count") or 0,
                         "exit_codes": a.get("command_exit_codes") or [],
                         "tools": [f"{x.get('server', '')}/{x.get('name', '')}".strip("/") for x in (a.get("tools") or []) if isinstance(x, dict)],
                         "screen_captures": a.get("jpeg_base64_count") or 0, "assistant_head": a.get("assistant_head"),
                         "host_label": by_turn.get(tid), "ref": _ref(t)})
        out.append({"thread": th, "env": e.keys.get("env"), "title": e.attrs.get("title"),
                    "item_count": e.attrs.get("item_count"), "turn_count": len(rows),
                    "matched_host_turns": sum(1 for r in rows if r["host_label"]) if commands is not None else None,
                    "turns": rows, "ref": _ref(e)})
    return out


def mobile_only(case, events) -> dict:
    """휴대폰 증거만으로 알 수 있는 사실. 프롬프트 내용과 호스트 실행은 알 수 없다."""
    A = [e for e in events if e.device == "A"]
    pkg = case.android_package
    out: dict = {"package": pkg}
    out["controlled_hosts"] = [
        {"env": e.keys.get("env"), "name": e.attrs.get("display_name") or e.attrs.get("machine_name"),
         "directory": e.attrs.get("directory") or e.attrs.get("remembered_directory"),
         "updated_at": e.attrs.get("updated_at"), "last_connection_used_at": e.attrs.get("last_connection_used_at"),
         "ref": _ref(e)}
        for e in A if e.event == "remote_host_saved"]
    out["last_host_targets"] = [{"env": e.keys.get("env"), "ref": _ref(e)} for e in A
                                if e.attrs.get("raw_kind") == "last_host_target"]
    out["host_last_connections"] = [{"env": e.keys.get("env"), "ts_utc": e.ts_utc, "host_key": e.attrs.get("host_key"),
                                     "ref": _ref(e)} for e in A if e.attrs.get("raw_kind") == "host_last_connection"]
    out["send_records"] = [{"ts_utc": e.ts_utc, "kind": e.attrs.get("kind"), "uuid": e.keys.get("uuid"), "ref": _ref(e)}
                           for e in A if e.event == "remote_send_recorded"]
    out["account_session_list"] = [{"session_id": e.attrs.get("session_id"), "title_head": e.attrs.get("title_head"),
                                    "ts_utc": e.ts_utc, "ref": _ref(e)} for e in A
                                   if e.attrs.get("raw_kind") == "recent_session_summary"]
    out["revocations"] = [{"ts_utc": e.ts_utc, "env": e.keys.get("env"), "message": e.attrs.get("message"),
                           "ref": _ref(e)} for e in A if e.event == "rc_revoked"]
    sess = {}
    for e in A:
        if e.event == "session_state_cached":
            sid = e.keys.get("cse")
            sess.setdefault(sid, []).append({"updated_at": e.attrs.get("updated_at"), "created_at": e.attrs.get("created_at"),
                                             "worker_status": e.attrs.get("worker_status"), "is_live": e.attrs.get("is_live"),
                                             "title_head": e.attrs.get("title_head"), "version_status": e.attrs.get("version_status"),
                                             "ref": _ref(e)})
        if e.attrs.get("raw_kind") == "breadcrumb_thread":
            sess.setdefault(e.keys.get("thread"), []).append({"kind": "thread", "ref": _ref(e)})
    out["sessions"] = [{"id": k, "versions": v} for k, v in sess.items()]

    # 원격 활동 구간: Codex 원격 세션 서비스 시작~종료, 그 밖에는 앱 전면 구간
    windows = []
    svc = sorted([e for e in A if e.attrs.get("raw_kind") == "remote_session_service" and e.ts_utc], key=lambda e: e.ts_utc)
    start = None
    for e in svc:
        if e.attrs.get("state") == "start":
            start = e
        elif e.attrs.get("state") == "stop" and start:
            windows.append({"kind": "remote_session_service", "start": start.ts_utc, "end": e.ts_utc,
                            "ref": _ref(start)})
            start = None
    if start:
        windows.append({"kind": "remote_session_service", "start": start.ts_utc, "end": None, "ref": _ref(start)})
    fg = sorted([e for e in A if e.event == "app_foreground" and e.keys.get("pkg", pkg) == pkg and e.ts_utc],
                key=lambda e: e.ts_utc)
    st = None
    for e in fg:
        s = str(e.attrs.get("state", "")).lower()
        if "resum" in s or "foreground" in s:
            st = st or e
        elif st and ("paus" in s or "background" in s or "stop" in s):
            windows.append({"kind": "app_foreground", "start": st.ts_utc, "end": e.ts_utc, "ref": _ref(st)})
            st = None
    out["activity_windows"] = windows

    out["remote_threads"] = phone_threads(events)
    body_note = ("프롬프트·응답 본문(휴대폰에서 열어 본 원격 스레드의 마지막 몇 턴만 남는다)" if out["remote_threads"]
                 else "프롬프트·응답 본문(휴대폰에 저장되지 않음)")
    out["not_knowable"] = [body_note, "휴대폰에서 열어 본 원격 스레드 밖의 호스트 행위", "각 입력을 어느 기기가 보냈는지(캐시에는 입력 출처가 없다)",
                           "Sentry 기록 범위(약 100건) 밖 입력의 전송 여부", "같은 세션을 연 다른 기기의 입력"]
    return out


