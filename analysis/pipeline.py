"""원격제어 분석 실행(docs/UI_v2_설계.md 3장 U5).

1판 사건 파일 하나(제품 하나)를 받아, 가용 증거에 따라 분석 방식을 정하고 결과를 out_dir 에 쓴다.
- host_only: PC 증거만 있음 → build(조합 H). 명령별 행위 요약 behaviors.json 도 이때 쓴다
- mobile_only: 휴대폰 증거만 있음 → 파싱 + 휴대폰 단독 사실
- cross: 둘 다 있음 → compare(H, H+M) + 전체 build + 교차분석
모든 방식에서 수명주기 타임라인(lifecycle.json)을 만든다.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from core.case import load_case



def analysis_mode(case) -> str:
    keys = {s.key for s in case.sources if s.path.exists()}
    w = bool(keys & {"win_full", "win_evt", "win_evtjson"})
    a = bool(keys & {"and_l1", "and_l2"})   # bugreport 는 분석 원본이 아니다
    return "cross" if (w and a) else ("host_only" if w else ("mobile_only" if a else "none"))


def _stale_reason(out: Path, case_v1_path) -> str:
    """이전 실행의 events.jsonl 을 그대로 쓰면 안 되는 이유. 없으면 빈 문자열."""
    from core import VERSION
    if not (out / "events.jsonl").exists():
        return "사건 파일 없음"
    st = out / "parse_stats.json"
    if not st.exists():
        return "파싱 통계 없음"
    try:
        prev = json.loads(st.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "파싱 통계를 읽지 못함"
    if prev.get("tool_version") != VERSION:
        return f"도구 판이 다름({prev.get('tool_version')} -> {VERSION})"
    pi = out / "parse_input.json"
    if not pi.exists() or json.loads(pi.read_text(encoding="utf-8")) != _parse_input(case_v1_path):
        return "원본 구성이 파싱 때와 다름"
    return ""


def _parse_input(case_v1_path) -> dict:
    d = json.loads(Path(case_v1_path).read_text(encoding="utf-8"))
    return {"root": d.get("root"), "sources": d.get("sources"), "product": d.get("product")}


def _clear_outputs(out: Path):
    """다시 파싱할 때 이전 실행의 파생 결과(옛 조합 폴더, 분석 방식별 결과)를 지운다. 원본은 건드리지 않는다."""
    import shutil
    from core.case import COMBOS
    keep = {"combo_" + k.replace("+", "_") for k in COMBOS}
    for d in out.glob("combo_*"):
        if d.is_dir() and d.name not in keep:
            shutil.rmtree(d, ignore_errors=True)
    for name in ("crossdev.json", "validation.json", "mobile_only.json"):   # validation.json 은 0.5 판 산출물
        (out / name).unlink(missing_ok=True)


def run(case_v1_path, out_dir, reparse: bool = False, log=print) -> dict:
    import rcrecon  # 명령 구현을 그대로 쓴다(_build, cmd_parse, cmd_compare)
    from core.crossdev import cross_analysis, lifecycle, mobile_only
    from core.event import read_events
    from core.linker import build_groups, host_pairs

    case = load_case(case_v1_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    mode = analysis_mode(case)
    log(f"분석 방식: {mode} (원본: {', '.join(s.tag for s in case.sources if s.path.exists())})")
    if mode == "none":
        raise ValueError("사건에 읽을 수 있는 원본이 없습니다")
    stale = _stale_reason(out, case_v1_path)
    if stale and not reparse:
        log(f"이전 사건 파일을 다시 만든다: {stale}")
    if reparse or stale:
        _clear_outputs(out)
        rcrecon.cmd_parse(argparse.Namespace(case=str(case_v1_path), out=str(out), only=None))
        (out / "parse_input.json").write_text(json.dumps(_parse_input(case_v1_path), ensure_ascii=False, indent=2),
                                              encoding="utf-8")
    events = read_events(out / "events.jsonl")
    result = {"case_id": case.case_id, "product": case.product, "mode": mode}

    if mode == "mobile_only":
        res = mobile_only(case, events)
        (out / "mobile_only.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        result["mobile_only"] = "mobile_only.json"
    else:
        if mode == "cross":
            rcrecon.cmd_compare(argparse.Namespace(case=str(case_v1_path), out=str(out), rules=None, reparse=False))
            verdicts, levels = rcrecon._build(case_v1_path, out, None, None, quiet=True)
        else:
            verdicts, levels = rcrecon._build(case_v1_path, out, None, "H", quiet=True)
        # behaviors.json(명령별 행위 요약)은 _build 가 쓴다. 휴대폰 단독 분석은 _build 를 거치지 않으므로 만들지 않는다.
        result["behaviors"] = "behaviors.json"
        result["max_level"] = levels["max_established"]
        result["max_level_host_only"] = levels["max_established_host_only"]
        if mode == "cross":
            matrix = json.loads((out / "matrix.json").read_text(encoding="utf-8"))
            groups, _ = build_groups(events)
            res = cross_analysis(case, events, verdicts, matrix, host_pairs(events), groups)
            # 휴대폰에서 열어 본 원격 스레드의 턴을 호스트 명령(turn_id)과 맞춘다(10-1 9.5절)
            try:
                cmds = json.loads((out / "commands.json").read_text(encoding="utf-8"))
                cmds = cmds if isinstance(cmds, list) else cmds.get("commands", [])
            except (OSError, ValueError):
                cmds = []
            from core.crossdev import phone_threads
            res["phone_threads"] = phone_threads(events, cmds)
            (out / "crossdev.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
            res_m = mobile_only(case, events)
            (out / "mobile_only.json").write_text(json.dumps(res_m, ensure_ascii=False, indent=2), encoding="utf-8")
            result["crossdev"] = "crossdev.json"
    lc = lifecycle(events)
    (out / "lifecycle.json").write_text(json.dumps(lc, ensure_ascii=False, indent=2), encoding="utf-8")
    result["lifecycle_events"] = len(lc)
    (out / "mode.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"완료: {json.dumps(result, ensure_ascii=False)}")
    return result
