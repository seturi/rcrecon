"""rcrecon: 교차기기 원격 명령 재구성 도구(설계서 06).

사용법(분석용 PC):
    python -I rcrecon.py check <case.json> [--quick]
    python -I rcrecon.py parse <case.json> -o <out_dir> [--only 파서이름,...]
    python -I rcrecon.py parsers
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# -I 는 스크립트 폴더를 sys.path 에 넣지 않으므로, 도구 자신의 폴더만 명시적으로 넣는다.
for _st in (sys.stdout, sys.stderr):
    try:
        _st.reconfigure(encoding="utf-8")
    except Exception:
        pass
TOOL_DIR = Path(os.path.abspath(__file__)).parent
sys.path.insert(0, str(TOOL_DIR))

from core import VERSION  # noqa: E402
from core.case import load_case, verify_source, clock_offsets  # noqa: E402
from core.event import write_events, sort_key  # noqa: E402
from core.timenorm import Normalizer  # noqa: E402
import parsers  # noqa: E402,F401  (등록부 채우기)
from parsers.base import REGISTRY, Context  # noqa: E402


def cmd_check(a):
    case = load_case(a.case)
    print(f"rcrecon {VERSION} / 사건 {case.case_id} / 제품 {case.product}")
    print(f"root: {case.root}")
    bad = 0
    for s in case.sources:
        exists = s.path.exists()
        r = verify_source(s, quick=a.quick) if exists else None
        if not exists:
            print(f"  [없음] {s.tag}: {s.rel}")
            bad += 1
            continue
        if r.no_manifest:
            print(f"  [manifest 없음] {s.tag}: {s.rel}")
            continue
        st = "OK" if not r.mismatch and not r.missing else "불일치"
        bad += bool(r.mismatch or r.missing)
        print(f"  [{st}] {s.tag}: 확인 {r.checked}, 일치 {r.ok}, 불일치 {len(r.mismatch)}, "
              f"누락 {len(r.missing)}, 잠김 {len(r.locked)}, 수집 중 변경 {len(r.copy_changed)}, 목록만 {r.skipped_uncopied}")
        for rel, exp, act in r.mismatch[:10]:
            print(f"      불일치 {rel}: 기대 {exp[:12]}… 실제 {act[:12]}…")
        for rel in r.missing[:10]:
            print(f"      누락 {rel}")
    offs = clock_offsets(case)
    for dev in ("W", "A"):
        o = offs.get(dev)
        print(f"  시계 편차 {dev}: " + (f"{o['offset_ms']} ms(오차 {o['err_ms']} ms)"
                                     if o and o.get('offset_ms') is not None else "측정값 없음(0으로 처리)"))
    applicable = [n for n, c in REGISTRY.items() if any(case.get(k) for k in c.source_keys)
                  and c.product in (case.product, "os")]
    print(f"  적용 가능한 파서: {', '.join(applicable) or '없음'}")
    return 1 if bad else 0


def cmd_parse(a):
    case = load_case(a.case)
    norm = Normalizer(case.timezones, clock_offsets(case))
    only = set(a.only.split(",")) if a.only else None
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    events, stats = [], {}
    for name, cls in REGISTRY.items():
        if only and name not in only:
            continue
        if cls.product not in (case.product, "os"):
            continue
        for key in cls.source_keys:
            for src in case.get(key):
                p = cls()
                ctx = Context(case, norm, src)
                evs = list(p.parse(ctx))
                events.extend(evs)
                stats[f"{name}@{src.tag}"] = vars(p.stats)
    events.sort(key=sort_key)
    n = write_events(out / "events.jsonl", events)
    meta = {"tool_version": VERSION, "case_id": case.case_id, "case_file": str(case.path),
            "events": n, "parsers": stats, "clock": clock_offsets(case), "timezones": case.timezones}
    (out / "parse_stats.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    for k, v in stats.items():
        w = f", 경고 {len(v['warnings'])}" if v["warnings"] else ""
        print(f"  {k}: 파일 {v['files']}, 읽음 {v['read']}, 사건 {v['emitted']}, 미상 {v['unknown']}{w}")
    print(f"사건 {n}개 → {out / 'events.jsonl'}")
    return 0


def _build(case_path, out, rules_path=None, combo=None, events_path=None, quiet=False):
    """연결 → 명령 묶기 → 판정 → 단계 행렬 → 증거 수준 → 보고서. events_path 의 사건을 combo 로 걸러 쓴다."""
    from dataclasses import asdict
    from core.case import apply_combo, source_key_of
    from core.event import read_events
    from core.linker import build_groups, host_pairs
    from core.commands import build_commands, attach_events
    from core.rules import load_rules, Engine
    from core.stages import build_matrix, LABEL_KO
    from core.levels import compute_levels
    from core.report import write_report
    case = apply_combo(load_case(case_path), combo)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    keep = {s.key for s in case.sources}
    events = [e for e in read_events(events_path or out / "events.jsonl") if source_key_of(e.source_ref.path) in keep]
    rules_path = rules_path or TOOL_DIR / "rules" / f"{case.product}_v1.json"
    rs = load_rules(rules_path)
    groups, index = build_groups(events)
    cmds = build_commands(events, tuple(rs.get("system_prompt_prefixes", [])), case.product)
    attach_events(cmds, events)
    verdicts = Engine(rs, events, groups, index, cmds, case).evaluate()
    matrix = build_matrix(cmds, verdicts, events, groups, index, case)
    pairs = host_pairs(events)
    levels = compute_levels(case, events, verdicts, matrix, pairs, groups)

    def dump(name, obj):
        (out / name).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    dump("matrix.json", matrix)
    dump("host_pairs.json", pairs)
    dump("levels.json", levels)
    from core.linker import session_summaries
    dump("sessions.json", session_summaries(groups, index, events, cmds))
    dump("commands.json", [dict(c.brief(), n_events=len(c.events)) for c in cmds])
    dump("verdicts.json", {"ruleset": rs.get("ruleset"), "rules_version": rs.get("version"), "combo": combo,
                           "verdicts": [asdict(v) for v in verdicts]})
    if events_path and Path(events_path).resolve() != (out / "events.jsonl").resolve():
        stats = Path(events_path).parent / "parse_stats.json"
        if stats.exists():
            (out / "parse_stats.json").write_text(stats.read_text(encoding="utf-8"), encoding="utf-8")
    if not quiet:
        for g in groups:
            if g.ids("cli_session") or g.ids("thread"):
                print(f"  {g.gid}: cli={','.join(x[:8] for x in g.ids('cli_session'))} thread={','.join(x[:8] for x in g.ids('thread'))} "
                      f"local={','.join(x[:8] for x in g.ids('local'))} cse={','.join(g.ids('cse'))} 기기간직접키={g.cross_device()['direct']}")
        for v in verdicts:
            app = [f"{f.rule}" + (f"({f.values.get('gap_ms')}ms)" if f.values.get('gap_ms') is not None else "")
                   for f in v.findings if f.status == "applied"]
            row = next((r for r in matrix if r["cid"] == v.cid), None)
            cells = "/".join(LABEL_KO[x["value"]] for x in row["cells"]) if row else "-"
            print(f"  {v.label:5s} {v.source:12s} {v.device:3s} {v.top_level:14s} {cells:28s} {' '.join(app)}")
        print("  증거 수준: " + ", ".join(f"{l['level']}={l['status']}" for l in levels["levels"]))
    from core.behaviors import write_behaviors   # 행위 요약: 보고서가 읽으므로 보고서보다 먼저 쓴다(호스트 원본이 있을 때만 이 함수에 온다)
    write_behaviors(out, cmds, verdicts, case)
    write_report(out, case, rules_path)
    return verdicts, levels


def cmd_build(a):
    out = Path(a.out)
    if a.reparse or not (out / "events.jsonl").exists():
        cmd_parse(argparse.Namespace(case=a.case, out=a.out, only=None))
    _build(a.case, out, a.rules, a.combo)
    return 0


def cmd_compare(a):
    """같은 수집본을 증거 조합 H, H+M 으로 나누어 판정하고 비교표를 만든다(07 6.2절)."""
    from core.case import COMBOS
    out = Path(a.out)
    if a.reparse or not (out / "events.jsonl").exists():
        cmd_parse(argparse.Namespace(case=a.case, out=a.out, only=None))
    res = {}
    for combo in COMBOS:
        sub = out / ("combo_" + combo.replace("+", "_"))
        vs, lv = _build(a.case, sub, a.rules, combo, events_path=out / "events.jsonl", quiet=True)
        res[combo] = {"verdicts": {v.label + ("" if v.source != "system" else f"#{i}"): (v.source, v.device, v.top_level)
                                   for i, v in enumerate(vs)}, "levels": lv}
    labels = [k for k in res[list(COMBOS)[-1]]["verdicts"] if not k.startswith("SYS")]
    rows = []
    for lb in labels:
        cells = [res[c]["verdicts"].get(lb, ("-", "", "")) for c in COMBOS]
        rows.append({"label": lb, **{c: {"source": x[0], "device": x[1], "level": x[2]} for c, x in zip(COMBOS, cells)},
                     "same_as_full": cells[0][0] == cells[-1][0]})
    summary = {"case_id": load_case(a.case).case_id, "combos": list(COMBOS),
               "levels": {c: {str(l["level"]): l["status"] for l in res[c]["levels"]["levels"]} for c in COMBOS},
               "rows": rows,
               "agree_H_vs_full": sum(r["same_as_full"] for r in rows), "commands": len(rows)}
    (out / "combo_compare.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    ko = {"established": "입증", "partial": "일부", "not_established": "없음"}
    src_ko = {"remote": "원격", "local": "PC", "system": "시스템", "undetermined": "판정 불가", "conflict": "모순", "-": "-"}
    md = [f"# 증거 조합별 비교 {summary['case_id']}", "",
          "같은 수집본을 증거 조합으로 나누어 판정했다(07_방향조정_호스트기반식별.md 6.2절). "
          "H 는 PC 만, H+M 은 휴대폰 FFS(앱 저장소 L2, usagestats 대용 L1)를 더한 것이다.", "",
          "## 증거 수준", "", "| 수준 | " + " | ".join(COMBOS) + " |", "|---|" + "---|" * len(COMBOS)]
    for n in range(6):
        md.append(f"| {n} | " + " | ".join(ko.get(summary["levels"][c][str(n)], "-") for c in COMBOS) + " |")
    md += ["", "## 명령별 입력 출처", "",
           f"H 판정이 H+M 판정과 같은 명령: {summary['agree_H_vs_full']}/{summary['commands']}", "",
           "| 명령 | " + " | ".join(COMBOS) + " |", "|---|" + "---|" * len(COMBOS)]
    for r in rows:
        md.append(f"| {r['label']} | " + " | ".join(
            f"{src_ko.get(r[c]['source'], r[c]['source'])}{'(' + r[c]['device'] + ')' if r[c]['device'] else ''}"
            for c in COMBOS) + " |")
    (out / "combo_compare.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md[4:4 + 8]))
    print(f"  H 판정 = H+M 판정: {summary['agree_H_vs_full']}/{summary['commands']} → {out / 'combo_compare.md'}")
    return 0


def cmd_parsers(a):
    for name, c in REGISTRY.items():
        print(f"{name:24s} {c.product:6s} {c.device}  {','.join(c.source_keys):20s} {c.supported_versions}")
    return 0


def cmd_identify_offline(a):
    from acquire.identify import identify_offline, load_catalogs
    res = identify_offline(a.dirs, load_catalogs(a.catalog))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    for prod, s in res["services"].items():
        print(f"  {prod:8s} installed={s['installed']} used={s['used']} rc_traces={s['rc_traces']}")
    print(f"service_profile → {a.out}")
    return 0


def cmd_gui(a):
    """로컬 웹 GUI(127.0.0.1 전용). 작업 루트 기본값은 환경 변수 RCRECON_WORKSPACE, 없으면 도구 폴더 안 workspaces/."""
    from gui.server import serve
    return serve(sys.modules[__name__], a.workspace, a.port, not a.no_browser)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rcrecon")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="원본 해시 검증과 적용 가능한 파서 확인")
    p.add_argument("case")
    p.add_argument("--quick", action="store_true", help="해시 대신 크기만 비교")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("parse", help="공통 사건 레코드(events.jsonl) 생성")
    p.add_argument("case")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--only", help="쉼표로 구분한 파서 이름")
    p.set_defaults(fn=cmd_parse)
    p = sub.add_parser("build", help="연결, 명령 묶기, 판정까지 수행")
    p.add_argument("case")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--rules")
    p.add_argument("--reparse", action="store_true")
    p.add_argument("--combo", choices=["H", "H+M"], help="증거 조합(07 6.2절). 생략하면 사건의 모든 원본")
    p.set_defaults(fn=cmd_build)
    p = sub.add_parser("compare", help="증거 조합 H, H+M 별 판정 비교")
    p.add_argument("case")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--rules")
    p.add_argument("--reparse", action="store_true")
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("parsers", help="등록된 파서 목록")
    p.set_defaults(fn=cmd_parsers)
    p = sub.add_parser("identify", help="서비스 식별(설계서 4.2절)")
    isub = p.add_subparsers(dest="identify_mode", required=True)
    q = isub.add_parser("offline", help="기존 수집본 폴더로 서비스 식별(읽기만 함)")
    q.add_argument("dirs", nargs="+", help="수집본 폴더(windows, android, android_l2 ...)")
    q.add_argument("-o", "--out", required=True, help="service_profile.json 출력 경로")
    q.add_argument("--catalog", help="정의 파일 폴더(기본: catalog/)")
    q.set_defaults(fn=cmd_identify_offline)
    p = sub.add_parser("gui", help="로컬 웹 GUI 실행(127.0.0.1 전용)")
    p.add_argument("--port", type=int, default=0, help="0 이면 빈 포트를 자동 선택")
    p.add_argument("--workspace", help="사건 작업 루트(기본: 환경 변수 RCRECON_WORKSPACE, 없으면 workspaces/)")
    p.add_argument("--no-browser", action="store_true", help="브라우저를 자동으로 열지 않음")
    p.set_defaults(fn=cmd_gui)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
