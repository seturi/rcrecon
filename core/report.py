"""보고서 모듈(설계서 11장): out_dir 의 JSON 산출물을 읽어 report.md, report.html, CSV 세 개를 쓴다.

문서를 블록 목록(제목, 문단, 표, 목록)으로 한 번 만들고, 같은 블록을 Markdown 과 HTML 로 각각 그린다.
표 칸은 문자열 또는 (글, 분류, 툴팁) 튜플이다. 분류는 HTML 배경색에만 쓰인다.
"""
from __future__ import annotations

import csv
import hashlib
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from core import VERSION
from core.stages import LABEL_KO, STAGES

SOURCE_KO = {"system": "시스템", "remote": "원격", "local": "PC", "undetermined": "판정 불가", "conflict": "모순"}
SOURCE_CLS = {"remote": "remote", "local": "local", "undetermined": "gap", "conflict": "conflict"}
LEVEL_KO = {"context": "맥락", "direct": "직접", "cross_device": "교차기기", "circumstantial": "정황"}
LEVEL_RANK = {"direct": 3, "cross_device": 2, "circumstantial": 1}
CONCL_KO = {"remote": "원격", "local": "PC", "host_presence": "호스트 현장", "session_remote_input": "세션 원격 입력",
            "other_device_hint": "다른 기기 입력 정황(추론)"}
AGREE_KO = {"confirmed": "확정", "single": "후보", "conflict": "충돌", "none": "-", "": "-"}
AGREE_CLS = {"confirmed": "confirmed", "single": "partial", "conflict": "conflict"}
UNIT_KO = {"prompt": "프롬프트 단위", "connection": "연결 단위"}
STATUS_KO = {"applied": "적용됨", "not_met": "불성립", "not_applicable": "적용 불가"}
EDGE_KO = {"record": "레코드", "adjacent": "인접", "log": "로그"}


# ---------- 입력 ----------
def _load(d: Path, name, default=None):
    p = d / name
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _secs(ms):
    return f"{float(ms) / 1000:.3f}초"


def _head(s, n=40):
    s = (s or "").replace("\n", " ").replace("\r", " ")
    return s[:n] + ("…" if len(s) > n else "")


def _case_id(case):
    return getattr(case, "case_id", None) or (case.get("case_id") if isinstance(case, dict) else str(case))


# ---------- 판정 분석 ----------
def _device_cell(v):
    """기기 칸: local 이면 W, 원격이면 귀속이 있을 때만 A, 귀속이 없으면 '기기 미정'."""
    if v["source"] == "local" or v.get("device") == "W":
        return "W(PC)"
    if v["source"] == "remote":
        at = v.get("attribution") or {}
        if v.get("device") == "A" and at:
            return f"A (귀속: {UNIT_KO.get(at.get('unit'), at.get('unit') or '-')})"
        return "기기 미정"
    return "-"


def _attr_cell(v):
    at = v.get("attribution") or {}
    if not at:
        return "-"
    return f"{at.get('device', '-')} / {UNIT_KO.get(at.get('unit'), at.get('unit') or '-')} / {', '.join(at.get('rules', [])) or '-'}"


def _applied_rules(v):
    """적용된 규칙 한 줄씩: 'C-P1 원격'. 맥락 단계는 '(맥락)', 다른 기기 입력 단서는 추론으로 표시한다."""
    out = []
    for f in v["findings"]:
        if f["status"] != "applied":
            continue
        s = f"{f['rule']} {CONCL_KO.get(f['conclusion'], f['conclusion'])}"
        if f.get("level") == "context":
            s += " (맥락)"
        out.append(s)
    return out


def _mismatches(v):
    """최종 결론과 반대 방향인 근거(판정 가능한 결론일 때) 또는 모순일 때 서로 다른 근거."""
    if v["source"] == "undetermined":
        return []
    out = []
    for f in v["findings"]:
        if f["status"] != "applied" or f["conclusion"] not in ("remote", "local") or f["level"] == "context":
            continue   # 맥락 단계는 판정 결합에서 뺐으므로 불일치로도 세지 않는다(규칙 1.2.0)
        if v["source"] == "conflict" or f["conclusion"] != v["source"]:
            out.append(f"{f['rule']}({LEVEL_KO.get(f['level'], f['level'])}) {CONCL_KO[f['conclusion']]}")
    return out


def _inapplicable(v):
    """이유별로 규칙 ID 를 묶는다."""
    by = {}
    for f in v["findings"]:
        if f["status"] == "not_applicable":
            by.setdefault(f["detail"], []).append(f["rule"])
    return [f"{', '.join(r)}: {why}" for why, r in by.items()]


def _enq(v, cmd_by_cid):
    c = cmd_by_cid.get(v["cid"], {})
    return c.get("enqueue_utc", ""), c.get("content_head", "")


# ---------- 문서 블록 ----------
def _build_doc(d, case, ruleset_path):
    sessions = _load(d, "sessions.json", [])
    commands = _load(d, "commands.json", [])
    vdoc = _load(d, "verdicts.json", {"verdicts": []})
    matrix = _load(d, "matrix.json", [])
    stats = _load(d, "parse_stats.json", {})
    verdicts = vdoc["verdicts"]
    cmd_by_cid = {c["cid"]: c for c in commands}
    mat_by_cid = {r["cid"]: r for r in matrix}
    rpath = Path(ruleset_path)
    rbytes = rpath.read_bytes()
    rules = json.loads(rbytes.decode("utf-8"))
    rsha = hashlib.sha256(rbytes).hexdigest()
    cid_case = _case_id(case)

    doc = []
    H = lambda lv, t: doc.append(("h", lv, t))
    P = lambda t: doc.append(("p", t))
    L = lambda items: doc.append(("ul", items))
    T = lambda head, rows: doc.append(("table", head, rows))

    H(1, f"원격 명령 재구성 보고서 {cid_case}")
    # 머리말
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = [f"사건 ID: {cid_case}", f"도구 판: rcrecon {VERSION}",
             f"규칙 파일: {rpath.name}, 규칙 판 {rules.get('version', '미상')}, SHA-256 {rsha}",
             f"생성 시각(UTC): {now}"]
    if vdoc.get("rules_version") and vdoc["rules_version"] != rules.get("version"):
        items.append(f"주의: verdicts.json 은 규칙 판 {vdoc['rules_version']}으로 만들어졌고 현재 규칙 파일은 {rules.get('version')}판이다. "
                     "판정을 다시 만들어야 규칙 파일과 일치한다.")
    ver = stats.get("source_verification") or stats.get("hash_verification")
    items.append("원본 해시 검증: " + (json.dumps(ver, ensure_ascii=False) if ver
                                 else "parse_stats.json 에 검증 결과가 없으므로 check 명령으로 확인한다."))
    clock = stats.get("clock") or {}
    if clock:
        items.append("시계 편차: " + "; ".join(
            f"{k} {v.get('offset_ms')}ms(오차 {v.get('err_ms')}ms)" if isinstance(v, dict) else f"{k} {v}"
            for k, v in clock.items()))
    else:
        items.append("시계 편차: 측정값이 없어 0으로 처리했다(측정하지 않음).")
    items.append(f"사건 수: {stats.get('events', '미상')}")
    L(items)
    prow = []
    for name, s in (stats.get("parsers") or {}).items():
        prow.append([name, s.get("read", 0), s.get("emitted", 0), s.get("unknown", 0), len(s.get("warnings", []))])
    if prow:
        P("파서별 처리 통계는 다음과 같다.")
        T(["파서", "읽음", "사건", "미상", "경고"], prow)

    # 0절: 증거 수준(07_방향조정_호스트기반식별.md 3장)
    lv = _load(d, "levels.json", None)
    if lv:
        H(2, "0절 입증된 증거 수준")
        st_ko = {"established": "입증", "partial": "일부", "not_established": "없음"}
        st_cls = {"established": "confirmed", "partial": "partial", "not_established": "no_evidence"}
        P(f"이 사건에서 입증된 가장 높은 수준은 {lv['max_established']}이고, PC 원본만으로 입증된 가장 높은 수준은 "
          f"{lv['max_established_host_only']}이다. 사건에 포함된 원본: {', '.join(lv.get('sources', []))}"
          + (f" (증거 조합 {lv['combo']})" if lv.get("combo") else "") + ".")
        l5 = next((l for l in lv["levels"] if l["level"] == 5), None) or {}
        if l5.get("units") is not None or l5.get("remote_inputs") is not None:
            P(f"수준 5 근거 단위: {', '.join(l5.get('units') or []) or '없음'}. "
              f"원격 입력 {l5.get('remote_inputs', 0)}개 중 특정 기기에 귀속된 입력 {l5.get('attributed_inputs', 0)}개이다. "
              "귀속되지 않은 원격 입력은 '기기 미정'이다.")
        T(["수준", "주장", "상태", "PC 단독", "근거", "비고"],
          [[l["level"], l["claim"], (st_ko[l["status"]], st_cls[l["status"]], ""),
            "예" if l["host_only"] else "아니오", "\n".join(l["evidence"]) or "-", l.get("note") or "-"]
           for l in lv["levels"]])

    # 1절
    H(2, "1절 세션과 연결 키")
    rows = []
    for g in sessions:
        edges = []
        for e in g["edges"]:
            edges.append(f"{EDGE_KO.get(e['kind'], e['kind'])} {e['a']} ↔ {e['b']} [{e.get('note', '')}] ({e['ref']})")
        rows.append([g["gid"], "\n".join(g["cli_session"]) or "-", "\n".join(g["local"]) or "-",
                     "\n".join(g["cse"]) or "-", "\n".join(edges) or "-",
                     "\n".join(g.get("cross_device", {}).get("direct", [])) or "없음"])
    T(["그룹", "cli_session", "local", "cse", "간선(종류, 근거 원본)", "기기 사이 직접 키"], rows)
    if not sessions:
        P("세션 그룹이 없다.")

    # 2절
    H(2, "2절 입력 출처 판정표")
    P("판정 불가는 근거 규칙이 하나도 적용되지 않은 경우이고, 모순은 같은 단계의 근거가 서로 반대인 경우이다. "
      "확정 정도는 독립 원본 2개 이상이 일치하면 확정, 원본 1개이면 후보이다. 기기 종류는 원격 클라이언트의 종류일 뿐 특정 기기가 아니며, "
      "귀속 칸에 기기가 있을 때만 특정 기기에 귀속한 것이다. 보강 불일치는 최종 결론과 반대 방향인 근거를 뜻한다.")
    rows = []
    for v in verdicts:
        enq, head = _enq(v, cmd_by_cid)
        mm = _mismatches(v)
        rows.append([
            v["label"], enq, _head(head),
            (SOURCE_KO.get(v["source"], v["source"]), SOURCE_CLS.get(v["source"], ""), ""),
            (AGREE_KO.get(v.get("agreement") or "", v.get("agreement")), AGREE_CLS.get(v.get("agreement") or "", ""), chr(10).join(v.get("agreement_rules") or [])),
            v.get("device_type") or "-",
            (_device_cell(v) + (chr(10) + _attr_cell(v) if v.get("attribution") else ""),
             "remote" if v.get("attribution") else ("gap" if v["source"] == "remote" else ""), ""),
            LEVEL_KO.get(v["top_level"], v["top_level"] or "-"),
            (SOURCE_KO.get(v.get("host_source") or "-", v.get("host_source") or "-")
             + (f"({LEVEL_KO.get(v.get('host_level'), v.get('host_level'))})" if v.get("host_level") else "")),
            "\n".join(_applied_rules(v)) or "-",
            ("\n".join(mm), "warn", "") if mm else "없음",
            "\n".join(_inapplicable(v)) or "없음"])
    T(["명령", "enqueue(UTC)", "본문 앞 40자", "판정", "확정 정도", "기기 종류", "귀속(기기 / 단위 / 규칙)", "최고 근거 단계", "PC 단독 판정", "적용된 규칙과 값",
       "보강 불일치", "적용 불가 규칙과 이유"], rows)
    P("세션 단위 사실은 다음과 같다. 프롬프트 출처를 정하지 않고 세션에 대한 사실로만 적는다.")
    seen, notes = set(), []
    for v in verdicts:
        cli = cmd_by_cid.get(v["cid"], {}).get("cli_session", "")
        for n in v.get("notes", []):
            if (cli, n) in seen:
                continue
            seen.add((cli, n))
            notes.append(f"{v['label']} (세션 {cli[:8]}): {n}")
    L(notes or ["세션 단위 사실이 없다."])

    # 3절
    H(2, "3절 단계×증거 행렬")
    note_no, note_list = {}, []

    def nno(txt):
        if not txt:
            return ""
        if txt not in note_no:
            note_no[txt] = len(note_no) + 1
            note_list.append(txt)
        return f" [{note_no[txt]}]"
    rows = []
    for r in matrix:
        cells = {c["stage"]: c for c in r["cells"]}
        row = [r["label"]]
        for s in STAGES:
            c = cells.get(s)
            if not c:
                row.append("-")
                continue
            row.append((LABEL_KO[c["value"]] + nno(c.get("note", "")), c["value"], "\n".join(c.get("refs", []))))
        rows.append(row)
    T(["명령"] + [LABEL_KO[s] for s in STAGES], rows)
    P("칸에 마우스를 올리면(HTML) 근거 원본 참조가 보인다. CSV 에는 refs 열에 전부 적는다. 주석은 다음과 같다.")
    L([f"[{i}] {t}" for i, t in enumerate(note_list, 1)] or ["주석이 없다."])

    # 4절
    H(2, "4절 간극과 모순")
    gaps = []
    for r in matrix:
        for c in r["cells"]:
            if c["value"] == "no_evidence":
                gaps.append([r["label"], LABEL_KO[c["stage"]], c.get("note", "")])
    H(3, "증거 없음 칸")
    if gaps:
        T(["명령", "단계", "사유"], [[g[0], g[1], (g[2], "gap", "")] for g in gaps])
    else:
        P("증거 없음 칸이 없다.")
    H(3, "판정 불가·모순 명령")
    bad = [v for v in verdicts if v["source"] in ("undetermined", "conflict")]
    if bad:
        T(["명령", "판정", "근거"], [[v["label"], (SOURCE_KO[v["source"]], SOURCE_CLS[v["source"]], ""),
                                   "\n".join(_applied_rules(v)) or "적용된 근거 없음"] for v in bad])
    else:
        P("판정 불가 또는 모순인 명령이 없다.")
    H(3, "부분적 칸의 사유")
    part = {}
    for r in matrix:
        for c in r["cells"]:
            if c["value"] == "partial":
                part.setdefault((c["stage"], re.sub(r"도구 호출 \d+개\([^)]*\), ", "", c.get("note", ""))), []).append(r["label"])
    if part:
        T(["단계", "사유", "해당 명령 수", "명령"],
          [[LABEL_KO[s], n, len(ls), ", ".join(ls)] for (s, n), ls in sorted(part.items())])
    else:
        P("부분적 칸이 없다.")
    H(3, "적용 불가 규칙이 많은 원본")
    na = {}
    for v in verdicts:
        for f in v["findings"]:
            if f["status"] == "not_applicable":
                na.setdefault(f["detail"], {}).setdefault(f["rule"], 0)
                na[f["detail"]][f["rule"]] += 1
    if na:
        T(["이유", "규칙", "적용 불가 건수"],
          [[why, ", ".join(sorted(rs)), sum(rs.values())] for why, rs in sorted(na.items(), key=lambda kv: -sum(kv[1].values()))])
    else:
        P("적용 불가 규칙이 없다.")

    # 5절
    H(2, "5절 규칙 설명")
    T(["id", "단계", "결론", "설명", "근거"],
      [[r["id"], LEVEL_KO.get(r["level"], r["level"]), CONCL_KO.get(r["conclusion"], r["conclusion"]),
        r.get("desc", ""), r.get("basis", "")] for r in rules["rules"]])
    _behaviors_section(d, doc)
    return doc, dict(sessions=sessions, verdicts=verdicts, matrix=matrix, cmd_by_cid=cmd_by_cid)


# 주요 항목에 보일 범주와 항목 수(삭제·설치·예약처럼 되돌리기 어려운 행위를 앞에 둔다)
BEH_MAIN = [("delete", 3), ("install", 3), ("scheduled_task", 3), ("file_change", 3), ("screen", 2), ("web", 3), ("subagent", 3)]


def _behaviors_section(d, doc):
    """6절: 원격 입력이 호스트에서 한 일(behaviors.json). 호스트 원본이 없는 분석에는 파일이 없으므로 절을 만들지 않는다."""
    bh = _load(d, "behaviors.json", None)
    if not bh:
        return
    cats = [c for c in bh["categories"] if c["id"] != "other"]
    cmds = [c for c in bh["commands"] if c.get("source") == "remote"]
    doc.append(("h", 2, "6절 원격 입력이 한 일"))
    if not cmds:
        doc.append(("p", "원격 입력으로 판정된 명령이 없어 이 절은 비어 있다."))
        return
    doc.append(("p", "원격 입력으로 판정된 명령마다 그 명령 구간에서 호스트에 남은 행위를 범주별로 센 것이다. "
                     "한 셸 명령이 설치·삭제·예약 작업에도 해당하면 그 범주에도 센다. 따라서 범주별 개수의 합은 도구 호출 수와 같지 않다. "
                     "승인은 같은 원본의 되풀이 기록을 하나로 묶어 센다. 명령문과 경로는 앞 160자만 적었고, 토큰·이메일·사용자 폴더 이름은 가렸다."))
    rows = []
    for c in cmds:
        n = c.get("counts") or {}
        rows.append([c["label"], c.get("enqueue_utc", "")] + [(str(n.get(k["id"], 0)) if n.get(k["id"]) else "-") for k in cats])
    doc.append(("table", ["명령", "enqueue(UTC)"] + [k["name"] for k in cats], rows))
    doc.append(("h", 3, "명령별 주요 항목"))
    items = []
    for c in cmds:
        parts = []
        for cat, lim in BEH_MAIN:
            x = (c.get("categories") or {}).get(cat)
            if not x:
                continue
            shown = [("(하위) " if i.get("sub") else "") + i["summary"][:100] for i in x["items"][:lim]]
            more = f" 외 {x['count'] - len(shown)}건" if x["count"] > len(shown) else ""
            parts.append(f"{bh_name(bh, cat)} {x['count']}건: " + " / ".join(shown) + more)
        if parts:
            items.append(f"{c['label']}: " + "; ".join(parts))
    doc.append(("ul", items or ["주요 항목이 없다."]))


def bh_name(bh, cat):
    return next((c["name"] for c in bh["categories"] if c["id"] == cat), cat)


# ---------- 그리기 ----------
def _cell(c):
    return c if isinstance(c, tuple) else (str(c), "", "")


def _md(doc):
    out = []
    esc = lambda s: str(s).replace("|", "\\|").replace("\r", "").replace("\n", "<br>")
    for b in doc:
        if b[0] == "h":
            out.append("#" * b[1] + " " + b[2] + "\n")
        elif b[0] == "p":
            out.append(b[1] + "\n")
        elif b[0] == "ul":
            out.append("\n".join("- " + x for x in b[1]) + "\n")
        else:
            out.append("| " + " | ".join(esc(h) for h in b[1]) + " |")
            out.append("|" + "---|" * len(b[1]))
            for r in b[2]:
                out.append("| " + " | ".join(esc(_cell(c)[0]) for c in r) + " |")
            out.append("")
    return "\n".join(out)


CSS = """body{font-family:'Malgun Gothic',sans-serif;margin:2em;line-height:1.5;color:#222}
table{border-collapse:collapse;margin:.8em 0;font-size:.9em}th,td{border:1px solid #999;padding:4px 8px;vertical-align:top;text-align:left}
th{background:#eee}.confirmed{background:#c8e6c9}.partial{background:#fff3b0}.no_evidence{background:#ffcdd2}
.not_applicable{background:#e0e0e0}.remote{background:#bbdefb}.local{background:#d1c4e9}.gap{background:#ffcdd2}
.conflict{background:#ff8a80}.warn{background:#ffe0b2}"""


def _html(doc, title):
    e = lambda s: html.escape(str(s), quote=True)
    body = []
    for b in doc:
        if b[0] == "h":
            body.append(f"<h{b[1]}>{e(b[2])}</h{b[1]}>")
        elif b[0] == "p":
            body.append(f"<p>{e(b[1])}</p>")
        elif b[0] == "ul":
            body.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in b[1]) + "</ul>")
        else:
            t = ["<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in b[1]) + "</tr></thead><tbody>"]
            for r in b[2]:
                t.append("<tr>")
                for c in r:
                    txt, cls, tip = _cell(c)
                    attrs = (f' class="{e(cls)}"' if cls else "") + (f' title="{e(tip)}"' if tip else "")
                    t.append(f"<td{attrs}>{e(txt).replace(chr(10), '<br>')}</td>")
                t.append("</tr>")
            t.append("</tbody></table>")
            body.append("".join(t))
    return (f'<!DOCTYPE html>\n<html lang="ko"><head><meta charset="utf-8"><title>{e(title)}</title>'
            f"<style>{CSS}</style></head><body>\n" + "\n".join(body) + "\n</body></html>\n")


def _csv(path, head, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(head)
        w.writerows(rows)


def write_report(out_dir, case, ruleset_path):
    d = Path(out_dir)
    doc, data = _build_doc(d, case, ruleset_path)
    title = f"원격 명령 재구성 보고서 {_case_id(case)}"
    (d / "report.md").write_text(_md(doc), encoding="utf-8")
    (d / "report.html").write_text(_html(doc, title), encoding="utf-8")

    cbc = data["cmd_by_cid"]
    rows = []
    for v in data["verdicts"]:
        enq, head = _enq(v, cbc)
        rows.append([v["cid"], v["label"], enq, head, v["source"], SOURCE_KO.get(v["source"], ""), _device_cell(v),
                     v["top_level"], v.get("agreement", ""), v.get("device_type", ""), _attr_cell(v), " | ".join(_applied_rules(v)), " | ".join(_mismatches(v)),
                     " | ".join(_inapplicable(v)), " | ".join(v.get("notes", []))])
    _csv(d / "verdicts.csv", ["cid", "label", "enqueue_utc", "content_head", "source", "source_ko", "device",
                              "top_level", "agreement", "device_type", "attribution", "applied_rules", "mismatches", "inapplicable", "notes"], rows)
    rows = []
    for r in data["matrix"]:
        for c in r["cells"]:
            rows.append([r["cid"], r["label"], c["stage"], c["value"], c.get("note", ""), ";".join(c.get("refs", []))])
    _csv(d / "matrix.csv", ["cid", "label", "stage", "value", "note", "refs"], rows)
    rows = []
    for g in data["sessions"]:
        rows.append([g["gid"], ";".join(g["cli_session"]), ";".join(g["local"]), ";".join(g["cse"]), len(g["edges"]),
                     ";".join(f"{e['kind']}:{e['a']}~{e['b']}@{e['ref']}" for e in g["edges"]),
                     ";".join(g.get("cross_device", {}).get("direct", [])),
                     ";".join(f"{k}={''.join(v)}" for k, v in g.get("devices_by_node", {}).items())])
    _csv(d / "sessions.csv", ["gid", "cli_session", "local", "cse", "n_edges", "edges", "cross_device_direct",
                              "devices_by_node"], rows)
