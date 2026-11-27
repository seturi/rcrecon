"""Windows Sysmon 파서(설계서 1장 F5, 5장, 6.2절, 9장).

원본: 변환본 `Microsoft-Windows-Sysmon%4Operational.evtx.jsonl`(win_evtjson, 모듈개발규약 6절).
Sysmon 로그에는 수집 전 며칠치가 쌓여 있으므로 모든 이벤트를 사건으로 만들지 않고 아래만 낸다.
나머지 줄은 stats.read 에만 센다.

- 에이전트 프로세스 트리: event_id 1 의 ProcessGuid/ParentProcessGuid 로 트리를 만든다. 뿌리는 Image 가
  WindowsApps\\AnthropicPBC.Claude_* 아래이거나 claude.exe 인 프로세스 가운데 부모가 트리 밖인 것이고,
  그 자손 전체를 에이전트 트리로 본다. 판정은 attrs.agent_tree, tree_root(뿌리 파일 이름), depth 로 남긴다.
- event 1(트리 안) -> process_created, event 3 -> network_conn, event 22 -> dns_query(트리 안 프로세스),
  event 11/23/26(트리 안 프로세스 또는 TargetFilename 이 C:\\remote\\ 아래) -> file_event(action create/delete).
- consent.exe 생성(event 1, 트리와 무관) -> uac_consent. 그 직후(CONSENT_WINDOW_S 초 안) 생성된
  IntegrityLevel High 프로세스 가운데 트리 안 프로세스가 조상인 것 -> elevated_process(link=parent_chain).
  부모 기록이 Sysmon 에 없어 조상을 따라갈 수 없으나(보안 데스크톱 승인 뒤 AppInfo 가 띄운 프로세스),
  직전 TIME_ONLY_LOOKBACK_S 초 안에 트리 안 프로세스가 생성된 경우는 link=time_only 로 둔다.
  이미 elevated_process 로 낸 프로세스의 자식은 따로 내지 않는다(승격의 뿌리만 남긴다).
- UAC 는 보안 데스크톱이라 PC 에서만 응답할 수 있다: attrs.answerable_on="W".
- 시각은 data.UtcTime(UTC, 밀리초), ts_basis=record. 시간대 "+00:00" 을 normalize 에 넘긴다.
"""
from __future__ import annotations

import hashlib
import json

from core import timenorm
from parsers.base import Parser, Context, register

CONSENT_WINDOW_S = 60
TIME_ONLY_LOOKBACK_S = 60
_HELPERS = ("conhost.exe", "chcp.com")
_BS = "\\"
# 제품별 에이전트 트리의 뿌리 표지(패키지 경로 조각, 실행 파일 이름). 사건 파일의 product 로 고른다.
ROOT_MARKS = {
    "claude": (("windowsapps\\anthropicpbc.claude_", "windowsapps\\claude_"), ("claude.exe",)),
    "codex": (("windowsapps\\openai.codex_",), ("chatgpt.exe", "codex.exe")),   # 10_아티팩트분석_Codex.md
}
_FILE_EVENTS = {11: "create", 23: "delete", 26: "delete"}


def _base(path: str) -> str:
    return (path or "").replace("/", _BS).rsplit(_BS, 1)[-1]


def _is_root_image(image: str, product: str = "claude") -> bool:
    il = (image or "").lower()
    pkgs, exes = ROOT_MARKS.get(product, ROOT_MARKS["claude"])
    if any(m in il for m in pkgs):
        # Codex 패키지의 샌드박스 서비스는 서비스 관리자가 띄우는 상주 프로세스이므로 뿌리로 보지 않는다
        return not il.endswith("codex-windows-sandbox-service.exe")
    return any(il.endswith(_BS + x) for x in exes)


def _sha12(s: str) -> str:
    return "sha256:" + hashlib.sha256((s or "").encode("utf-8")).hexdigest()[:12]


@register
class WinSysmonParser(Parser):
    name = "win_sysmon"
    product = "os"
    device = "W"
    source_keys = ("win_evtjson",)
    supported_versions = "Sysmon 15.22 (Windows 11), evtx -> JSON Lines 변환본(evtx_to_jsonl.ps1), 2026-11 관찰"

    def __init__(self):
        super().__init__()
        self.tree_info: dict = {}      # 트리 요약: roots(뿌리 Image별 수), max_depth, size
        self.counts: dict = {}

    def _ts(self, ctx, d):
        return ctx.norm.normalize(d["data"]["UtcTime"], self.device, self.name, tz="+00:00")

    def parse(self, ctx: Context):
        rel = "Microsoft-Windows-Sysmon%4Operational.evtx.jsonl"
        p = ctx.source.file_path(rel)
        if not p.exists():
            self.warn(f"{rel} 없음")
            return
        self.stats.files += 1
        recs = []   # (줄번호, 사전)
        with open(p, encoding="utf-8", newline="") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                self.stats.read += 1
                try:
                    d = json.loads(line)
                    d["data"]["UtcTime"]
                except (ValueError, KeyError, TypeError):
                    self.stats.unknown += 1
                    continue
                recs.append((n, d))

        # 1) 프로세스 트리. record_id 순(= 기록 순)이므로 부모가 자식보다 먼저 나온다.
        procs: dict = {}     # guid -> event 1 레코드
        tree: dict = {}      # guid -> (뿌리 파일 이름, 깊이)
        for n, d in sorted(recs, key=lambda x: x[1].get("record_id", 0)):
            if d.get("event_id") != 1:
                continue
            x = d["data"]
            g, pg = x.get("ProcessGuid"), x.get("ParentProcessGuid")
            procs[g] = d
            if pg in tree:
                tree[g] = (tree[pg][0], tree[pg][1] + 1)
            elif _is_root_image(x.get("Image", ""), ctx.case.product):
                tree[g] = (_base(x["Image"]), 0)
        roots: dict = {}
        for g, (r, dp) in tree.items():
            if dp == 0:
                roots[r] = roots.get(r, 0) + 1
        self.tree_info = {"roots": roots, "size": len(tree),
                          "max_depth": max((v[1] for v in tree.values()), default=0)}

        def tree_attrs(guid):
            if guid in tree:
                return {"agent_tree": True, "tree_root": tree[guid][0], "depth": tree[guid][1]}
            return {"agent_tree": False}

        # 2) UAC 동의 창: consent.exe 생성 시각 목록
        consents = []   # (UtcTime ts, 줄번호, d)
        for n, d in recs:
            if d.get("event_id") == 1 and _base(d["data"].get("Image", "")).lower() == "consent.exe":
                ts, err = self._ts(ctx, d)
                consents.append((ts, err, n, d))
        consents.sort(key=lambda c: c[0])
        consent_ev = {}
        for ts, err, n, d in consents:
            x = d["data"]
            consent_ev[n] = self.event(
                ctx, rel, f"L{n}", "uac_consent", ts_raw=x["UtcTime"], ts_utc=ts, ts_err_ms=err, ts_basis="record",
                attrs={"Image": x.get("Image"), "ProcessGuid": x.get("ProcessGuid"),
                       "ProcessId": x.get("ProcessId"), "ParentImage": x.get("ParentImage"),
                       "IntegrityLevel": x.get("IntegrityLevel"), "answerable_on": "W",
                       "window_s": CONSENT_WINDOW_S, "record_id": d.get("record_id")})

        # 3) 승격 프로세스 후보: consent 뒤 CONSENT_WINDOW_S 초 안의 High 프로세스
        tree_created = sorted(((self._ts(ctx, d)[0], g) for g, d in procs.items() if g in tree
                               and _base(d["data"].get("Image", "")).lower() not in _HELPERS),
                              key=lambda t: t[0])
        elevated: dict = {}   # guid -> (consent 사건, link, 근거 설명)
        for g, d in sorted(procs.items(), key=lambda kv: kv[1].get("record_id", 0)):
            x = d["data"]
            if x.get("IntegrityLevel") != "High" or x.get("ProcessGuid") in elevated:
                continue
            if _base(x.get("Image", "")).lower() == "consent.exe":
                continue
            ts, _ = self._ts(ctx, d)
            cs = [c for c in consents if 0 <= timenorm.diff_ms(ts, c[0]) <= CONSENT_WINDOW_S * 1000]
            if not cs:
                continue
            c = cs[-1]
            if x.get("ParentProcessGuid") in elevated:
                continue          # 승격 프로세스의 자식은 뿌리만 남기기 위해 제외
            # 조상 중 트리 안 프로세스를 찾는다
            anc, cur, hops = None, x.get("ParentProcessGuid"), 0
            while cur in procs and hops < 64:
                if cur in tree:
                    anc = cur
                    break
                cur = procs[cur]["data"].get("ParentProcessGuid")
                hops += 1
            if anc is not None:
                elevated[g] = (consent_ev[c[2]], "parent_chain", anc)
            elif x.get("ParentProcessGuid") not in procs:
                near = [tg for tt, tg in tree_created
                        if 0 <= timenorm.diff_ms(ts, tt) <= TIME_ONLY_LOOKBACK_S * 1000]
                if near:
                    elevated[g] = (consent_ev[c[2]], "time_only", near[-1])

        # 4) 사건 생성
        self.counts = {"tree_procs": len(tree), "consent": len(consents), "elevated": len(elevated)}
        for n, d in recs:
            eid_ = d.get("event_id")
            x = d["data"]
            g = x.get("ProcessGuid")
            if eid_ == 1:
                in_tree = g in tree
                if in_tree:
                    ts, err = self._ts(ctx, d)
                    yield self.event(
                        ctx, rel, f"L{n}", "process_created", ts_raw=x["UtcTime"], ts_utc=ts, ts_err_ms=err,
                        ts_basis="record",
                        attrs={**tree_attrs(g), "Image": x.get("Image"),
                               "CommandLine": (x.get("CommandLine") or "")[:300],
                               "ParentImage": x.get("ParentImage"), "IntegrityLevel": x.get("IntegrityLevel"),
                               "User": _sha12(x.get("User", "")), "ProcessGuid": g,
                               "ParentProcessGuid": x.get("ParentProcessGuid"), "ProcessId": x.get("ProcessId")})
                if _base(x.get("Image", "")).lower() == "consent.exe":
                    yield consent_ev[n]
                if g in elevated:
                    cev, link, anc = elevated[g]
                    ts, err = self._ts(ctx, d)
                    a = {"Image": x.get("Image"), "CommandLine": (x.get("CommandLine") or "")[:300],
                         "ParentImage": x.get("ParentImage"), "IntegrityLevel": x.get("IntegrityLevel"),
                         "User": _sha12(x.get("User", "")), "ProcessGuid": g,
                         "ParentProcessGuid": x.get("ParentProcessGuid"), "ProcessId": x.get("ProcessId"),
                         "consent_eid": cev.eid, "link": link, "answerable_on": "W",
                         "delay_ms": round(timenorm.diff_ms(ts, cev.ts_utc)),
                         "tree_anchor": _base(procs[anc]["data"].get("Image", "")) if anc in procs else None,
                         "tree_anchor_guid": anc,
                         "agent_tree": g in tree}
                    if g in tree:
                        a["tree_root"], a["depth"] = tree[g]
                    yield self.event(ctx, rel, f"L{n}", "elevated_process", ts_raw=x["UtcTime"], ts_utc=ts,
                                     ts_err_ms=err, ts_basis="record", attrs=a)
            elif eid_ == 3 and g in tree:
                ts, err = self._ts(ctx, d)
                yield self.event(
                    ctx, rel, f"L{n}", "network_conn", ts_raw=x["UtcTime"], ts_utc=ts, ts_err_ms=err,
                    ts_basis="record",
                    attrs={**tree_attrs(g), "Image": x.get("Image"), "ProcessGuid": g, "Protocol": x.get("Protocol"),
                           "Initiated": x.get("Initiated"), "DestinationIp": x.get("DestinationIp"),
                           "DestinationPort": x.get("DestinationPort"),
                           "DestinationHostname": x.get("DestinationHostname"),
                           "SourceIp": x.get("SourceIp"), "SourcePort": x.get("SourcePort")})
            elif eid_ == 22 and g in tree:
                ts, err = self._ts(ctx, d)
                yield self.event(
                    ctx, rel, f"L{n}", "dns_query", ts_raw=x["UtcTime"], ts_utc=ts, ts_err_ms=err,
                    ts_basis="record",
                    attrs={**tree_attrs(g), "Image": x.get("Image"), "ProcessGuid": g,
                           "QueryName": x.get("QueryName"), "QueryStatus": x.get("QueryStatus"),
                           "QueryResults": (x.get("QueryResults") or "")[:200]})
            elif eid_ in _FILE_EVENTS:
                tf = x.get("TargetFilename") or ""
                remote = tf.lower().startswith("c:\\remote\\")
                if g in tree or remote:
                    ts, err = self._ts(ctx, d)
                    yield self.event(
                        ctx, rel, f"L{n}", "file_event", ts_raw=x["UtcTime"], ts_utc=ts, ts_err_ms=err,
                        ts_basis="record",
                        attrs={**tree_attrs(g), "action": _FILE_EVENTS[eid_], "sysmon_event_id": eid_,
                               "Image": x.get("Image"), "ProcessGuid": g, "TargetFilename": tf,
                               "under_remote": remote})
