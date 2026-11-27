"""Android ChatGPT 앱(Codex Remote 컨트롤러) L2 추출본 파서(규약 7.2절, 10 문서 9.3절).

원본: L2 수집본 폴더의 com.openai.chatgpt.tar
- files/sessions/<사용자>/<계정>/preferences/*_codex_remote_hosts.json
    saved_hosts[]          -> remote_host_saved (env)
    new_thread_targets     -> other(raw_kind last_host_target) (env)
- no_backup/statsig_event_queue_*.db(-wal)
    "Remote control transport rejected environment env_e_…: …" 해제 오류 -> rc_revoked (env)
    statsig 이벤트는 큐에서 지워져 WAL 프레임에만 남는다. 커밋 판을 재생해 큐 테이블에서 찾고(found_by=wal_replay),
    재생으로 안 나오면 WAL 프레임 바이트를 검색한다(found_by=wal_frame_bytes).
- cache/sentry/*/.scope-cache/breadcrumbs.json
    Codex 원격 스레드 ID -> other(raw_kind breadcrumb_thread) (thread)

- last_connection_used_at_millis_by_host 의 모든 키 -> other(raw_kind host_last_connection), selected_host_id 는 속성(N24)
- statsig: Remote Session Connection Complete(issue·disconnect_reason) -> rc_revoked(attrs.aux, 보조),
           Remote Thread History Load Finished load_type=reconnect -> remote_reconnect(끝 시각, 시작 추정)(N25·N26)
- Sentry: connect completed / connection ended; reconnecting session -> remote_reconnect,
          pairing claim requested·client/pair 200 -> rc_paired, Received supported app-server request -> other(phone_received_request),
          링 버퍼 범위 -> source_coverage(범위 밖의 "없음"은 판정 불가)(N27)

계정·사용자 ID(경로의 <사용자>\\<계정> 폴더 이름, statsig 이벤트의 userID 등)는 사건에 넣지 않는다.
tar 안 경로도 이 폴더 이름을 담으므로 source_ref.loc 에 쓰지 않고 일반화한 이름만 쓴다.
"""
from __future__ import annotations

import json
import re
import shutil
import tarfile
import tempfile
from pathlib import Path

from core.sqlite_wal import FRAME_HDR, iter_images, query_image, read_wal
from parsers.base import Parser, register

TAR_SUFFIX = ".tar"
_RE_HOST_ENV = re.compile(r"(env_e_[0-9a-f]+)")
_RE_REVOKE = re.compile(rb"Remote control transport rejected environment (env_e_[0-9a-f]+): "
                        rb"([^\"\\]*not paired[^\"\\]*)")
_RE_EVENT_TIME = re.compile(rb'"time":(\d{13})\}')
_RE_BC_REC = re.compile(r'\{"timestamp":"([^"]+)"')
_RE_BC_THREAD = re.compile(r'threadId\\*"\s*:\s*\\*"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})')
_RE_BC_REMOTE = re.compile(r'codex-remote-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})')
_RE_BC_HOST = re.compile(r'hostId\\*"\s*:\s*\\*"[^"\\]*?(env_e_[0-9a-f]+)')
_RE_BC_MSG = re.compile(r'"message":"((?:[^"\\]|\\.)*)"')
_RE_BC_TYPE = re.compile(r'"type":"([^"]+)"')
_RE_BC_PAIR_PATH = re.compile(r'"path":"[^"]*/remote/control/client/pair"')
_RE_BC_STATUS = re.compile(r'"status_code":(\d+)')
_RE_ANY_TS = re.compile(r'"timestamp":"(\d{4}-\d\d-\d\dT[^"]+)"')
_RE_SG_EVENT = re.compile(r'\{"eventName":"Android: Codex: Remote (Session Connection Complete|Thread History Load Finished)"')
_JSON = json.JSONDecoder()
_BC_MSG_KIND = {
    "Codex remote session connect completed": ("remote_reconnect", "connect_completed"),
    "Codex remote connection ended; reconnecting session": ("remote_reconnect", "connection_ended"),
    "Codex remote pairing claim requested": ("rc_paired", "pairing_claim_requested"),
}


def _env_of(host_id: str) -> str | None:
    m = _RE_HOST_ENV.search(host_id or "")
    return m.group(1) if m else None


def _iso(ctx, ms, name):
    return ctx.norm.normalize_epoch_ms(ms, "A")


@register
class AndroidChatGPTL2(Parser):
    name = "android_chatgpt_l2"
    product = "codex"
    device = "A"
    source_keys = ("and_l2",)
    supported_versions = "ChatGPT Android 1.2026.293(Codex Remote), 2026-11 관찰"

    def parse(self, ctx):
        if ctx.source.tar_file:
            self.warn(f"{ctx.source.tag}: tar 파일 하나만 받아 manifest 가 없음(해시 대조 건너뜀)")
        src = ctx.source
        tars = [rel for rel, _ in src.files()
                if rel.lower().endswith("com.openai.chatgpt" + TAR_SUFFIX)]
        if not tars:
            self.warn(f"{src.tag}: com.openai.chatgpt.tar 가 manifest 에 없음")
            return
        for rel in tars:
            yield from self._parse_tar(ctx, rel)

    def _parse_tar(self, ctx, rel):
        tpath = ctx.source.file_path(rel)
        if not tpath.exists():
            self.warn(f"{rel}: 파일 없음")
            return
        tmp = Path(tempfile.mkdtemp(prefix="rcrecon_gpt_l2_"))
        try:
            hosts, crumbs, statsig = [], [], []
            with tarfile.open(tpath) as tf:
                self.stats.files += 1
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    n = m.name
                    if n.endswith("_codex_remote_hosts.json"):
                        hosts.append(tf.extractfile(m).read())
                    elif n.endswith("/.scope-cache/breadcrumbs.json"):
                        crumbs.append(tf.extractfile(m).read())
                    elif "/no_backup/statsig_event_queue_" in n and ".db" in n.rsplit("/", 1)[-1]:
                        dest = tmp / n.rsplit("/", 1)[-1]
                        dest.write_bytes(tf.extractfile(m).read())
                        statsig.append(dest)
            for i, raw in enumerate(hosts):
                yield from self._hosts(ctx, rel, raw, i)
            for dbp in sorted(p for p in statsig if p.name.endswith(".db")):
                yield from self._statsig(ctx, rel, dbp)
            for i, raw in enumerate(crumbs):
                yield from self._breadcrumbs(ctx, rel, raw, i)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ---- codex_remote_hosts.json ----
    def _hosts(self, ctx, rel, raw, idx):
        self.stats.read += 1
        try:
            d = json.loads(raw.decode("utf-8")).get("d", {})
        except (ValueError, AttributeError):
            self.stats.unknown += 1
            self.warn(f"{rel}: codex_remote_hosts.json 해석 실패")
            return
        used = d.get("last_connection_used_at_millis_by_host") or {}
        remembered = d.get("remembered_working_directories_by_host") or {}
        base = f"codex_remote_hosts.json#{idx}"
        sel = d.get("selected_host_id")
        for i, h in enumerate(d.get("saved_hosts") or []):
            self.stats.read += 1
            env = h.get("host") or _env_of(h.get("id", ""))
            hid = h.get("id", "")
            upd = h.get("updated_at")
            ts_utc, err = ("", 0.0)
            if isinstance(upd, (int, float)):
                ts_utc, err = ctx.norm.normalize_epoch_ms(upd, "A")
            attrs = {"display_name": h.get("display_name"), "backend": h.get("backend"),
                     "updated_at": ts_utc or None, "l2_index": ctx.source.index, "selected_host_id": sel}
            if hid in used:
                lu, _ = ctx.norm.normalize_epoch_ms(used[hid], "A")
                attrs["last_connection_used_at"] = lu
            rd = remembered.get(hid)
            if rd:
                attrs["remembered_directory"] = (rd[-1].get("working_directory") if isinstance(rd, list)
                                                 and isinstance(rd[-1], dict) else rd)
            yield self.event(ctx, rel, f"{base}:saved_hosts[{i}]", "remote_host_saved",
                             ts_raw=str(upd or ""), ts_utc=ts_utc, ts_err_ms=err, ts_basis="record" if ts_utc else "",
                             keys={"env": env} if env else {}, attrs=attrs)
        nt = d.get("new_thread_targets") or {}
        last = nt.get("last_host_id")
        if last:
            env = _env_of(last)
            attrs = {"raw_kind": "last_host_target", "l2_index": ctx.source.index,
                     "saved_hosts_count": len(d.get("saved_hosts") or []), "selected_host_id": sel}
            wd = (nt.get("working_directories_by_host") or {}).get(last)
            if wd:
                attrs["working_directory"] = wd if isinstance(wd, str) else json.dumps(wd, ensure_ascii=False)
            yield self.event(ctx, rel, f"{base}:new_thread_targets", "other",
                             keys={"env": env} if env else {}, attrs=attrs)
        # N24: 모든 호스트 키의 마지막 연결 시각(saved_hosts 가 비어도 남는다. cloud:account 는 클라우드 계정 연결)
        for hk in sorted(used):
            v = used[hk]
            if not isinstance(v, (int, float)):
                continue
            self.stats.read += 1
            ts_utc, err = ctx.norm.normalize_epoch_ms(v, "A")
            env = _env_of(hk)
            yield self.event(ctx, rel, f"{base}:last_connection_used_at_millis_by_host", "other",
                             ts_raw=str(v), ts_utc=ts_utc, ts_err_ms=err, ts_basis="record",
                             keys={"env": env} if env else {},
                             attrs={"raw_kind": "host_last_connection", "host_key": hk,
                                    "is_cloud": hk.startswith("cloud:"), "selected_host_id": sel,
                                    "in_saved_hosts": any(h.get("id") == hk for h in d.get("saved_hosts") or []),
                                    "l2_index": ctx.source.index})

    # ---- statsig WAL ----
    def _statsig(self, ctx, rel, dbp: Path):
        wal_p = dbp.with_name(dbp.name + "-wal")
        if not wal_p.exists():
            self.warn(f"{rel}: statsig WAL 없음")
            return
        self.stats.read += 1
        wal = read_wal(wal_p)
        summ = wal.summary()
        data = wal_p.read_bytes()
        found = list(self._replay_search(dbp, wal))
        found_by = "wal_replay"
        if not found:
            found_by = "wal_frame_bytes"
            found = list(self._byte_search(data, wal))
        loc_base = "statsig_event_queue.db-wal"
        for hit in found:
            ts_utc, err, basis = "", 0.0, ""
            if hit["time_ms"]:
                ts_utc, err = ctx.norm.normalize_epoch_ms(hit["time_ms"], "A")
                basis = "record"
            attrs = {"found_by": found_by, "message": hit["message"][:160], "l2_index": ctx.source.index,
                     "wal_frames": summ["frames"], "wal_valid_frames": summ["valid_frames"],
                     "wal_commits": summ["commits"]}
            if found_by == "wal_frame_bytes":
                attrs.update({"frame": hit["frame"], "frame_valid": hit["frame_valid"],
                              "frame_salt_ok": hit["frame_salt_ok"], "page_no": hit["pgno"],
                              "note": "재생 체인 밖의 프레임(솔트 불일치)에 남은 지워진 이벤트" if not hit["frame_valid"] else ""})
            loc = loc_base + (f"#frame={hit['frame']}" if hit.get("frame") is not None else "#replay")
            yield self.event(ctx, rel, loc, "rc_revoked", ts_raw=str(hit["time_ms"] or ""),
                             ts_utc=ts_utc, ts_err_ms=err, ts_basis=basis,
                             keys={"env": hit["env"]}, attrs=attrs)
        if not found:
            yield self.event(ctx, rel, loc_base, "other", attrs={
                "raw_kind": "wal_summary", "revoke_error_found": False, "l2_index": ctx.source.index, **summ})
        yield from self._statsig_events(ctx, rel, dbp, data, loc_base)

    def _statsig_events(self, ctx, rel, dbp: Path, wal_data: bytes, loc_base):
        """N25·N26: Connection Complete(해제 확인), Thread History Load Finished(reconnect). 본 DB 와 WAL 바이트를 함께 훑고
        unique_event_id 로 중복을 없앤다."""
        seen = set()
        blobs = [("wal", wal_data)]
        if dbp.exists():
            blobs.append(("db", dbp.read_bytes()))
        for src, blob in blobs:
            text = blob.decode("utf-8", "replace")
            for m in _RE_SG_EVENT.finditer(text):
                try:
                    o, _ = _JSON.raw_decode(text, m.start())
                except ValueError:
                    continue
                md = o.get("metadata") or {}
                uid = md.get("unique_event_id") or (o.get("eventName"), o.get("time"))
                if uid in seen:
                    continue
                seen.add(uid)
                tm = o.get("time")
                if not isinstance(tm, (int, float)):
                    continue
                ts_utc, err = ctx.norm.normalize_epoch_ms(tm, "A")
                loc = f"{loc_base}#{src}:{m.group(1).replace(' ', '_')}"
                if m.group(1) == "Session Connection Complete":
                    if "pairing_required" not in str(md.get("disconnect_reason") or ""):
                        continue
                    yield self.event(ctx, rel, loc, "rc_revoked", ts_raw=str(tm), ts_utc=ts_utc, ts_err_ms=err,
                                     ts_basis="record", keys={},
                                     attrs={"aux": "statsig_connection_complete", "issue": md.get("issue"),
                                            "disconnect_reason": md.get("disconnect_reason"),
                                            "result": md.get("result"), "found_by": f"statsig_json_{src}",
                                            "l2_index": ctx.source.index})
                elif md.get("load_type") == "reconnect":
                    dur = md.get("duration_ms")
                    attrs = {"source": "statsig_history_load", "load_type": "reconnect", "duration_ms": dur,
                             "success": md.get("success"), "ts_is": "end", "found_by": f"statsig_json_{src}",
                             "l2_index": ctx.source.index}
                    if isinstance(dur, (int, float)):
                        attrs["start_est_utc"], _ = ctx.norm.normalize_epoch_ms(tm - dur, "A")
                    yield self.event(ctx, rel, loc, "remote_reconnect", ts_raw=str(tm), ts_utc=ts_utc,
                                     ts_err_ms=err, ts_basis="record", keys={}, attrs=attrs)

    def _replay_search(self, dbp, wal):
        if not wal.header_ok or not wal.commits:
            return
        seen = set()
        for seq, fidx, img in iter_images(dbp, wal):
            try:
                _, rows = query_image(img, 'SELECT * FROM "queued_events"')
            except Exception:
                return
            for r in rows:
                blob = b"".join(v if isinstance(v, (bytes, bytearray)) else str(v).encode("utf-8", "replace")
                                for v in r if v is not None)
                for m in _RE_REVOKE.finditer(blob):
                    tm = _RE_EVENT_TIME.search(blob, m.end())
                    key = (m.group(1), m.group(2), tm.group(1) if tm else b"")
                    if key in seen:
                        continue
                    seen.add(key)
                    yield {"env": m.group(1).decode(), "message":
                           f"Remote control transport rejected environment {m.group(1).decode()}: "
                           f"{m.group(2).decode('utf-8', 'replace')}",
                           "time_ms": int(tm.group(1)) if tm else None, "frame": fidx}

    def _byte_search(self, data, wal):
        psize = wal.page_size
        fsz = FRAME_HDR + psize if psize else 0
        for m in _RE_REVOKE.finditer(data):
            nxt = data.find(b'{"eventName"', m.end())
            tm = _RE_EVENT_TIME.search(data, m.end(), nxt if nxt > 0 else len(data))
            fr = None
            if fsz and m.start() >= 32:
                idx = (m.start() - 32) // fsz
                if idx < len(wal.frames):
                    fr = wal.frames[idx]
            yield {"env": m.group(1).decode(),
                   "message": f"Remote control transport rejected environment {m.group(1).decode()}: "
                              f"{m.group(2).decode('utf-8', 'replace')}",
                   "time_ms": int(tm.group(1)) if tm else None,
                   "frame": fr.index if fr else None, "pgno": fr.pgno if fr else None,
                   "frame_valid": fr.valid if fr else None, "frame_salt_ok": fr.salt_ok if fr else None}

    # ---- Sentry breadcrumbs ----
    def _bc_ts(self, ctx, ts_raw):
        try:
            return ctx.norm.normalize(ts_raw, "A", self.name)
        except ValueError as e:
            self.warn(f"breadcrumbs 시각 해석 실패 {e}")
            return "", 0.0

    def _breadcrumbs(self, ctx, rel, raw, idx):
        text = raw.decode("utf-8", "replace")
        starts = [(m.start(), m.group(1)) for m in _RE_BC_REC.finditer(text)]
        seen = set()
        loc0 = f"breadcrumbs.json#{idx}"
        # N27: 링 버퍼 범위. 범위 밖의 "없음"은 판정 불가
        allts = sorted(set(_RE_ANY_TS.findall(text)))
        if allts:
            (s0, e0), (s1, _e1) = self._bc_ts(ctx, allts[0]), self._bc_ts(ctx, allts[-1])
            yield self.event(ctx, rel, loc0, "source_coverage", ts_raw=allts[0], ts_utc=s0, ts_err_ms=e0,
                             ts_basis="record" if s0 else "",
                             attrs={"file": "sentry breadcrumbs.json", "start": s0 or None, "end": s1 or None,
                                    "records": len(starts), "ring_buffer_bytes": len(raw),
                                    "l2_index": ctx.source.index})
        req_seq = 0
        for i, (pos, ts_raw) in enumerate(starts):
            self.stats.read += 1
            end = starts[i + 1][0] if i + 1 < len(starts) else len(text)
            rec = text[pos:end]
            msg = _RE_BC_MSG.search(rec)
            typ = _RE_BC_TYPE.search(rec)
            mtext = msg.group(1) if msg else ""
            loc = f"{loc0}:record={i}"
            kind = _BC_MSG_KIND.get(mtext)
            st = _RE_BC_STATUS.search(rec)
            is_pair = bool(_RE_BC_PAIR_PATH.search(rec) and st and st.group(1) == "200")
            if kind or is_pair or mtext == "Received supported app-server request":
                ts_utc, err = self._bc_ts(ctx, ts_raw)
                base = dict(ts_raw=ts_raw, ts_utc=ts_utc, ts_err_ms=err, ts_basis="record" if ts_utc else "")
                a = {"l2_index": ctx.source.index, "source": "sentry_breadcrumb"}
                if mtext == "Received supported app-server request":
                    req_seq += 1
                    # 요청 번호는 breadcrumb 에 없다. 버퍼 안 시각순 순번(seq)만 싣는다.
                    yield self.event(ctx, rel, loc, "other", keys={}, attrs=dict(
                        a, raw_kind="phone_received_request", seq=req_seq,
                        note="다른 기기가 보낸 프롬프트의 요청도 포함하므로 승인·입력 기기 근거가 아님"), **base)
                elif kind:
                    a["phase"] = kind[1]
                    yield self.event(ctx, rel, loc, kind[0], keys={}, attrs=a, **base)
                else:
                    a["phase"] = "client_pair_200"
                    yield self.event(ctx, rel, loc, "rc_paired", keys={}, attrs=a, **base)
            tids = set(_RE_BC_THREAD.findall(rec)) | set(_RE_BC_REMOTE.findall(rec))
            if not tids:
                continue
            host = _RE_BC_HOST.search(rec)
            head = (msg.group(1) if msg else (typ.group(1) if typ else ""))[:100]
            ts_utc, err = self._bc_ts(ctx, ts_raw)
            for tid in sorted(tids):
                if (ts_raw, tid, head) in seen:
                    continue
                seen.add((ts_raw, tid, head))
                keys = {"thread": tid}
                if host:
                    keys["env"] = host.group(1)
                yield self.event(ctx, rel, loc, "other",
                                 ts_raw=ts_raw, ts_utc=ts_utc, ts_err_ms=err,
                                 ts_basis="record" if ts_utc else "", keys=keys,
                                 attrs={"raw_kind": "breadcrumb_thread",
                                        "breadcrumb_type": typ.group(1) if typ else "log",
                                        "message_head": head, "l2_index": ctx.source.index})
