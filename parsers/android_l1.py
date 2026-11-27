"""Android L1 수집본 파서(설계서 6.3절, F2).

원본: package_<패키지>.txt, usagestats.txt, notification.txt, getprop.txt(시간대 확인용).
- package 파일: versionName 과 uid(appId/userId) -> other(raw_kind package_info).
- usagestats: 대상 패키지의 전면 전환 -> app_foreground. 시각에 시간대가 없으므로
  사건 파일 timezones["android_l1"] 이 필요하다(없으면 시각 없는 other 로 남기고 warn).
- notification: 대상 패키지의 알림 기록 -> notification_posted, 알림 설정·채널 중요도 -> other.
"""
from __future__ import annotations

import re
from pathlib import Path

from parsers.base import Parser, Context, register

DEFAULT_PACKAGES = ("com.anthropic.claude", "com.openai.chatgpt")

CODEX_REMOTE_SERVICE = "CodexRemoteSessionForegroundService"

_RE_UVER =re.compile(r"^\s*versionName=(\S+)")
_RE_UCODE = re.compile(r"^\s*versionCode=(\d+)")
_RE_USERID = re.compile(r"^\s*userId=(\d+)")
_RE_APPID = re.compile(r"^\s*appId=(\d+)")
_RE_UID_ANY = re.compile(r"^\s*uid=(\d+)\b")

_RE_USAGE = re.compile(r'^\s+time="([^"]+)"\s+type=(\w+)\s+package=(\S+)(.*)$')
_RE_KV = re.compile(r"(\w+)=(\S+)")

_FG_TYPES = {
    "ACTIVITY_RESUMED": "resumed",
    "ACTIVITY_PAUSED": "paused",
    "ACTIVITY_STOPPED": "stopped",
    "MOVE_TO_FOREGROUND": "foreground",
    "MOVE_TO_BACKGROUND": "background",
}

_RE_APPSET = re.compile(r"^\s*AppSettings: (\S+) \((\d+)\)(.*)$")
_RE_CHAN = re.compile(r"NotificationChannel\{mId='([^']*)', mName=(.*?), mDescription=.*?mImportance=(-?\d+)")
_RE_NREC = re.compile(r"NotificationRecord\(0x\w+: pkg=(\S+) user=UserHandle\{(-?\d+)\} id=(-?\d+) "
                      r"tag=(.*?) importance=(-?\d+) key=")
EXTRA_HEAD = 80
_RE_NEXTRA = re.compile(r"^\s*android\.(title|text)=(?:null|\w+ \((.*)\))\s*$")
_RE_AGG = re.compile(r"^\s*key='([^']+)',\s*$")


def target_packages(case) -> tuple:
    return (case.android_package,) if case.android_package else DEFAULT_PACKAGES


def read_package_info(path: Path) -> dict:
    """package_<pkg>.txt 에서 versionName, versionCode, uid 를 읽는다.

    uid 는 userId= (구형식) > appId= > Permission 절의 첫 uid= 순으로 정한다.
    반환: {"versionName", "versionCode", "uid", "uid_field", "uid_line", "version_line"}
    """
    info: dict = {}
    cands: dict = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            if "versionName" not in info:
                m = _RE_UVER.match(line)
                if m:
                    info["versionName"], info["version_line"] = m.group(1), n
            if "versionCode" not in info:
                m = _RE_UCODE.match(line)
                if m:
                    info["versionCode"] = m.group(1)
            for fld, rx in (("userId", _RE_USERID), ("appId", _RE_APPID), ("uid", _RE_UID_ANY)):
                if fld not in cands:
                    m = rx.match(line)
                    if m:
                        cands[fld] = (int(m.group(1)), n)
    for fld in ("userId", "appId", "uid"):
        if fld in cands:
            info["uid"], info["uid_line"] = cands[fld]
            info["uid_field"] = fld
            break
    return info


def device_timezone(src_path: Path) -> str:
    p = src_path / "getprop.txt"
    if not p.exists():
        return ""
    with open(p, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"\[persist\.sys\.timezone\]: \[(.*)\]", line)
            if m:
                return m.group(1)
    return ""


@register
class AndroidL1Parser(Parser):
    name = "android_l1"
    product = "os"
    device = "A"
    source_keys = ("and_l1",)
    supported_versions = "Android 17(One UI, 갤럭시 S26) dumpsys package/usagestats/notification, 2026-11 관찰"

    def parse(self, ctx: Context):
        root = ctx.source.path
        pkgs = target_packages(ctx.case)
        yield from self._packages(ctx, root, pkgs)
        yield from self._usagestats(ctx, root, pkgs)
        yield from self._notification(ctx, root, pkgs)

    # ---- package ----
    def _packages(self, ctx, root, pkgs):
        for pkg in pkgs:
            rel = f"package_{pkg}.txt"
            p = root / rel
            if not p.exists():
                self.warn(f"{rel} 없음")
                continue
            self.stats.files += 1
            info = read_package_info(p)
            self.stats.read += 1
            if "uid" not in info:
                self.warn(f"{rel}: uid 를 찾지 못함")
                self.stats.unknown += 1
                continue
            attrs = {"raw_kind": "package_info", "versionName": info.get("versionName", ""),
                     "uid_field": info["uid_field"]}
            if "versionCode" in info:
                attrs["versionCode"] = info["versionCode"]
            yield self.event(ctx, rel, f"L{info['uid_line']}", "other",
                             keys={"pkg": pkg, "uid": str(info["uid"])}, attrs=attrs)

    # ---- usagestats ----
    def _usagestats(self, ctx, root, pkgs):
        rel = "usagestats.txt"
        p = root / rel
        if not p.exists():
            self.warn(f"{rel} 없음")
            return
        self.stats.files += 1
        tz_warned = False
        with open(p, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                if 'time="' not in line:
                    continue
                m = _RE_USAGE.match(line)
                if not m:
                    continue
                raw, typ, pkg, rest = m.groups()
                if pkg not in pkgs:
                    continue
                self.stats.read += 1
                kv = dict(_RE_KV.findall(rest))
                attrs: dict = {}
                if typ in _FG_TYPES:
                    ev, attrs = "app_foreground", {"state": _FG_TYPES[typ], "usage_type": typ}
                    for k in ("class", "instanceId", "taskRootPackage", "taskRootClass"):
                        if k in kv:
                            attrs[k] = kv[k]
                elif typ == "NOTIFICATION_INTERRUPTION":
                    ev, attrs = "notification_posted", {"usage_type": typ, "channelId": kv.get("channelId", "")}
                elif typ in ("FOREGROUND_SERVICE_START", "FOREGROUND_SERVICE_STOP") \
                        and kv.get("class", "").endswith(CODEX_REMOTE_SERVICE):
                    ev = "other"      # 원격 세션 서비스가 돈 구간(호스트 또는 클라우드). 입력·연결 대상 근거 아님(10 2판, N28)
                    attrs = {"raw_kind": "remote_session_service",
                             "state": "start" if typ.endswith("START") else "stop",
                             "usage_type": typ, "class": kv["class"],
                             "meaning": "원격 세션 서비스가 돈 구간(호스트 또는 클라우드). 입력·연결 대상 근거 아님"}
                else:
                    ev = "other"
                    attrs = {"raw_kind": f"usagestats/{typ}"}
                    attrs.update({k: v for k, v in kv.items() if k not in ("flags",)})
                    if typ not in ("STANDBY_BUCKET_CHANGED", "NOTIFICATION_SEEN",
                                   "FOREGROUND_SERVICE_START", "FOREGROUND_SERVICE_STOP"):
                        self.stats.unknown += 1
                try:
                    ts, err = ctx.norm.normalize(raw, self.device, self.name)
                except ValueError as e:
                    if not tz_warned:
                        tz_warned = True
                        dev_tz = device_timezone(root)
                        self.warn(f"usagestats 시각에 시간대가 없고 사건 파일 timezones['android_l1'] 도 없음({e}). "
                                  f"기기 persist.sys.timezone={dev_tz or '확인 불가'} 를 바탕으로 연구자가 "
                                  f"사건 파일에 시간대 문자열(예: '+09:00')을 넣어야 함. 시각 없는 other 로 남김")
                    attrs = dict(attrs, original_event=ev, timezone_missing=True,
                                 raw_kind=attrs.get("raw_kind", f"usagestats/{typ}"))
                    yield self.event(ctx, rel, f"L{n}", "other", ts_raw=raw, keys={"pkg": pkg}, attrs=attrs)
                    continue
                yield self.event(ctx, rel, f"L{n}", ev, ts_raw=raw, ts_utc=ts, ts_err_ms=err,
                                 ts_basis="record", keys={"pkg": pkg}, attrs=attrs)

    # ---- notification ----
    def _notification(self, ctx, root, pkgs):
        rel = "notification.txt"
        p = root / rel
        if not p.exists():
            self.warn(f"{rel} 없음")
            return
        self.stats.files += 1
        cur = None          # 현재 대상 패키지 AppSettings 묶음
        agg = None          # AggregatedStats 수집 중: [pkg, 시작줄, dict, 남은 줄 수]
        pend = None         # NotificationRecord 뒤 extras 의 android.title/text 를 기다리는 사건 [line, pkg, attrs, 남은 줄]

        def flush_pend():
            nonlocal pend
            if pend is None:
                return None
            pl, pk, pa, _left = pend
            pend = None
            return self.event(ctx, rel, f"L{pl}", "notification_posted", keys={"pkg": pk}, attrs=pa)

        def flush():
            nonlocal cur
            if cur is None:
                return None
            c, cur = cur, None
            attrs = {"raw_kind": "notification_settings", "channels": c["channels"]}
            attrs.update(c["attrs"])
            return self.event(ctx, rel, f"L{c['line']}", "other",
                              keys={"pkg": c["pkg"], "uid": c["uid"]}, attrs=attrs)

        with open(p, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                self.stats.read += 1
                if pend is not None:
                    if "NotificationRecord(" in line or "AppSettings:" in line or pend[3] <= 0:
                        ev = flush_pend()
                        if ev:
                            yield ev
                    else:
                        pend[3] -= 1
                        mt = _RE_NEXTRA.match(line)
                        if mt:
                            val = mt.group(2) if mt.group(2) is not None else None
                            pend[2].setdefault("android." + mt.group(1), val[:EXTRA_HEAD] if val else val)
                if agg is not None:
                    s = line.strip()
                    if s.startswith("}") or agg[3] <= 0:
                        yield self.event(ctx, rel, f"L{agg[1]}", "other", keys={"pkg": agg[0]},
                                         attrs=dict({"raw_kind": "notification_aggregated_stats"}, **agg[2]))
                        agg = None
                    else:
                        agg[3] -= 1
                        mm = re.match(r"^\s*(\w+)=(-?\d+),?\s*$", line)
                        if mm:
                            agg[2][mm.group(1)] = int(mm.group(2))
                        continue
                if "AppSettings:" in line:
                    ev = flush()
                    if ev:
                        yield ev
                    m = _RE_APPSET.match(line)
                    if m and m.group(1) in pkgs:
                        rest = m.group(3)
                        attrs = {}
                        mi = re.search(r"importance=(\w+)", rest)
                        if mi:
                            attrs["importance"] = mi.group(1)
                        mu = re.search(r"userSet=(\w+)", rest)
                        if mu:
                            attrs["userSet"] = mu.group(1)
                        cur = {"pkg": m.group(1), "uid": m.group(2), "line": n, "attrs": attrs, "channels": []}
                    continue
                if cur is not None:
                    mc = _RE_CHAN.search(line)
                    if mc:
                        cur["channels"].append({"id": mc.group(1), "name": mc.group(2),
                                                "importance": int(mc.group(3))})
                        continue
                if "NotificationRecord(" in line:
                    m = _RE_NREC.search(line)
                    if m and m.group(1) in pkgs:
                        pkg, user, nid, tag, imp = m.groups()
                        attrs = {"id": nid, "tag": tag, "importance": imp, "user": user}
                        mch = re.search(r"channel=(\S+)", line)
                        if mch:
                            attrs["channel"] = mch.group(1)
                        mfl = re.search(r"flags=(\S+)", line)
                        if mfl:
                            attrs["flags"] = mfl.group(1)
                        pend = [n, pkg, attrs, 60]   # N29: 뒤따르는 extras 에서 android.title/android.text 를 읽는다
                    continue
                m = _RE_AGG.match(line)
                if m and m.group(1) in pkgs:
                    agg = [m.group(1), n, {}, 40]
        ev = flush_pend()
        if ev:
            yield ev
        ev = flush()
        if ev:
            yield ev
        if agg is not None:
            yield self.event(ctx, rel, f"L{agg[1]}", "other", keys={"pkg": agg[0]},
                             attrs=dict({"raw_kind": "notification_aggregated_stats"}, **agg[2]))
