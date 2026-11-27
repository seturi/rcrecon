"""시각 정규화(설계서 7장).

원본 시각 문자열을 UTC 로 바꾸고, 기기 시계 편차를 보정하며, 불확실 폭을 계산한다.

편차의 부호 규약: offset_ms = (기기 시계) - (참 시각). 따라서 보정 시각 = 원본 시각 - offset_ms.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_ISO = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?"
    r"\s*(Z|[+-]\d{2}:?\d{2})?$")


def parse_tz(tz: str | None) -> timezone:
    """'+09:00', '+0900', 'Z', 'UTC', None(=UTC) 을 timezone 으로 바꾼다."""
    if tz is None or tz in ("Z", "UTC", "utc", ""):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", tz)
    if not m:
        raise ValueError(f"시간대 형식이 잘못됨: {tz}")
    sign = 1 if m.group(1) == "+" else -1
    return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def parse_ts(raw: str, default_tz: str | None = None) -> tuple[datetime, float]:
    """시각 문자열을 (UTC datetime, 해상도 ms) 로 바꾼다.

    원본에 시간대가 있으면 그것을 쓰고, 없으면 default_tz 를 쓴다.
    default_tz 도 없으면 오류를 낸다(시간대를 추측하지 않는다).
    """
    s = raw.strip()
    m = _ISO.match(s)
    if not m:
        raise ValueError(f"시각 형식을 알 수 없음: {raw!r}")
    y, mo, d, h, mi, se, frac, tz = m.groups()
    if frac:
        res_ms = 10.0 ** (3 - len(frac))   # 소수 n 자리 → 10^(3-n) ms
        micro = int((frac + "000000")[:6])
    else:
        res_ms = 1000.0
        micro = 0
    if tz is None:
        if default_tz is None:
            raise ValueError(f"시간대가 없는 시각인데 기본 시간대가 지정되지 않음: {raw!r}")
        tzinfo = parse_tz(default_tz)
    else:
        tzinfo = parse_tz(tz)
    dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), micro, tzinfo=tzinfo)
    return dt.astimezone(timezone.utc), float(res_ms)


def from_epoch_ms(ms: int | float) -> datetime:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)


def fmt_utc(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_utc(s: str) -> datetime:
    """fmt_utc 결과(또는 Z 가 붙은 ISO)를 datetime 으로 되돌린다."""
    return parse_ts(s)[0]


def diff_ms(a: str, b: str) -> float:
    """a - b (밀리초). 두 값 모두 정규화된 UTC 문자열이다."""
    return (parse_utc(a) - parse_utc(b)).total_seconds() * 1000.0


class Normalizer:
    """사건 파일의 시간대·시계 편차 설정을 적용한다.

    timezones: {source_type: "+09:00"}  원본 종류별 기본 시간대(원본에 시간대가 없을 때만 쓴다)
    offsets:   {"W": {"offset_ms": float, "err_ms": float}, "A": {...}}
    """

    def __init__(self, timezones: dict | None = None, offsets: dict | None = None):
        self.timezones = dict(timezones or {})
        self.offsets = {k: dict(v) for k, v in (offsets or {}).items()}

    def offset(self, device: str) -> tuple[float, float, bool]:
        """(편차 ms, 편차 오차 ms, 측정값 있음 여부)."""
        o = self.offsets.get(device)
        if not o or o.get("offset_ms") is None:
            return 0.0, 0.0, False
        return float(o["offset_ms"]), float(o.get("err_ms") or 0.0), True

    def normalize(self, raw: str, device: str, source_type: str,
                  tz: str | None = None) -> tuple[str, float]:
        """(ts_utc, ts_err_ms). tz 를 주면 사건 파일 설정보다 우선한다."""
        default_tz = tz if tz is not None else self.timezones.get(source_type)
        dt, res_ms = parse_ts(raw, default_tz)
        return self._apply(dt, res_ms, device)

    def normalize_epoch_ms(self, ms: int | float, device: str,
                           res_ms: float = 1.0) -> tuple[str, float]:
        return self._apply(from_epoch_ms(ms), res_ms, device)

    def _apply(self, dt: datetime, res_ms: float, device: str) -> tuple[str, float]:
        off, err, _ = self.offset(device)
        dt = dt - timedelta(milliseconds=off)
        return fmt_utc(dt), res_ms + err
