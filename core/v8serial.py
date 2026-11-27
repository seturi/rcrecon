"""V8 ValueSerializer 역직렬화(필요한 부분만, 표준 라이브러리만).

지원 태그: 객체(o), 조밀 배열(A), 희소 배열(a), 한 바이트(")·UTF-8(S)·두 바이트(c) 문자열, 정수(I zigzag, U),
실수(N), true/false/null/undefined, 날짜(D), 구멍(-), 객체 참조(^), 패딩(\0), 끝 표지({ $ @).
모르는 태그를 만나면 V8Unsupported 를 일으킨다. 호출자는 그 레코드를 통째로 포기해야 한다(일부만 건너뛰지 않는다).

Chromium IndexedDB 값 래퍼: 값 앞의 `ff 15`(Blink 판) 와 선택적 `fe`+12바이트(꼬리 위치), 이어서 `ff <V8 판>`.
"""
from __future__ import annotations

import struct

from core.leveldb import snappy_decompress, varint


class V8Unsupported(ValueError):
    """지원하지 않는 태그 또는 깨진 데이터."""


class _Undefined:
    def __repr__(self):
        return "undefined"

    def __bool__(self):
        return False


UNDEFINED = _Undefined()


class JsDate(float):
    """에포크 ms. float 의 하위 형이라 비교·변환이 쉽다."""


def _zigzag(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.b = data
        self.i = pos
        self.objs: list = []

    def _tag(self) -> int:
        while True:
            if self.i >= len(self.b):
                raise V8Unsupported("데이터 끝")
            t = self.b[self.i]
            self.i += 1
            if t != 0:          # 패딩
                return t

    def _var(self) -> int:
        try:
            v, self.i = varint(self.b, self.i)
        except ValueError as e:
            raise V8Unsupported(str(e))
        return v

    def _take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise V8Unsupported("데이터 끝")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def value(self, depth: int = 0):
        if depth > 200:
            raise V8Unsupported("중첩이 너무 깊음")
        t = self._tag()
        c = chr(t)
        if c == "_":
            return UNDEFINED
        if c == "0":
            return None
        if c == "T":
            return True
        if c == "F":
            return False
        if c == "I":
            return _zigzag(self._var())
        if c == "U":
            return self._var()
        if c == "N":
            return struct.unpack("<d", self._take(8))[0]
        if c == '"':
            return self._take(self._var()).decode("latin-1")
        if c == "S":
            return self._take(self._var()).decode("utf-8", "replace")
        if c == "c":
            n = self._var()
            if n % 2:
                raise V8Unsupported("두 바이트 문자열 길이가 홀수")
            return self._take(n).decode("utf-16-le", "replace")
        if c == "D":
            d = JsDate(struct.unpack("<d", self._take(8))[0])
            self.objs.append(d)
            return d
        if c == "^":
            k = self._var()
            if k >= len(self.objs):
                raise V8Unsupported("객체 참조 번호 범위 밖")
            return self.objs[k]
        if c == "o":
            o: dict = {}
            self.objs.append(o)
            self._props(o, "{", depth)
            return o
        if c == "A":
            n = self._var()
            arr: list = []
            self.objs.append(arr)
            if n > len(self.b):
                raise V8Unsupported("배열 길이가 데이터보다 큼")
            for _ in range(n):
                if self.i < len(self.b) and self.b[self.i] == ord("-"):
                    self.i += 1
                    arr.append(UNDEFINED)
                else:
                    arr.append(self.value(depth + 1))
            extra: dict = {}
            self._props(extra, "$", depth)
            self._var()                      # 길이(앞서 읽은 n 과 같다)
            return arr
        if c == "a":
            n = self._var()
            d2: dict = {}
            self.objs.append(d2)
            self._props(d2, "@", depth)
            self._var()                      # 길이
            if n > 10_000_000:
                raise V8Unsupported("희소 배열 길이가 너무 큼")
            out: list = [UNDEFINED] * n
            for k, v in d2.items():
                if isinstance(k, int) and 0 <= k < n:
                    out[k] = v
            self.objs[self.objs.index(d2)] = out
            return out
        raise V8Unsupported(f"지원하지 않는 태그 0x{t:02x}({c!r}) 위치 {self.i - 1}")

    def _props(self, target: dict, end: str, depth: int):
        """키·값 쌍을 끝 표지까지 읽는다. 끝 표지 뒤의 속성 수 varint 를 소비한다."""
        while True:
            if self.i >= len(self.b):
                raise V8Unsupported("끝 표지 없음")
            if self.b[self.i] == ord(end):
                self.i += 1
                self._var()
                return
            k = self.value(depth + 1)
            if not isinstance(k, (str, int, float)) or isinstance(k, bool):
                raise V8Unsupported("속성 키 형식 오류")
            target[k] = self.value(depth + 1)


def deserialize(data: bytes):
    """V8 직렬화 바이트(ff <판> 로 시작)를 파이썬 값으로 푼다."""
    r = Reader(data)
    if data[:1] != b"\xff":
        raise V8Unsupported("V8 판 머리 없음")
    r.i = 1
    r._var()
    return r.value()


def unwrap_idb_value(raw: bytes) -> tuple[bytes | None, str]:
    """IDB 값 바이트에서 Blink 래퍼를 벗기고 V8 바이트를 돌려준다.

    (V8 바이트 또는 None, 상태). 상태: "inline_snappy", "plain", "blob_ref"(값이 blob 파일에 있음).
    raw 는 IDB 값 앞의 판 varint 를 이미 뗀 `ff 11 ..` 또는 `ff 15 ..` 로 시작하는 바이트이거나 blob 파일 내용이다.
    """
    if raw[:2] == b"\xff\x11":
        mode = raw[2:3]
        if mode == b"\x02":
            return snappy_decompress(raw[3:]), "inline_snappy"
        if mode == b"\x01":
            return None, "blob_ref"
        raise V8Unsupported(f"알 수 없는 래퍼 종류 {mode!r}")
    return raw, "plain"


def strip_blink_header(b: bytes) -> bytes:
    """`ff <Blink 판>` + 선택적 `fe`+12바이트 를 떼고 V8 `ff <판>` 로 시작하는 바이트를 돌려준다."""
    if b[:1] != b"\xff":
        raise V8Unsupported("Blink 판 머리 없음")
    i = 1
    _, i = varint(b, i)
    if b[i:i + 1] == b"\xfe":
        i += 13
    return b[i:]
