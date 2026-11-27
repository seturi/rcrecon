"""LevelDB 읽기 공통 모듈(표준 라이브러리만). Codex·Claude 웹 저장소 파서가 함께 쓴다.

- *.log: 32 KiB 블록, 7바이트 헤더(crc, 길이, 종류 1~4)의 레코드 조각을 이어 붙여 WriteBatch 로 푼다(무압축).
- *.ldb(.sst): 푸터(48 B)→인덱스 블록→데이터 블록. 블록 압축 종류 1 이면 snappy 이며 해제를 직접 구현했다.
- 같은 키는 순서 번호(seq)가 큰 쪽이 이긴다(호출자가 정한다). 삭제 표지(종류 0)는 값이 None 이다. CRC 는 검사하지 않는다.
"""
from __future__ import annotations

import struct
from typing import Iterator

LDB_MAGIC = 0xDB4775248B80FB57


def varint(b: bytes, i: int) -> tuple[int, int]:
    """(값, 다음 위치). 끝을 넘으면 ValueError."""
    shift = val = 0
    while True:
        if i >= len(b):
            raise ValueError("varint 가 끝을 넘음")
        c = b[i]
        i += 1
        val |= (c & 0x7F) << shift
        if not c & 0x80:
            return val, i
        shift += 7
        if shift > 63:
            raise ValueError("varint 가 너무 김")


def snappy_decompress(src: bytes) -> bytes:
    """Snappy 원시 형식 해제(프레이밍 없음). 형식이 틀리면 ValueError."""
    n, i = varint(src, 0)
    out = bytearray()
    while i < len(src):
        tag = src[i]
        i += 1
        kind = tag & 3
        if kind == 0:
            ln = tag >> 2
            if ln >= 60:
                extra = ln - 59
                if i + extra > len(src):
                    raise ValueError("snappy 리터럴 길이 잘림")
                ln = int.from_bytes(src[i:i + extra], "little")
                i += extra
            ln += 1
            if i + ln > len(src):
                raise ValueError("snappy 리터럴 잘림")
            out += src[i:i + ln]
            i += ln
            continue
        if kind == 1:
            ln = 4 + ((tag >> 2) & 7)
            if i >= len(src):
                raise ValueError("snappy 복사 잘림")
            off = ((tag >> 5) << 8) | src[i]
            i += 1
        elif kind == 2:
            ln = 1 + (tag >> 2)
            if i + 2 > len(src):
                raise ValueError("snappy 복사 잘림")
            off = int.from_bytes(src[i:i + 2], "little")
            i += 2
        else:
            ln = 1 + (tag >> 2)
            if i + 4 > len(src):
                raise ValueError("snappy 복사 잘림")
            off = int.from_bytes(src[i:i + 4], "little")
            i += 4
        if off == 0 or off > len(out):
            raise ValueError("snappy 복사 오프셋 오류")
        for _ in range(ln):        # 겹치는 복사는 한 바이트씩
            out.append(out[-off])
    if len(out) != n:
        raise ValueError(f"snappy 길이 불일치 {len(out)} != {n}")
    return bytes(out)


def read_log(data: bytes) -> Iterator[tuple[bytes, bytes | None, int]]:
    """LevelDB .log → (user_key, value 또는 None(삭제), seq). 잘린 꼬리는 무시한다."""
    pos, frag = 0, bytearray()
    blocks = []
    while pos + 7 <= len(data):
        blk_left = 32768 - (pos % 32768)
        if blk_left < 7:
            pos += blk_left
            continue
        ln = int.from_bytes(data[pos + 4:pos + 6], "little")
        typ = data[pos + 6]
        body = data[pos + 7:pos + 7 + ln]
        if len(body) < ln or ln > blk_left - 7 or typ > 4:
            break
        pos += 7 + ln
        if typ == 0 and ln == 0:
            continue
        if typ == 1:
            blocks.append(bytes(body))
        elif typ == 2:
            frag = bytearray(body)
        elif typ == 3:
            frag += body
        elif typ == 4:
            frag += body
            blocks.append(bytes(frag))
            frag = bytearray()
    for rec in blocks:
        yield from _write_batch(rec)


def _write_batch(b: bytes):
    if len(b) < 12:
        return
    seq = int.from_bytes(b[:8], "little")
    count = int.from_bytes(b[8:12], "little")
    i = 12
    for k in range(count):
        try:
            t = b[i]
            i += 1
            kl, i = varint(b, i)
            key = b[i:i + kl]
            i += kl
            if t == 1:
                vl, i = varint(b, i)
                yield key, b[i:i + vl], seq + k
                i += vl
            elif t == 0:
                yield key, None, seq + k
            else:
                return
        except (ValueError, IndexError):
            return


def _block_entries(blk: bytes) -> Iterator[tuple[bytes, bytes]]:
    if len(blk) < 4:
        return
    nrest = int.from_bytes(blk[-4:], "little")
    end = len(blk) - 4 - 4 * nrest
    if end < 0:
        return
    i, key = 0, b""
    while i < end:
        sh, i = varint(blk, i)
        ns, i = varint(blk, i)
        vl, i = varint(blk, i)
        key = key[:sh] + blk[i:i + ns]
        i += ns
        yield key, blk[i:i + vl]
        i += vl


def _read_block(data: bytes, off: int, size: int) -> bytes:
    raw = data[off:off + size]
    ctype = data[off + size] if off + size < len(data) else 0
    if len(raw) < size:
        raise ValueError("블록이 파일 끝을 넘음")
    if ctype == 0:
        return raw
    if ctype == 1:
        return snappy_decompress(raw)
    raise ValueError(f"알 수 없는 블록 압축 종류 {ctype}")


def read_table(data: bytes) -> Iterator[tuple[bytes, bytes | None, int]]:
    """LevelDB .ldb → (user_key, value 또는 None, seq)."""
    if len(data) < 48 or struct.unpack("<Q", data[-8:])[0] != LDB_MAGIC:
        raise ValueError("SSTable 푸터 매직 불일치")
    foot = data[-48:-8]
    _mo, i = varint(foot, 0)
    _ms, i = varint(foot, i)
    io, i = varint(foot, i)
    isz, i = varint(foot, i)
    index = _read_block(data, io, isz)
    for _k, h in _block_entries(index):
        off, j = varint(h, 0)
        size, _ = varint(h, j)
        for ik, v in _block_entries(_read_block(data, off, size)):
            if len(ik) < 8:
                continue
            tr = int.from_bytes(ik[-8:], "little")
            yield ik[:-8], (v if tr & 0xFF == 1 else None), tr >> 8
