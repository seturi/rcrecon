"""증거 어댑터 공용 인터페이스(docs/UI_v2_설계.md 3장).

증거 형태(이미지, 추출 폴더, 라이브, 기존 수집본)와 상관없이 식별·수집 단계가 같은 방식으로 원본을 읽도록,
모든 어댑터는 읽기 전용 파일 시스템 보기(EvidenceFS)를 제공한다.

경로 규칙
- 어댑터 안의 경로는 항상 '/' 로 구분한 상대 경로이다. Windows 는 볼륨 루트 기준(예: "Users/skku/.claude"),
  Android 는 파일 시스템 루트 기준(예: "data/data/com.anthropic.claude")이다.
- 정의 파일(catalog)의 %USERPROFILE%, %LOCALAPPDATA% 같은 변수는 resolve_vars 가 사용자 프로필별로 바꾼다.

원칙
- 원본을 바꾸지 않는다. 쓰기 메서드는 없다.
- 실행한 외부 명령(PowerShell, adb)은 모두 self.log 에 남긴다(감사 로그로 옮겨진다).
"""
from __future__ import annotations

import fnmatch
import hashlib
import time
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

PLATFORMS = ("W", "A")
KINDS = ("image", "folder", "live", "collection")


@dataclass
class FileInfo:
    path: str                 # 어댑터 기준 상대 경로('/' 구분)
    is_dir: bool
    size: int | None = None
    mtime_utc: str = ""       # "YYYY-MM-DDTHH:MM:SS.fffZ", 모르면 ""
    ctime_utc: str = ""
    atime_utc: str = ""
    meta_src: str = ""        # handle, dir, tar, zip, adb 등 메타데이터의 출처


@dataclass
class CommandResult:
    argv: list
    returncode: int
    stdout: bytes
    stderr: bytes
    started_utc: str
    ended_utc: str


@dataclass
class Profile:
    """Windows 사용자 프로필 또는 Android 사용자(user 0 등)."""
    name: str                 # skku, 0
    root: str                 # Windows: "Users/skku", Android: "data/user/0" 또는 "data/data"
    vars: dict = field(default_factory=dict)   # USERPROFILE, LOCALAPPDATA, APPDATA, TEMP 등(어댑터 경로)


class EvidenceFS:
    """읽기 전용 증거 보기. 하위 클래스가 _list, _stat, _open 을 구현한다."""

    platform: str = ""        # W, A
    kind: str = ""            # image, folder, live, collection
    supports_commands: bool = False   # adb shell, PowerShell 같은 명령 실행 가능 여부(라이브)

    def __init__(self, source: str, label: str = ""):
        self.source = source              # 사용자가 지정한 원래 경로·기기 식별자
        self.label = label or source
        self.log: list[dict] = []         # 실행한 명령과 동작 기록

    # ---- 하위 클래스 구현 ----
    def _list(self, path: str) -> list[FileInfo]:
        raise NotImplementedError

    def _stat(self, path: str) -> FileInfo | None:
        raise NotImplementedError

    def _open(self, path: str) -> BinaryIO:
        raise NotImplementedError

    def profiles(self) -> list[Profile]:
        """사용자 프로필 목록. Windows 는 Users/* 아래 실제 프로필, Android 는 사용자 번호."""
        raise NotImplementedError

    def describe(self) -> dict:
        """화면에 보일 요약(형태, 원본 경로, 크기, 해시 등)."""
        return {"platform": self.platform, "kind": self.kind, "source": self.source, "label": self.label}

    def close(self):
        """마운트 해제 등 정리. 원본을 바꾸지 않는다."""

    def run(self, argv: list, timeout: int = 120) -> CommandResult:
        """어댑터 고유의 원래 명령. adb 는 `adb -s <기기>` 뒤에 붙는 인자, Windows 는 호스트 명령이다."""
        raise NotImplementedError("이 증거 형태는 명령 실행을 지원하지 않습니다")

    def shell(self, argv: list, timeout: int = 120) -> CommandResult:
        """대상 기기 안에서 실행할 명령(예: ["dumpsys", "package", "com.x"]).
        Android 는 `adb shell …` 로, Windows 라이브는 호스트에서 그대로 실행한다(2026-11-14 계약 명시)."""
        if self.platform == "A":
            return self.run(["shell"] + [str(a) for a in argv], timeout=timeout)
        return self.run(argv, timeout=timeout)

    # ---- 공용 ----
    def list(self, path: str = "") -> list[FileInfo]:
        return self._list(norm(path))

    def stat(self, path: str) -> FileInfo | None:
        return self._stat(norm(path))

    def exists(self, path: str) -> bool:
        return self.stat(path) is not None

    def open(self, path: str) -> BinaryIO:
        return self._open(norm(path))

    def read_bytes(self, path: str, limit: int | None = None) -> bytes:
        with self.open(path) as f:
            return f.read() if limit is None else f.read(limit)

    def walk(self, path: str = "", max_depth: int = 64) -> Iterator[FileInfo]:
        """path 아래 모든 항목(깊이 우선). 디렉터리 자신은 내보내지 않는다."""
        stack = [(norm(path), 0)]
        while stack:
            p, d = stack.pop()
            try:
                items = self.list(p)
            except (OSError, NotImplementedError):
                continue
            for it in items:
                yield it
                if it.is_dir and d < max_depth:
                    stack.append((it.path, d + 1))

    def glob(self, pattern: str) -> list[FileInfo]:
        """'*' 는 한 단계, '**' 는 여러 단계. 대소문자를 구분하지 않는다(Windows 경로 규칙)."""
        pat = norm(pattern)
        parts = pat.split("/") if pat else []
        out: list[FileInfo] = []
        self._glob_rec("", parts, out)
        return out

    def _glob_rec(self, base: str, parts: list, out: list):
        if not parts:
            st = self.stat(base) if base else None
            if st:
                out.append(st)
            return
        head, rest = parts[0], parts[1:]
        if head == "**":
            self._glob_rec(base, rest, out)
            for it in self.list(base) if self._isdir(base) else []:
                if it.is_dir:
                    self._glob_rec(it.path, parts, out)
            return
        if not any(ch in head for ch in "*?["):
            nxt = f"{base}/{head}" if base else head
            st = self.stat(nxt)
            if st is None:
                # 대소문자가 다른 같은 이름을 찾는다
                for it in self.list(base) if self._isdir(base) else []:
                    if it.path.rsplit("/", 1)[-1].lower() == head.lower():
                        st = it
                        break
            if st is not None:
                if rest and st.is_dir:
                    self._glob_rec(st.path, rest, out)
                elif not rest:
                    out.append(st)
            return
        for it in self.list(base) if self._isdir(base) else []:
            name = it.path.rsplit("/", 1)[-1]
            if fnmatch.fnmatch(name.lower(), head.lower()):
                if rest:
                    if it.is_dir:
                        self._glob_rec(it.path, rest, out)
                else:
                    out.append(it)

    def _isdir(self, path: str) -> bool:
        if not path:
            return True
        st = self.stat(path)
        return bool(st and st.is_dir)

    def sha256(self, path: str) -> str:
        h = hashlib.sha256()
        with self.open(path) as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest().upper()

    def note(self, action: str, **kw):
        self.log.append({"ts_utc": utcnow(), "action": action, **kw})


def norm(path: str) -> str:
    p = (path or "").replace("\\", "/").strip("/")
    while "//" in p:
        p = p.replace("//", "/")
    if any(seg == ".." for seg in p.split("/")):
        raise ValueError(f"상위 경로(..)는 쓸 수 없습니다: {path}")
    return p


def utcnow() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"


def resolve_vars(pattern: str, profile: Profile) -> str:
    """정의 파일 경로의 %VAR% 를 프로필 경로로 바꾼다. 모르는 변수가 있으면 KeyError."""
    out = pattern
    for k, v in profile.vars.items():
        out = out.replace(f"%{k}%", v).replace(f"%{k.lower()}%", v)
    if "%" in out:
        raise KeyError(f"해석하지 못한 변수: {out}")
    return norm(out)


# 어댑터 등록부: (platform, kind) -> 클래스. 각 어댑터 모듈이 @register_adapter 로 등록한다.
ADAPTERS: dict = {}


def register_adapter(platform: str, kind: str, name: str):
    def deco(cls):
        cls.platform, cls.kind = platform, kind
        ADAPTERS[(platform, kind, name)] = cls
        return cls
    return deco
