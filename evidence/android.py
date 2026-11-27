"""Android 증거 어댑터(docs/UI_v2_설계.md 3장 U2, 4장).

가상 경로 규칙: 파일 시스템 루트 기준 '/' 구분 상대 경로이다.
- 전체 추출본: data/data/<패키지>/…, data/user/<n>/<패키지>/…, data/system/…, data/app/…
- 앱 폴더 추출본(맨 위가 패키지 폴더): 가상 경로 data/data/<패키지>/… 로 보이게 한다.
- 기존 L1 수집본: 폴더 그대로(예: package_com.anthropic.claude.txt).

어댑터
- ArchiveImage    (image, archive)       tar, tar.gz/.tgz, zip
- ExtractedFolder (folder, extracted)    압축을 푼 폴더
- AdbLive         (live, adb)            adb(루트가 있을 때만 앱 폴더 보기)
- RcreconCollection (collection, rcrecon) 기존 L1, L2 수집본 폴더

모두 읽기 전용이다. 원본을 쓰거나 바꾸지 않는다.
"""
from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import threading
import time
import zipfile
from typing import BinaryIO

from evidence.base import (CommandResult, EvidenceFS, FileInfo, Profile, norm,
                           register_adapter, utcnow)

APP_ROOT = "data/data"
_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_FULL_MARKS = ("data/data", "data/user", "data/system", "data/app")
_APP_DIRS = {"databases", "shared_prefs", "files", "cache", "app_webview", "no_backup", "code_cache"}
_MEM_LIMIT = 64 << 20      # 이보다 작은 보관 파일 멤버는 메모리로 읽어 돌려준다


# ---------------------------------------------------------------- 공용
def _iso(ts) -> str:
    if ts is None:
        return ""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(float(ts))) + ".000Z"
    except (OverflowError, OSError, ValueError):
        return ""


def _size_text(n: int | None) -> str:
    if n is None:
        return ""
    v = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or u == "TB":
            return f"{int(v)} {u}" if u == "B" else f"{v:.1f} {u}"
        v /= 1024
    return ""


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    """적재용: 파일 전체의 SHA-256(대문자 16진). 원본은 읽기만 한다."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest().upper()


def _clean(name: str) -> str:
    n = (name or "").replace("\\", "/")
    while n.startswith("./") or n.startswith("/"):
        n = n[2:] if n.startswith("./") else n[1:]
    n = n.strip("/")
    while "//" in n:
        n = n.replace("//", "/")
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return ""
    return "/".join(parts)


def detect_layout(top_names: set, all_paths=None) -> tuple[str, list]:
    """최상위 이름 집합으로 추출본 종류를 가른다.

    돌려주는 값: ("full", []) | ("app", [패키지 폴더…]) | ("unknown", []).
    """
    paths = all_paths or ()
    if "data" in top_names:
        if all_paths is None:
            return "full", []
        for p in paths:
            if any(p == m or p.startswith(m + "/") for m in _FULL_MARKS):
                return "full", []
    pk = sorted(n for n in top_names if _PKG_RE.match(n))
    if pk:
        return "app", pk
    return "unknown", []


def user_profiles(has_dir, layout: str) -> list[Profile]:
    """전체 추출본은 data/user/<n>(없으면 data/data 를 user 0), 그 밖에는 user 0 하나."""
    def mk(n: str, root: str) -> Profile:
        return Profile(n, root, {"APPDATA_ROOT": root, "ANDROID_DATA": "data"})
    if layout == "full":
        users = []
        for n in sorted(_user_names(has_dir), key=int):
            users.append(n)
        out = []
        for n in users:
            root = APP_ROOT if (n == "0" and has_dir(APP_ROOT)) else f"data/user/{n}"
            out.append(mk(n, root))
        if not out:
            out.append(mk("0", APP_ROOT))
        elif not any(p.name == "0" for p in out) and has_dir(APP_ROOT):
            out.insert(0, mk("0", APP_ROOT))
        return out
    return [mk("0", APP_ROOT)]


def _user_names(has_dir):
    # has_dir 는 callable 이며 .listing(path) 로 하위 이름을 얻는다
    names = has_dir.listing("data/user") if hasattr(has_dir, "listing") else []
    return [n for n in names if n.isdigit()]


class _Probe:
    """user_profiles 에 넘기는 작은 어댑터: 폴더 존재 확인과 하위 이름 열거."""

    def __init__(self, fs: EvidenceFS):
        self.fs = fs

    def __call__(self, path: str) -> bool:
        return self.fs._isdir(path) or self._exists(path)

    def _exists(self, path):
        return self.fs.stat(path) is not None

    def listing(self, path: str):
        try:
            return [i.path.rsplit("/", 1)[-1] for i in self.fs.list(path)]
        except (OSError, ValueError, NotImplementedError):
            return []


class _Wrapped:
    """닫을 때 부수 자원도 닫는 읽기 객체 덮개."""

    def __init__(self, f, *closers):
        self._f, self._c = f, closers

    def __getattr__(self, k):
        return getattr(self._f, k)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def close(self):
        try:
            self._f.close()
        finally:
            for c in self._c:
                try:
                    c.close()
                except Exception:
                    pass


class _IndexFS(EvidenceFS):
    """가상 경로 색인을 가진 FS(보관 파일, 수집본 합성). 하위 클래스가 _open_node 를 구현한다."""

    def _init_index(self):
        self._nodes: dict[str, FileInfo] = {}
        self._kids: dict[str, dict[str, FileInfo]] = {"": {}}

    def _add(self, fi: FileInfo):
        p = fi.path
        self._nodes[p] = fi
        # 조상 폴더 추론
        child = fi
        while True:
            parent = child.path.rsplit("/", 1)[0] if "/" in child.path else ""
            self._kids.setdefault(parent, {})[child.path.rsplit("/", 1)[-1]] = child
            if not parent:
                break
            if parent not in self._nodes:
                anc = FileInfo(parent, True, None, "", "", "", child.meta_src)
                self._nodes[parent] = anc
                self._kids.setdefault(parent, {})
                child = anc
            else:
                break
        if fi.is_dir:
            self._kids.setdefault(p, {})

    def _list(self, path: str) -> list[FileInfo]:
        if path and not (self._nodes.get(path) and self._nodes[path].is_dir):
            raise FileNotFoundError(path)
        return sorted(self._kids.get(path, {}).values(), key=lambda i: i.path)

    def _stat(self, path: str) -> FileInfo | None:
        if path == "":
            return FileInfo("", True, None, "", "", "", self.kind)
        return self._nodes.get(path)


# ---------------------------------------------------------------- 보관 파일
@register_adapter("A", "image", "archive")
class ArchiveImage(_IndexFS):
    """tar, tar.gz/.tgz, zip 보관 파일. 열 때 멤버 목록으로 색인을 만든다."""

    def __init__(self, source: str, label: str = "", **options):
        super().__init__(source, label)
        self._init_index()
        self._lock = threading.RLock()
        self._tf = None
        self._zf = None
        self._member: dict = {}
        self._sha = ""
        if not os.path.isfile(source):
            raise ValueError(f"파일을 찾을 수 없습니다: {source}")
        self.size = os.path.getsize(source)
        try:
            if zipfile.is_zipfile(source):
                self.fmt = "zip"
                self._zf = zipfile.ZipFile(source)
                entries = [(_clean(i.filename), i.is_dir(), i.file_size,
                            _iso(_zip_ts(i.date_time)), i) for i in self._zf.infolist()]
                self.meta_src = "zip"
            else:
                self._tf = tarfile.open(source, "r:*")
                self.fmt = "tar.gz" if _is_gz(source) else "tar"
                entries = []
                for m in self._tf.getmembers():
                    if m.isdir():
                        entries.append((_clean(m.name), True, None, _iso(m.mtime), m))
                    elif m.isfile() or m.issym() or m.islnk():
                        entries.append((_clean(m.name), False, m.size if m.isfile() else 0, _iso(m.mtime), m))
                self.meta_src = "tar"
        except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError) as e:
            raise ValueError(f"Android 추출본 압축 파일(tar, tar.gz, zip)로 열 수 없습니다: {source} ({e})")
        try:
            self._build(entries)
        except ValueError:
            self.close()
            raise

    def _build(self, entries):
        tops = {e[0].split("/", 1)[0] for e in entries if e[0]}
        paths = [e[0] for e in entries if e[0]]
        self.layout, pkgs = detect_layout(tops, paths)
        if self.layout == "unknown":
            raise ValueError("Android 추출본으로 보이지 않습니다. data/data·data/system이 있는 전체 추출본이거나 "
                             "맨 위가 패키지 폴더(예: com.anthropic.claude)인 앱 폴더 추출본이어야 합니다")
        self.packages = pkgs
        self.ignored = 0
        prefix = APP_ROOT + "/" if self.layout == "app" else ""
        for name, is_dir, size, mt, m in entries:
            if not name:
                continue
            top = name.split("/", 1)[0]
            if self.layout == "app" and top not in pkgs:
                self.ignored += 1
                continue
            if self.layout == "app" and not is_dir and "/" not in name:
                self.ignored += 1       # 패키지 이름 모양의 최상위 파일
                continue
            v = prefix + name
            self._member[v] = m
            self._add(FileInfo(v, is_dir, None if is_dir else size, mt, "", "", self.meta_src))
        if self.layout == "app":
            for n in ("data", APP_ROOT):
                self._nodes.setdefault(n, FileInfo(n, True, None, "", "", "", self.meta_src))
        self._members_total = len(entries)

    def _open(self, path: str) -> BinaryIO:
        st = self._nodes.get(path)
        if st is None:
            raise FileNotFoundError(path)
        if st.is_dir:
            raise IsADirectoryError(path)
        m = self._member.get(path)
        if m is None:
            raise FileNotFoundError(path)
        with self._lock:
            if self._zf is not None:
                if (st.size or 0) <= _MEM_LIMIT:
                    return io.BytesIO(self._zf.read(m))
                return self._zf.open(m)
            if not m.isfile():
                raise OSError(f"일반 파일이 아니다(링크): {path}")
            if m.size <= _MEM_LIMIT:
                f = self._tf.extractfile(m)
                return io.BytesIO(f.read())
        tf = tarfile.open(self.source, "r:*")        # 큰 멤버는 전용 핸들로 연다
        return _Wrapped(tf.extractfile(tf.getmember(m.name)), tf)

    def profiles(self) -> list[Profile]:
        return user_profiles(_Probe(self), self.layout)

    def sha256_source(self) -> str:
        """보관 파일 전체의 SHA-256(적재용). 한 번 계산하면 기억한다."""
        if not self._sha:
            self._sha = sha256_file(self.source)
        return self._sha

    def describe(self, compute_hash: bool = False) -> dict:
        if compute_hash:
            self.sha256_source()
        d = {"platform": "A", "kind": "image", "adapter": "archive", "source": self.source, "label": self.label,
             "size": self.size, "size_text": _size_text(self.size), "sha256": self._sha,
             "format": self.fmt, "layout": self.layout, "packages": list(self.packages),
             "members": self._members_total, "meta_src": self.meta_src,
             "note": "앱 폴더 추출본: 가상 경로 data/data/<패키지>/…" if self.layout == "app"
                     else "전체 파일 시스템 추출본"}
        if self.ignored:
            d["ignored_members"] = self.ignored
        return d

    def close(self):
        for o in (self._tf, self._zf):
            try:
                if o is not None:
                    o.close()
            except Exception:
                pass
        self._tf = self._zf = None


def _zip_ts(dt):
    try:
        import calendar
        return calendar.timegm(tuple(dt) + (0, 0, 0))
    except Exception:
        return None


def _is_gz(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"\x1f\x8b"
    except OSError:
        return False


# ---------------------------------------------------------------- 압축을 푼 폴더
class _DirTree(EvidenceFS):
    """디스크 폴더를 가상 경로로 보여 준다. layout: full, flat(그대로), app(패키지 폴더 → data/data/<패키지>)."""

    def _setup(self, root: str, layout: str | None = None):
        self.root = os.path.abspath(root)
        self._real_root = os.path.realpath(self.root)
        if not os.path.isdir(self.root):
            raise ValueError(f"폴더를 찾을 수 없습니다: {root}")
        self.ignored = 0
        self.packages: list = []
        self._pkg_root: dict = {}
        if layout:
            self.layout = layout
            return
        try:
            names = sorted(os.listdir(self.root))
        except OSError as e:
            raise ValueError(f"폴더를 읽을 수 없습니다: {root} ({e})")
        dirs = {n for n in names if os.path.isdir(os.path.join(self.root, n))}
        full = False
        if "data" in dirs:
            full = any(os.path.isdir(os.path.join(self.root, *m.split("/"))) for m in _FULL_MARKS)
        if full:
            self.layout = "full"
            return
        pk = sorted(n for n in dirs if _PKG_RE.match(n))
        if pk:
            self.layout = "app"
            self.packages = pk
            self._pkg_root = {n: os.path.join(self.root, n) for n in pk}
            self.ignored = len(names) - len(pk)
            return
        base = os.path.basename(self.root.rstrip("\\/"))
        if _PKG_RE.match(base) and (dirs & _APP_DIRS):       # 패키지 폴더 하나를 직접 지정한 경우
            self.layout = "app"
            self.packages = [base]
            self._pkg_root = {base: self.root}
            return
        raise ValueError("Android 추출본 폴더로 보이지 않습니다. data/data·data/system이 있는 전체 추출본이거나 "
                         "맨 위가 패키지 폴더(예: com.anthropic.claude)인 앱 폴더 추출본이어야 합니다")

    # 가상 경로 → 디스크 경로(None 이면 가상 폴더이거나 없음)
    def _real(self, vpath: str):
        if self.layout != "app":
            return os.path.join(self.root, *vpath.split("/")) if vpath else self.root
        if vpath in ("", "data", APP_ROOT):
            return None
        if not vpath.startswith(APP_ROOT + "/"):
            raise FileNotFoundError(vpath)
        rest = vpath[len(APP_ROOT) + 1:].split("/")
        base = self._pkg_root.get(rest[0])
        if base is None:
            raise FileNotFoundError(vpath)
        return os.path.join(base, *rest[1:]) if rest[1:] else base

    def _safe(self, real: str) -> bool:
        rp = os.path.realpath(real)
        roots = [self._real_root] + [os.path.realpath(p) for p in self._pkg_root.values()]
        return any(rp == r or rp.startswith(r + os.sep) for r in roots)

    def _info(self, vpath: str, real: str, st=None) -> FileInfo | None:
        try:
            st = st or os.stat(real)
        except OSError:
            return None
        import stat as _st
        isd = _st.S_ISDIR(st.st_mode)
        return FileInfo(vpath, isd, None if isd else st.st_size, _iso(st.st_mtime), "", "", "dir")

    def _virt(self, vpath: str) -> FileInfo | None:
        if self.layout == "app" and vpath in ("", "data", APP_ROOT):
            return FileInfo(vpath, True, None, "", "", "", "dir")
        return None

    def _stat(self, path: str) -> FileInfo | None:
        v = self._virt(path)
        if v:
            return v
        try:
            real = self._real(path)
        except FileNotFoundError:
            return None
        if real is None or not self._safe(real):
            return None
        return self._info(path, real)

    def _list(self, path: str) -> list[FileInfo]:
        if self.layout == "app" and path in ("", "data", APP_ROOT):
            if path == "":
                return [FileInfo("data", True, None, "", "", "", "dir")]
            if path == "data":
                return [FileInfo(APP_ROOT, True, None, "", "", "", "dir")]
            return [FileInfo(f"{APP_ROOT}/{n}", True, None, "", "", "", "dir") for n in self.packages]
        real = self._real(path)
        if real is None or not os.path.isdir(real) or not self._safe(real):
            raise FileNotFoundError(path)
        out = []
        with os.scandir(real) as it:
            for e in sorted(it, key=lambda x: x.name):
                vp = f"{path}/{e.name}" if path else e.name
                if not self._safe(e.path):
                    continue
                try:
                    fi = self._info(vp, e.path, e.stat())
                except OSError:
                    fi = None
                if fi:
                    out.append(fi)
        return out

    def _open(self, path: str) -> BinaryIO:
        real = self._real(path)
        if real is None or not self._safe(real) or not os.path.isfile(real):
            raise FileNotFoundError(path)
        return open(real, "rb")

    def profiles(self) -> list[Profile]:
        return user_profiles(_Probe(self), self.layout)


@register_adapter("A", "folder", "extracted")
class ExtractedFolder(_DirTree):
    """압축을 푼 폴더: 전체 추출본(data/…) 또는 앱 폴더 추출본(맨 위가 패키지 폴더)."""

    def __init__(self, source: str, label: str = "", **options):
        super().__init__(source, label)
        self._setup(source)

    def describe(self) -> dict:
        return {"platform": "A", "kind": "folder", "adapter": "extracted", "source": self.source,
                "label": self.label, "size": None, "size_text": "", "sha256": "", "layout": self.layout,
                "packages": list(self.packages),
                "note": "앱 폴더 추출본: 가상 경로 data/data/<패키지>/…" if self.layout == "app"
                        else "전체 파일 시스템 추출본"}


# ---------------------------------------------------------------- adb 라이브
def find_adb(adb_path: str | None = None) -> str | None:
    """adb 실행 파일 경로: 지정 값, PATH, %LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe 순."""
    if adb_path:
        return adb_path if os.path.isfile(adb_path) else shutil.which(adb_path)
    w = shutil.which("adb")
    if w:
        return w
    la = os.environ.get("LOCALAPPDATA")
    if la:
        p = os.path.join(la, "Android", "Sdk", "platform-tools", "adb.exe")
        if os.path.isfile(p):
            return p
    return None


class DeviceList(list):
    """연결된 기기 목록. message 에 안내 문구를 담는다."""
    message: str = ""


def parse_devices(text: str) -> list[dict]:
    """`adb devices -l` 출력 해석."""
    out = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("List of devices") or ln.startswith("*"):
            continue
        parts = ln.split()
        if len(parts) < 2:
            continue
        d = {"serial": parts[0], "state": parts[1]}
        for kv in parts[2:]:
            if ":" in kv:
                k, v = kv.split(":", 1)
                d[k] = v
        out.append(d)
    return out


def list_devices(adb_path: str | None = None, runner=None, timeout: int = 20) -> DeviceList:
    """연결된 기기 목록. adb 가 없으면 빈 목록과 안내(message). runner(argv)->(returncode, stdout_text) 로 대체 가능."""
    res = DeviceList()
    exe = find_adb(adb_path)
    if runner is None:
        if not exe:
            res.message = ("adb를 찾을 수 없습니다. Android SDK platform-tools를 PATH에 넣거나 "
                           "%LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe 위치에 설치하세요.")
            return res

        def runner(argv):
            r = subprocess.run([exe] + argv, capture_output=True, timeout=timeout)
            return r.returncode, r.stdout.decode("utf-8", "replace")
    try:
        rc, txt = runner(["devices", "-l"])
    except (OSError, subprocess.SubprocessError) as e:
        res.message = f"adb 실행 실패: {e}"
        return res
    if rc != 0:
        res.message = "adb devices 가 실패했다(종료 코드 %s)." % rc
        return res
    res.extend(parse_devices(txt))
    if not res:
        res.message = "연결된 기기가 없습니다. USB 디버깅을 켜고 기기에서 연결을 허용하세요."
    elif all(d["state"] != "device" for d in res):
        res.message = "기기가 연결됐지만 사용할 수 없는 상태입니다(unauthorized/offline). 기기에서 USB 디버깅 허용을 확인하세요."
    return res


def shquote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


_LS_RE = re.compile(
    r"^([-dlcbps])[rwxsStT-]{9}[.+@]?\s+(?:\d+\s+)?(\S+)\s+(\S+)\s+(?:(\d+)\s+)?"
    r"(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})(?::\d{2})?\s+(.+?)\s*$")


def parse_ls(text: str, base: str) -> list[FileInfo]:
    """`ls -la` 출력(toybox 형식) 해석. 시각은 기기 지역 시각이라 UTC 로 바꿀 수 없어 비워 둔다."""
    out = []
    for ln in text.splitlines():
        m = _LS_RE.match(ln.rstrip("\r"))
        if not m:
            continue
        kind, _, _, size, _, _, name = m.groups()
        if " -> " in name:
            name = name.split(" -> ", 1)[0]
        if name in (".", ".."):
            continue
        p = f"{base}/{name}" if base else name
        isd = kind == "d"
        out.append(FileInfo(p, isd, None if isd else (int(size) if size else None), "", "", "", "adb"))
    return out


_PUBLIC = ("sdcard", "storage")


@register_adapter("A", "live", "adb")
class AdbLive(EvidenceFS):
    """adb 로 연결한 기기. 루트(su)가 있을 때만 앱 폴더를 볼 수 있다."""
    supports_commands = True

    def __init__(self, serial: str, label: str = "", adb_path: str | None = None, **options):
        super().__init__(serial, label or serial)
        self.serial = serial
        self.adb = find_adb(adb_path)
        if not self.adb:
            raise ValueError("adb를 찾을 수 없습니다. PATH 또는 %LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe를 확인하세요.")
        self._root: bool | None = None

    # ---- 명령 실행
    def run(self, argv: list, timeout: int = 120) -> CommandResult:
        """`adb -s <serial> <argv…>` 실행. 실행 사실은 self.note 로 남긴다."""
        full = [self.adb, "-s", self.serial] + [str(a) for a in argv]
        t0 = utcnow()
        try:
            r = subprocess.run(full, capture_output=True, timeout=timeout)
            res = CommandResult(list(argv), r.returncode, r.stdout, r.stderr, t0, utcnow())
        except subprocess.TimeoutExpired as e:
            res = CommandResult(list(argv), -1, e.stdout or b"", (e.stderr or b"") + b"timeout", t0, utcnow())
        except OSError as e:
            res = CommandResult(list(argv), -1, b"", str(e).encode("utf-8", "replace"), t0, utcnow())
        self.note("adb", argv=["adb", "-s", self.serial] + [str(a) for a in argv], returncode=res.returncode,
                  stdout_bytes=len(res.stdout), started_utc=t0, ended_utc=res.ended_utc)
        return res

    def is_root(self) -> bool:
        """`su -c id` 가 uid=0 이면 루트. 한 번만 확인한다."""
        if self._root is None:
            try:
                r = self.run(["exec-out", "su", "-c", "id"], timeout=30)
                self._root = r.returncode == 0 and b"uid=0" in r.stdout
            except Exception:
                self._root = False
        return self._root

    def _su_ls(self, path: str, flags: str = "-la") -> str | None:
        cmd = f"ls {flags} {shquote('/' + path)}"
        r = self.run(["exec-out", "su", "-c", shquote(cmd)])
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None

    def _pub_ls(self, path: str, flags: str = "-la") -> str | None:
        r = self.run(["exec-out", "ls", flags, shquote("/" + path)])
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None

    def _is_public(self, path: str) -> bool:
        return path.split("/", 1)[0] in _PUBLIC

    def _list(self, path: str) -> list[FileInfo]:
        if self.is_root():
            txt = self._su_ls(path)
        elif path == "":
            return [FileInfo("sdcard", True, None, "", "", "", "adb")]
        elif self._is_public(path):
            txt = self._pub_ls(path)
        else:
            return []
        if txt is None:
            raise FileNotFoundError(path)
        return parse_ls(txt, path)

    def _stat(self, path: str) -> FileInfo | None:
        if path == "":
            return FileInfo("", True, None, "", "", "", "adb")
        if self.is_root():
            txt = self._su_ls(path, "-lad")
        elif self._is_public(path):
            txt = self._pub_ls(path, "-lad")
        else:
            return None
        if not txt:
            return None
        for ln in txt.splitlines():
            m = _LS_RE.match(ln.rstrip("\r"))
            if m:
                kind, size = m.group(1), m.group(4)
                isd = kind == "d"
                return FileInfo(path, isd, None if isd else (int(size) if size else None), "", "", "", "adb")
        return None

    def _open(self, path: str) -> BinaryIO:
        if self.is_root():
            r = self.run(["exec-out", "su", "-c", shquote("cat " + shquote("/" + path))])
        elif self._is_public(path):
            r = self.run(["exec-out", "cat", shquote("/" + path)])
        else:
            raise PermissionError(f"루트 권한이 없어 읽을 수 없습니다: {path}")
        if r.returncode != 0:
            raise FileNotFoundError(path)
        return io.BytesIO(r.stdout)

    def profiles(self) -> list[Profile]:
        users = ["0"]
        if self.is_root():
            txt = self._su_ls("data/user", "-1")
            if txt:
                found = [x.strip() for x in txt.splitlines() if x.strip().isdigit()]
                if found:
                    users = sorted(found, key=int)
        return [Profile(n, APP_ROOT if n == "0" else f"data/user/{n}",
                        {"APPDATA_ROOT": APP_ROOT if n == "0" else f"data/user/{n}", "ANDROID_DATA": "data"})
                for n in users]

    def describe(self) -> dict:
        root = self.is_root() if self._root is not None else None
        return {"platform": "A", "kind": "live", "adapter": "adb", "source": self.serial, "label": self.label,
                "size": None, "size_text": "", "sha256": "", "adb": self.adb, "serial": self.serial,
                "root": root,
                "note": ("루트 권한 확인됨: 앱 폴더를 읽을 수 있습니다" if root else
                         "루트 권한 없음: L1(dumpsys)과 공용 영역만 볼 수 있습니다" if root is False else
                         "루트 여부는 처음 파일을 볼 때 확인한다(su -c id)")}


# ---------------------------------------------------------------- 기존 수집본
@register_adapter("A", "collection", "rcrecon")
class RcreconCollection(_IndexFS):
    """기존 rcrecon 수집본 폴더 하나: L1(context.json, package_*.txt …), L2(manifest.csv + *.tar).

    L1 은 폴더 파일 그대로 보이고, L2 는 안의 tar 를 ArchiveImage 로 감싸 data/data/<패키지>/… 로 보인다.
    L2 는 폴더 대신 tar 파일 하나도 받는다(manifest.csv 가 없으므로 해시 대조는 하지 않는다).
    """

    def __init__(self, source: str, label: str = "", **options):
        super().__init__(source, label)
        self._init_index()
        self.root = os.path.abspath(source)
        self.single_tar = ""
        if os.path.isfile(self.root):
            if not self.root.lower().endswith((".tar", ".tar.gz", ".tgz")):
                raise ValueError(f"L2 tar 파일(.tar, .tar.gz, .tgz)이나 수집본 폴더여야 합니다: {source}")
            self.single_tar = os.path.basename(self.root)
            self.root = os.path.dirname(self.root)
            names = [self.single_tar]
        elif not os.path.isdir(self.root):
            raise ValueError(f"폴더를 찾을 수 없습니다: {source}")
        else:
            names = sorted(os.listdir(self.root))
        low = {n.lower() for n in names}
        tars = [n for n in names if n.lower().endswith((".tar", ".tar.gz", ".tgz")) and
                os.path.isfile(os.path.join(self.root, n))]
        self.archives: list[ArchiveImage] = []
        self._owner: dict = {}
        self._dir: _DirTree | None = None
        if self.single_tar or ("manifest.csv" in low and tars and "context.json" not in low):
            self.sub_kind = "l2"
            for n in tars:
                a = ArchiveImage(os.path.join(self.root, n))
                self.archives.append(a)
                for p, fi in a._nodes.items():
                    self._add(fi)
                    if not fi.is_dir:
                        self._owner[p] = a
        elif "context.json" in low or "packages_all.txt" in low or any(
                n.startswith("package_") and n.endswith(".txt") for n in low):
            self.sub_kind = "l1"
        else:
            raise ValueError("rcrecon 수집본 폴더로 보이지 않는다(L1: context.json·package_*.txt, "
                             "L2: manifest.csv + *.tar)")
        if self.sub_kind != "l2":
            self._dir = _DirTree.__new__(_DirTree)
            EvidenceFS.__init__(self._dir, source)
            self._dir._setup(self.root, "flat")

    def _list(self, path: str):
        return self._dir._list(path) if self._dir else super()._list(path)

    def _stat(self, path: str):
        return self._dir._stat(path) if self._dir else super()._stat(path)

    def _open(self, path: str) -> BinaryIO:
        if self._dir:
            return self._dir._open(path)
        a = self._owner.get(path)
        if a is None:
            raise FileNotFoundError(path)
        return a._open(path)

    def profiles(self) -> list[Profile]:
        return [Profile("0", APP_ROOT, {"APPDATA_ROOT": APP_ROOT, "ANDROID_DATA": "data"})]

    def manifest(self) -> list[dict]:
        """폴더의 manifest.csv 행(없으면 빈 목록)."""
        p = os.path.join(self.root, "manifest.csv")
        if self.single_tar or not os.path.isfile(p):
            return []
        with open(p, encoding="utf-8-sig", newline="") as f:
            return list(csv.DictReader(f))

    def sha256_source(self) -> str:
        """적재용: manifest.csv 의 SHA-256(없으면 빈 문자열)."""
        p = os.path.join(self.root, "manifest.csv")
        return sha256_file(p) if not self.single_tar and os.path.isfile(p) else ""

    def describe(self) -> dict:
        size = None
        try:
            size = (os.path.getsize(os.path.join(self.root, self.single_tar)) if self.single_tar else
                    sum(os.path.getsize(os.path.join(self.root, n)) for n in os.listdir(self.root)
                        if os.path.isfile(os.path.join(self.root, n))))
        except OSError:
            pass
        pk = sorted({a.packages[0] for a in self.archives if a.packages}) if self.archives else []
        return {"platform": "A", "kind": "collection", "adapter": "rcrecon", "source": self.source,
                "label": self.label, "size": size, "size_text": _size_text(size), "sha256": "",
                "sub_kind": self.sub_kind, "manifest_sha256": self.sha256_source(),
                "archives": [os.path.basename(a.source) for a in self.archives], "packages": pk,
                "note": {"l1": "L1 수집본(명령 출력 파일)",
                         "l2": "L2 tar 파일 하나(manifest 없음)" if self.single_tar
                         else "L2 수집본(앱 폴더 tar)"}[self.sub_kind]}

    def close(self):
        for a in self.archives:
            a.close()
