"""Windows 증거 어댑터(docs/UI_v2_설계.md 3~4장, 모듈 U1).

어댑터 다섯 개
- VolumeFolder  (folder/volume)    볼륨 루트(Users\\, Program Files\\ 가 있는 폴더 또는 마운트된 드라이브 문자)
- ProfileFolder (folder/profile)   사용자 프로필 폴더 하나
- VhdImage      (image/vhd)        .vhd/.vhdx 를 읽기 전용으로 마운트해 VolumeFolder 로 본다
- LocalLive     (live/local)       이 PC 의 시스템 드라이브(명령 실행 지원)
- RcreconCollection (collection/rcrecon)  collect_win.ps1 수집본 폴더(수집 단계 생략)

공통 규칙
- 파일은 읽기 전용('rb')으로만 연다. 다른 프로세스가 잠근 파일은 OSError 를 그대로 올린다.
- 경로는 '/' 구분 상대 경로이고 대소문자를 구분하지 않고 찾는다(정확한 철자가 없을 때만 목록을 뒤진다).
- 심볼릭 링크·정션은 따라가지 않는다(순환 방지). 디렉터리가 아닌 항목으로 보인다.
- stat 의 시각은 UTC 문자열 "YYYY-MM-DDTHH:MM:SS.fffZ", meta_src 는 "dir".
"""
from __future__ import annotations

import hashlib
import json
import os
import stat as _stat
import subprocess
from datetime import datetime, timezone
from typing import BinaryIO, Callable

from evidence.base import (CommandResult, EvidenceFS, FileInfo, Profile, norm, register_adapter, utcnow)

# 프로필로 보지 않는 Users 아래 폴더(소문자)
_SKIP_PROFILES = {"all users", "default", "default user", "public"}
_IMAGE_EXTS = {".vhd", ".vhdx"}
_EXTERNAL_EXTS = {".e01", ".ex01", ".001", ".raw", ".dd", ".img", ".vmdk", ".aff", ".aff4", ".iso"}
_CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- 도우미
def _ts(t: float) -> str:
    try:
        d = datetime.fromtimestamp(t, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def _long(p: str) -> str:
    """Windows 긴 경로 접두사를 붙인다(260자 제한 회피)."""
    if os.name == "nt" and not p.startswith("\\\\"):
        return "\\\\?\\" + p
    return p


def _is_link(p: str) -> bool:
    try:
        return os.path.islink(p) or os.path.isjunction(p)
    except (OSError, AttributeError):
        return False


def human_size(n) -> str:
    if n is None:
        return ""
    x = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if x < 1024 or u == "TB":
            return f"{int(x)} {u}" if u == "B" else f"{x:.1f} {u}"
        x /= 1024
    return ""


def image_sha256(path: str, progress: Callable[[int, int], None] | None = None, chunk: int = 4 << 20) -> str:
    """이미지 파일 전체의 SHA-256(대문자 16진). progress(done_bytes, total_bytes)를 청크마다 부른다."""
    total = os.path.getsize(path)
    h = hashlib.sha256()
    done = 0
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
            done += len(b)
            if progress:
                progress(done, total)
    return h.hexdigest().upper()


def _win_vars(profile_root: str, system_root_prefix: str = "") -> dict:
    """프로필 하나의 변수. profile_root 는 어댑터 경로("Users/이름" 또는 "")."""
    j = lambda *a: "/".join(x for x in a if x)  # noqa: E731
    local = j(profile_root, "AppData/Local")
    pd, pf, win = "ProgramData", "Program Files", "Windows"
    return {
        "USERPROFILE": profile_root,
        "LOCALAPPDATA": local, "APPDATA": j(profile_root, "AppData/Roaming"),
        "TEMP": j(local, "Temp"), "TMP": j(local, "Temp"),
        "PROGRAMDATA": pd, "ProgramData": pd,
        "SystemDrive": "", "SYSTEMDRIVE": "",
        "PROGRAMFILES": pf, "ProgramFiles": pf,
        "SystemRoot": win, "SYSTEMROOT": win, "WINDIR": win,
    }


# ---------------------------------------------------------------- 폴더 기반 공통 구현
class _DirFS(EvidenceFS):
    """로컬 폴더 하나를 읽기 전용으로 보여 주는 기반 클래스."""
    adapter_name = ""

    def __init__(self, root: str, source: str = "", label: str = ""):
        super().__init__(source or root, label)
        self._root = os.path.abspath(root)

    def _abs(self, rel: str) -> str:
        return _long(os.path.join(self._root, *rel.split("/")) if rel else self._root)

    def _resolve(self, rel: str) -> str | None:
        """철자가 정확하면 그대로, 아니면 대소문자 무시로 찾은 실제 경로. 없으면 None."""
        p = self._abs(rel)
        if os.path.lexists(p):
            return p
        cur = self._root
        for seg in rel.split("/"):
            nxt = os.path.join(cur, seg)
            if os.path.lexists(_long(nxt)):
                cur = nxt
                continue
            try:
                with os.scandir(_long(cur)) as it:
                    hit = next((e.name for e in it if e.name.lower() == seg.lower()), None)
            except OSError:
                return None
            if hit is None:
                return None
            cur = os.path.join(cur, hit)
        return _long(cur)

    def _info(self, rel: str, st: os.stat_result, link: bool) -> FileInfo:
        is_dir = _stat.S_ISDIR(st.st_mode) and not link
        return FileInfo(path=rel, is_dir=is_dir, size=None if is_dir else st.st_size,
                        mtime_utc=_ts(st.st_mtime), ctime_utc=_ts(getattr(st, "st_birthtime", st.st_ctime)),
                        atime_utc=_ts(st.st_atime), meta_src="dir")

    def _list(self, path: str) -> list[FileInfo]:
        p = self._resolve(path) if path else self._abs("")
        if p is None:
            raise FileNotFoundError(path)
        out = []
        with os.scandir(p) as it:
            for e in it:
                rel = f"{path}/{e.name}" if path else e.name
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    out.append(FileInfo(path=rel, is_dir=False, meta_src="dir"))
                    continue
                out.append(self._info(rel, st, e.is_symlink() or _is_link(e.path)))
        out.sort(key=lambda i: i.path.lower())
        return out

    def _stat(self, path: str) -> FileInfo | None:
        p = self._resolve(path) if path else self._abs("")
        if p is None:
            return None
        try:
            st = os.lstat(p)
        except OSError:
            return None
        return self._info(path, st, _is_link(p))

    def _open(self, path: str) -> BinaryIO:
        p = self._resolve(path)
        if p is None:
            raise FileNotFoundError(path)
        return open(p, "rb")          # 읽기 전용. 잠긴 파일은 OSError 가 그대로 올라간다.

    def _disk_total(self) -> int | None:
        try:
            import shutil
            return shutil.disk_usage(self._root).used
        except OSError:
            return None

    def describe(self) -> dict:
        d = super().describe()
        d.update({"adapter": self.adapter_name, "size": None, "size_display": "", "image_sha256": "", "note": ""})
        return d


def _is_dir(fs: EvidenceFS, rel: str) -> bool:
    st = fs.stat(rel)
    return bool(st and st.is_dir)


# ---------------------------------------------------------------- 볼륨 폴더
@register_adapter("W", "folder", "volume")
class VolumeFolder(_DirFS):
    """볼륨 루트. Users\\ 와 Program Files\\(또는 Windows\\, ProgramData\\)가 있어야 한다."""
    adapter_name = "volume"

    def __init__(self, source: str, label: str = "", **options):
        root = source
        if len(root) == 2 and root[1] == ":":
            root += "\\"
        if not os.path.isdir(root):
            raise ValueError(f"폴더를 찾을 수 없습니다: {source}")
        super().__init__(root, source=source, label=label)
        self._check_volume()
        self._profiles: list[Profile] | None = None

    def _check_volume(self):
        if not _is_dir(self, "Users"):
            hint = ""
            if any(_is_dir(self, p) for p in (".claude", ".codex", "AppData")):
                hint = " 사용자 프로필 폴더로 보이므로 '추출 폴더: 사용자 프로필' 형태로 추가하세요."
            raise ValueError(f"볼륨 루트로 보이지 않습니다(Users 폴더 없음): {self.source}.{hint}")
        if not any(_is_dir(self, p) for p in ("Program Files", "Windows", "ProgramData")):
            raise ValueError(f"볼륨 루트로 보이지 않습니다(Program Files·Windows·ProgramData 없음): {self.source}")

    def profiles(self) -> list[Profile]:
        if self._profiles is None:
            self._profiles = self._scan_profiles()
        return list(self._profiles)

    def _scan_profiles(self) -> list[Profile]:
        out = []
        for it in self.list("Users"):
            name = it.path.rsplit("/", 1)[-1]
            if not it.is_dir or name.lower() in _SKIP_PROFILES:
                continue
            try:
                ok = self.exists(f"{it.path}/NTUSER.DAT") or _is_dir(self, f"{it.path}/AppData")
            except OSError as e:
                self.note("profile_skip", path=it.path, error=str(e)[:120])
                continue
            if ok:
                out.append(Profile(name=name, root=it.path, vars=_win_vars(it.path)))
        return out

    def describe(self) -> dict:
        d = super().describe()
        d["size"] = self._disk_total()
        d["size_display"] = human_size(d["size"])
        d["profiles"] = [p.name for p in self.profiles()]
        return d


# ---------------------------------------------------------------- 프로필 폴더
@register_adapter("W", "folder", "profile")
class ProfileFolder(_DirFS):
    """사용자 프로필 폴더 하나(.claude, .codex 또는 AppData 가 바로 아래에 있다)."""
    adapter_name = "profile"

    def __init__(self, source: str, label: str = "", **options):
        if not os.path.isdir(source):
            raise ValueError(f"폴더를 찾을 수 없습니다: {source}")
        super().__init__(source, source=source, label=label)
        if not any(self.exists(p) for p in (".claude", ".codex", "AppData", "NTUSER.DAT")):
            hint = " 볼륨 루트로 보이므로 '추출 폴더: 볼륨 루트' 형태로 추가하세요." if _is_dir(self, "Users") else ""
            raise ValueError(f"사용자 프로필 폴더로 보이지 않습니다(.claude·.codex·AppData 없음): {source}.{hint}")
        self._name = os.path.basename(self._root.rstrip("\\/")) or "profile"

    def profiles(self) -> list[Profile]:
        return [Profile(name=self._name, root="", vars=_win_vars(""))]

    def describe(self) -> dict:
        d = super().describe()
        d["profiles"] = [self._name]
        return d


# ---------------------------------------------------------------- VHD/VHDX 이미지
def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _run_ps(script: str, timeout: int = 120) -> subprocess.CompletedProcess:
    if os.name != "nt":
        raise ValueError("VHD 마운트는 Windows에서만 할 수 있습니다.")
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, timeout=timeout, creationflags=_CREATE_NO_WINDOW)


@register_adapter("W", "image", "vhd")
class VhdImage(VolumeFolder):
    """VHD/VHDX 를 Mount-DiskImage -Access ReadOnly 로 마운트하고 VolumeFolder 로 감싼다. close() 에서 마운트 해제."""
    adapter_name = "vhd"

    def __init__(self, source: str, label: str = "", image_sha256: str = "", **options):
        ext = os.path.splitext(source)[1].lower()
        if ext in _EXTERNAL_EXTS or ext not in _IMAGE_EXTS:
            raise ValueError(
                f"이 이미지 형식({ext or '확장자 없음'})은 직접 열 수 없습니다. E01, raw, VMDK 같은 이미지는 외부 마운트 도구"
                "(예: Arsenal Image Mounter, FTK Imager)로 먼저 연 뒤, 마운트된 볼륨을 '추출 폴더: 볼륨 루트'로 추가하세요. "
                "직접 열 수 있는 형식은 .vhd, .vhdx입니다.")
        if not os.path.isfile(source):
            raise ValueError(f"이미지 파일을 찾을 수 없습니다: {source}")
        self._image = os.path.abspath(source)
        self._image_sha = image_sha256
        self._mounted = False
        self.drive_letter = ""
        self.source = source
        self.log = []
        letter = self._mount()
        pre = self.log
        try:
            VolumeFolder.__init__(self, f"{letter}:\\", label=label or source)
        except ValueError:
            self.close()
            raise
        self.log = pre + self.log      # 초기화가 비운 명령 기록(마운트)을 되살린다
        self.source = source          # VolumeFolder 초기화가 바꾼 원본 표시를 이미지 경로로 되돌린다
        self.drive_letter = letter

    def _mount(self) -> str:
        q = _ps_quote(self._image)
        script = (
            "$ErrorActionPreference='Stop'; "
            f"$img = Mount-DiskImage -ImagePath {q} -Access ReadOnly -PassThru; "
            "$l = @($img | Get-Disk | Get-Partition | Get-Volume | Where-Object { $_.DriveLetter } | "
            "ForEach-Object { [string]$_.DriveLetter }); ConvertTo-Json -InputObject $l -Compress")
        self.note("powershell", cmd=f"Mount-DiskImage -ImagePath {self._image} -Access ReadOnly -PassThru")
        try:
            r = _run_ps(script)
        except subprocess.TimeoutExpired:
            raise ValueError("VHD 마운트가 제한 시간 안에 끝나지 않았습니다.") from None
        if r.returncode != 0:
            err = (r.stderr or b"").decode("utf-8", "replace").strip()[:300]
            raise ValueError("VHD 마운트에 실패했습니다. 관리자 권한으로 실행했는지, 이미지를 다른 프로그램이 쓰고 있지 않은지 "
                             f"확인하세요. 원인: {err or '알 수 없음'}")
        self._mounted = True
        try:
            letters = json.loads((r.stdout or b"").decode("utf-8", "replace").strip() or "[]")
        except ValueError:
            letters = []
        if isinstance(letters, str):
            letters = [letters]
        for ch in letters:
            if os.path.isdir(f"{ch}:\\Users"):
                return ch
        self.close()
        raise ValueError("마운트한 이미지에서 Windows 볼륨(Users 폴더가 있는 드라이브)을 찾지 못했습니다. "
                         "드라이브 문자가 없는 파티션이거나 Windows 시스템 볼륨이 아닐 수 있습니다.")

    def close(self):
        if not self._mounted:
            return
        self._mounted = False
        self.note("powershell", cmd=f"Dismount-DiskImage -ImagePath {self._image}")
        try:
            _run_ps(f"Dismount-DiskImage -ImagePath {_ps_quote(self._image)} | Out-Null", timeout=60)
        except (subprocess.TimeoutExpired, ValueError, OSError) as e:
            self.note("dismount_failed", error=str(e)[:120])

    def describe(self) -> dict:
        d = super().describe()
        try:
            d["size"] = os.path.getsize(self._image)
            d["size_display"] = human_size(d["size"])
        except OSError:
            pass
        d["image_sha256"] = self._image_sha
        d["note"] = f"읽기 전용 마운트({self.drive_letter}:)"
        d["mount_letter"] = self.drive_letter
        return d


# ---------------------------------------------------------------- 이 PC(라이브)
@register_adapter("W", "live", "local")
class LocalLive(VolumeFolder):
    """이 PC 의 시스템 드라이브. 현재 사용자 프로필을 맨 앞에 둔다. 다른 사용자는 관리자 권한일 때만 읽힌다."""
    adapter_name = "local"
    supports_commands = True

    def __init__(self, source: str = "", label: str = "", **options):
        drive = os.environ.get("SystemDrive") or "C:"
        super().__init__(drive + "\\", label=label or "이 PC")
        self.source = source or "local"

    def _scan_profiles(self) -> list[Profile]:
        ps = super()._scan_profiles()
        cur = os.path.basename(os.environ.get("USERPROFILE", "").rstrip("\\/")).lower()
        ps.sort(key=lambda p: (p.name.lower() != cur, p.name.lower()))
        if not ps and cur:
            # 목록이 막힌 경우 현재 사용자만이라도 돌려준다
            root = f"Users/{cur}"
            if _is_dir(self, root):
                ps = [Profile(name=cur, root=root, vars=_win_vars(root))]
        return ps

    def run(self, argv: list, timeout: int = 120) -> CommandResult:
        """PowerShell 로 실행한다. argv 가 한 개면 스크립트 문자열로 보고, 여러 개면 명령과 인자로 본다.
        argv[0] 이 powershell/pwsh 실행 파일이면 그대로 실행한다."""
        if not argv:
            raise ValueError("실행할 명령이 없습니다")
        head = os.path.basename(str(argv[0])).lower()
        if head in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
            cmd = [str(a) for a in argv]
        else:
            script = str(argv[0]) if len(argv) == 1 else " ".join(
                [str(argv[0])] + [a if str(a).startswith("-") else _ps_quote(str(a)) for a in argv[1:]])
            cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]
        t0 = utcnow()
        self.note("run", argv=[str(a) for a in argv])
        flags = _CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=flags)
            res = CommandResult(argv=list(argv), returncode=r.returncode, stdout=r.stdout, stderr=r.stderr,
                                started_utc=t0, ended_utc=utcnow())
        except subprocess.TimeoutExpired as e:
            res = CommandResult(argv=list(argv), returncode=-1, stdout=e.stdout or b"",
                                stderr=b"timeout", started_utc=t0, ended_utc=utcnow())
        except OSError as e:
            res = CommandResult(argv=list(argv), returncode=-2, stdout=b"", stderr=str(e).encode("utf-8", "replace"),
                                started_utc=t0, ended_utc=utcnow())
        self.note("run_done", returncode=res.returncode)
        return res

    def describe(self) -> dict:
        d = super().describe()
        d["note"] = "이 PC를 직접 읽습니다. 다른 사용자 프로필은 관리자 권한으로 실행했을 때만 읽을 수 있습니다."
        return d


# ---------------------------------------------------------------- 기존 수집본
@register_adapter("W", "collection", "rcrecon")
class RcreconCollection(_DirFS):
    """collect_win.ps1 수집본 폴더. 원래 경로로 되돌리지 않고 수집본 배치(dot_claude, pkg_… 등) 그대로 보인다.

    수집 단계를 건너뛴다는 표시로 acquired=True 를 갖는다. profiles() 는 context.json 의 사용자 이름 하나를 돌려준다.
    """
    adapter_name = "rcrecon"
    acquired = True

    def __init__(self, source: str, label: str = "", **options):
        if not os.path.isdir(source):
            raise ValueError(f"폴더를 찾을 수 없습니다: {source}")
        self._virt = None
        super().__init__(source, source=source, label=label)
        if not (self.exists("context.json") or self.exists("manifest.csv")):
            raise ValueError(f"rcrecon 수집본으로 보이지 않습니다(context.json·manifest.csv 없음): {source}")
        self.context: dict = {}
        if self.exists("context.json"):
            try:
                self.context = json.loads(self.read_bytes("context.json").decode("utf-8-sig", "replace"))
            except ValueError as e:
                raise ValueError(f"context.json을 읽을 수 없습니다: {e}") from None
        self.manifest_sha256 = self.sha256("manifest.csv") if self.exists("manifest.csv") else ""
        # 원본 배치 수집본(context.json layout=original): manifest 로 legacy 이름의 가상 폴더를 만들어 보인다(core/layout.py)
        self._virt = None
        if self.context.get("layout") == "original":
            self._build_virtual()

    def _build_virtual(self):
        from pathlib import Path as _P
        from core.case import apply_layout, load_manifest
        man, orig = apply_layout(_P(self._root), load_manifest(_P(self._root)))
        kids: dict[str, dict] = {"": {}}
        files: dict[str, str] = {}
        for v, row in man.items():
            vp = v.replace("\\", "/")
            o = orig.get(v, v).replace("\\", "/")
            parts = vp.split("/")
            for i in range(1, len(parts)):
                parent, name = "/".join(parts[:i - 1]), parts[i - 1]
                kids.setdefault(parent.lower(), {})[name.lower()] = (name, True, "")
                kids.setdefault("/".join(parts[:i]).lower(), {})
            parent = "/".join(parts[:-1])
            is_dir = row.get("is_dir") == "1"
            kids.setdefault(parent.lower(), {})[parts[-1].lower()] = (parts[-1], is_dir, o)
            if is_dir:
                kids.setdefault(vp.lower(), {})
            else:
                files[vp.lower()] = o
        self._virt = {"kids": kids, "files": files}

    def _v_info(self, path: str, is_dir: bool, o: str) -> FileInfo:
        if o:
            try:
                st = os.lstat(self._abs(o))
                return self._info(path, st, False)
            except OSError:
                pass
        return FileInfo(path=path, is_dir=is_dir, size=None, meta_src="virtual")

    def _list(self, path: str) -> list[FileInfo]:
        if self._virt is None:
            return super()._list(path)
        k = self._virt["kids"].get((path or "").lower())
        if k is None:
            raise FileNotFoundError(path)
        out = [self._v_info(f"{path}/{n}" if path else n, d, o) for n, d, o in k.values()]
        out.sort(key=lambda i: i.path.lower())
        return out

    def _stat(self, path: str) -> FileInfo | None:
        if self._virt is None or not path:
            return super()._stat(path)
        pl = path.lower()
        if pl in self._virt["files"]:
            return self._v_info(path, False, self._virt["files"][pl])
        if pl in self._virt["kids"]:
            return FileInfo(path=path, is_dir=True, size=None, meta_src="virtual")
        return super()._stat(path)

    def _open(self, path: str) -> BinaryIO:
        if self._virt is not None:
            o = self._virt["files"].get(path.lower())
            if o:
                return open(self._abs(o), "rb")
        return super()._open(path)

    def profiles(self) -> list[Profile]:
        name = str(self.context.get("user") or self.context.get("profile") or "").strip() or "(알 수 없음)"
        return [Profile(name=name, root="", vars={})]

    def _manifest_total(self) -> int | None:
        if not self.exists("manifest.csv"):
            return None
        import csv
        import io
        total = 0
        try:
            text = self.read_bytes("manifest.csv").decode("utf-8-sig", "replace")
            for row in csv.DictReader(io.StringIO(text)):
                if row.get("is_dir") != "1" and (row.get("size") or "").isdigit():
                    total += int(row["size"])
        except (OSError, csv.Error):
            return None
        return total

    def describe(self) -> dict:
        d = super().describe()
        d["size"] = self._manifest_total()
        d["size_display"] = human_size(d["size"])
        d["image_sha256"] = ""
        d["manifest_sha256"] = self.manifest_sha256
        d["acquired"] = True
        d["attrs"] = {"acquired": True, "label": self.context.get("label", ""), "product": self.context.get("product", ""),
                      "collected_utc": self.context.get("collected_utc", "")}
        d["note"] = "기존 수집본이므로 수집 단계를 건너뜁니다."
        d["profiles"] = [p.name for p in self.profiles()]
        return d
