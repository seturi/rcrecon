"""수집본 배치(layout) 변환.

두 가지 배치가 있다.
- legacy: collect_win.ps1 이 쓰던 이름(dot_claude, localappdata_claude-data, pkg_<패키지> 등). 파서와 정의 파일
  (collection_path)은 이 이름을 기준으로 파일을 찾는다.
- original: 원본 경로를 그대로 둔다(<드라이브>\\Users\\<사용자>\\.claude\\...). 2026-11-26 부터 rcrecon 수집기가 쓴다.

original 수집본을 읽을 때는 원본 경로를 legacy 이름(가상 경로)으로 바꿔 파서에 넘기고, 화면·보고서에는 원본 경로를 보인다.
"""
from __future__ import annotations

import re

# (원본 경로 정규식, legacy 이름 틀). 원본 경로는 '/' 로 나눈 상대 경로이고 첫 조각은 드라이브(C) 또는 '_'(드라이브 미상).
_U = r"^[^/]+/Users/[^/]+/"
_L = _U + r"AppData/Local/"
_R = _U + r"AppData/Roaming/"
RULES: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), t) for p, t in (
    (_U + r"\.claude\.json$", "dot_claude.json"),
    (_U + r"(\.claude\.json\.backup[^/]*)$", r"home_\1"),
    (_U + r"\.claude/", "dot_claude/"),
    (_U + r"\.codex/", "dot_codex/"),
    (_U + r"\.cache/claude/", "cache_claude/"),
    (_U + r"\.local/state/claude/", "local_state_claude/"),
    (_U + r"\.local/share/claude/", "local_share_claude/"),
    (_L + r"Temp/claude/", "temp_claude/"),
    (_L + r"Claude-Data/", "localappdata_claude-data/"),
    (_L + r"Claude/", "localappdata_claude/"),
    (_L + r"claude-cli-nodejs/", "localappdata_claude-cli-nodejs/"),
    (_L + r"Codex/", "localappdata_codex/"),
    (_L + r"Packages/([^/]+)/", r"pkg_\1/"),
    (_R + r"Claude/", "appdata_claude/"),
    (_R + r"Codex/", "appdata_codex/"),
    (_R + r"ChatGPT/", "appdata_chatgpt/"),
    (r"^[^/]+/ProgramData/([^/]+)/", r"programdata_\1/"),
    (r"^[^/]+/Windows/Prefetch/", "prefetch/"),
    (r"^[^/]+/Windows/System32/sru/", "srum/"),
    (r"^[^/]+/\$Recycle\.Bin/[^/]+/", "recycle_bin/"),
)]


def to_legacy(orig_rel: str) -> str | None:
    """원본 상대 경로('C\\Users\\u\\.claude\\x' 또는 '/' 구분) → legacy 이름('dot_claude\\x'). 규칙에 없으면 None."""
    s = orig_rel.replace("\\", "/")
    for rx, tpl in RULES:
        m = rx.match(s)
        if m:
            return (m.expand(tpl) + s[m.end():]).replace("/", "\\")
    return None


def orig_rel_of(drive: str, src_path: str) -> str:
    """어댑터 경로('Users/u/.claude/x', 볼륨 루트 기준)를 수집본 안의 원본 배치 경로('C\\Users\\u\\.claude\\x')로."""
    d = (drive or "_").rstrip(":\\/") or "_"
    return (d + "/" + src_path.replace("\\", "/").lstrip("/")).replace("/", "\\")


def display(orig_rel: str) -> str:
    """원본 배치 경로를 사람이 읽는 Windows 경로로('C\\Users\\...' → 'C:\\Users\\...')."""
    s = orig_rel.replace("/", "\\")
    head, sep, rest = s.partition("\\")
    return f"{head}:\\{rest}" if len(head) == 1 and head.isalpha() and sep else s
