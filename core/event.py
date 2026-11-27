"""공통 사건 레코드(설계서 5장).

모든 파서는 원본을 Event 로 바꾼다. 필드 의미는 설계서 5장 표와 같다.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable

DEVICES = {"W", "A"}
PRODUCTS = {"claude", "codex", "os"}

# 설계서 5장의 공통 어휘. 대응하지 않는 원본 사건은 "other" 로 두고 버리지 않는다.
VOCAB = {
    # 수명주기
    "rc_enabled", "rc_serving", "rc_folder_added", "session_started",
    "session_admitted_remote", "session_bridge_connected", "session_ended", "app_quit",
    # 전달
    "prompt_enqueued", "prompt_dequeued", "prompt_removed", "user_prompt",
    "app_foreground",
    # 승인
    "permission_requested", "permission_resolved", "uac_consent",
    "elevated_process", "computer_use_granted",
    "allowlist_granted",    # Codex 허용 목록 TOML(브라우저 웹 출처, 화면 조작 앱)
    # 실행
    "tool_call", "tool_result", "process_created", "file_event", "network_conn",
    "dns_query", "subagent_started", "scheduled_task_created",
    # 결과
    "assistant_message", "session_preview_cached", "session_state_cached",
    "notification_posted",
    # 원격 제어 수명주기·결합(2026-11-13, Codex 와 07 방향 조정 반영)
    "rc_registered",        # 호스트가 원격 환경으로 등록됨(Claude registered env=, Codex remote_control_enrollments)
    "rc_paired", "rc_revoked",   # 페어링, 해제(Codex)
    "remote_client_seen",   # 원격 클라이언트 종류가 호스트에 보임(Codex logs_2 client_name)
    "remote_host_saved",    # 휴대폰에 저장된 호스트(Claude default_session_target, Codex saved_hosts)
    # 입력 경로
    "turn_started",         # 턴 시작과 턴 속성(Codex task_started.turn_attribution)
    "local_input_logged",   # PC 화면 입력이 앱 로그에 남음(Claude sendMessage, Codex turn/start·turn/steer)
    # 2026-11-21: 09·10 2판 반영
    "remote_send_recorded",     # 휴대폰 앱이 메시지를 보낸 기록(Claude Sentry send_succeeded·ttft·first_text·message_sent)
    "app_server_request",       # Codex 앱 서버 요청(logs_2 turn/start·turn/steer·initialize, 연결 번호와 요청 ID)
    "client_connection_opened", # Codex 앱 서버 연결 생성(연결 번호, 역할)
    "local_input_marker",       # PC 입력창 입력의 양성 표지(Codex IndexedDB formats)
    "remote_reconnect",         # 휴대폰의 원격 세션 재연결 기록(Codex Sentry·statsig)
    # 2026-11-23: 09-1 9장 Claude 웹 저장소
    "remote_session_listed",    # 서버가 돌려준 원격 세션 목록의 행(IndexedDB react-query 캐시, 계정 단위)
    "local_input_draft",        # PC Code 탭 입력창 초안(Local Storage composer-draft:*, Live·Deleted 레코드)
    # 2026-11-24: 10-1 9장 휴대폰 remote_threads.db(ChatGPT 1.2026.314부터)
    "remote_thread_cached",       # 휴대폰이 캐시한 원격 스레드 한 건(DBRemoteThread 행)
    "remote_thread_turn_cached",  # 그 스레드 캐시 안의 턴 한 건(items 를 turn_id 로 묶음)
    # 원본 구간(부재 판정의 수집 범위, 설계서 F8)
    "source_coverage",
    "other",
}


@dataclass
class SourceRef:
    path: str            # 수집본 루트 기준 상대 경로(사건 파일의 source 키 포함)
    loc: str = ""        # 줄 번호("L57"), 행 식별자("cachedCoworkSessions:rowid=3"), WAL 프레임 등
    sha256: str = ""     # 원본 파일 SHA-256(manifest 값 또는 계산값)


@dataclass
class Event:
    device: str
    product: str
    source_type: str
    source_ref: SourceRef
    event: str
    ts_raw: str = ""
    ts_utc: str = ""         # "YYYY-MM-DDTHH:MM:SS.fffZ", 시각이 없으면 ""
    ts_err_ms: float = 0.0   # 시각 불확실 폭(원본 해상도 + 시계 편차 측정 오차)
    ts_basis: str = ""       # 시각의 근거: record, log_line, fs_mtime_handle, fs_mtime_dir, db_field 등
    keys: dict = field(default_factory=dict)
    attrs: dict = field(default_factory=dict)
    eid: str = ""

    def __post_init__(self):
        if self.device not in DEVICES:
            raise ValueError(f"device 값이 잘못됨: {self.device}")
        if self.product not in PRODUCTS:
            raise ValueError(f"product 값이 잘못됨: {self.product}")
        if self.event not in VOCAB:
            raise ValueError(f"공통 어휘에 없는 사건 종류: {self.event} (원본 사건은 other 로 두고 attrs.raw_kind 에 적는다)")
        if isinstance(self.source_ref, dict):
            self.source_ref = SourceRef(**self.source_ref)
        if not self.eid:
            self.eid = make_eid(self)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        return cls(**d)


def make_eid(ev: Event) -> str:
    """원본 경로, 위치, 사건 종류, 원본 시각으로 결정적인 식별자를 만든다."""
    basis = "|".join([ev.source_ref.path, ev.source_ref.loc, ev.event, ev.ts_raw,
                      json.dumps(ev.keys, sort_keys=True, ensure_ascii=False)])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def write_events(path, events: Iterable[Event]) -> int:
    n = 0
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for ev in events:
            f.write(json.dumps(ev.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
            n += 1
    return n


def read_events(path) -> list[Event]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(Event.from_dict(json.loads(line)))
    return out


def sort_key(ev: Event) -> tuple[Any, ...]:
    """시각이 없는 사건은 뒤로 보내고, 같은 시각은 원본 위치 순서를 유지한다."""
    return (ev.ts_utc == "", ev.ts_utc, ev.source_ref.path, ev.source_ref.loc)
