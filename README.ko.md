# rcrecon

[English](README.md)

Android 공식 앱으로 Windows 데스크톱 앱의 AI 코딩 에이전트를 원격 제어한 흔적을 재구성하는 디지털 포렌식 도구입니다.

## 개요

Claude와 ChatGPT의 Android 앱은 Windows PC에서 실행 중인 코딩 에이전트에 휴대폰으로 프롬프트를 보내는 원격 제어 기능을 제공합니다.
이때 명령은 PC에서 실행되므로, PC만 보면 그 명령을 PC 앞의 사용자가 입력했는지 휴대폰에서 보냈는지 구별하기 어렵습니다.

rcrecon은 PC와 휴대폰에 남은 아티팩트를 읽어 다음을 재구성합니다.

- 원격 제어 기능을 켜고, 기기를 연결하고, 세션을 열고 닫은 수명주기
- 세션별 프롬프트와 각 프롬프트의 입력 출처(PC, 원격, 시스템)
- 원격 입력이 PC에서 실행한 행위(명령 실행, 파일 변경, 삭제, 웹 접근, 화면 조작 등)
- PC와 휴대폰 기록을 잇는 연결 키, 그리고 원격 입력을 보낸 기기

판정마다 근거 원본의 파일 경로와 위치를 함께 기록하며, 확인된 사실을 증거 수준 0~5로 나누어 보고합니다.

### 지원 대상

| 에이전트 | PC(Windows) | 휴대폰(Android) |
|---|---|---|
| Claude Code | Claude Desktop의 Code 탭 | Claude 앱 |
| Codex | ChatGPT 데스크톱 앱(Codex 번들) | ChatGPT 앱 |

PC만, 휴대폰만, 또는 두 기기를 모두 확보한 경우를 각각 분석할 수 있습니다.
파서가 확인한 앱 버전은 각 파서의 `supported_versions`에 적혀 있으며, 다른 버전에서는 일부 필드가 다를 수 있습니다.

### 증거 수준

| 수준 | 주장 |
|---|---|
| 0 | 계정·기기의 존재 |
| 1 | 원격 제어가 가능한 상태 |
| 2 | 특정 세션에서 원격 제어 사용 |
| 3 | 각 프롬프트 또는 승인의 로컬·원격 구별 |
| 4 | 입력으로 실행된 행위 |
| 5 | 입력한 원격 기기의 특정 |

입력 출처는 서로 독립된 두 원본이 같은 결론을 내면 "확정", 하나만 있으면 "단일 근거"로 표시합니다.

## 요구 사항

- Python 3.12 이상(표준 라이브러리만 사용, 별도 패키지 설치 없음)
- Windows 10/11: 이 PC 라이브 식별·수집, Windows 기본 파일 열기 창, evtx 변환 스크립트에 필요합니다. 도구는 Windows 11에서 개발·시험했습니다.
- 선택: Android 라이브 수집을 하려면 `adb`(앱 폴더 접근에는 루트 권한 필요)

## 설치

```
git clone https://github.com/seturi/rcrecon.git
cd rcrecon
python -I rcrecon.py -h
```

설치 단계는 따로 없습니다. `-I`(격리 모드)로 실행하면 현재 폴더의 다른 파이썬 파일이 섞여 들어오지 않습니다.

## 사용법

### GUI

```
python -I rcrecon.py gui [--workspace <작업 폴더>] [--port <포트>] [--no-browser]
```

`127.0.0.1`에서만 열리는 로컬 웹 화면이 브라우저에 뜹니다. 외부 자원을 불러오지 않습니다.
사건 자료는 작업 폴더에 저장되며, 기본값은 환경 변수 `RCRECON_WORKSPACE`이고 없으면 도구 폴더 안의 `workspaces/`입니다.

화면은 다섯 단계로 진행합니다.

1. **증거 로드**: 사건을 만들고 PC·휴대폰 증거를 추가합니다.
   - Windows: 마운트한 볼륨, 사용자 프로필 폴더, VHD/VHDX, 이 PC(라이브), 기존 수집본
   - Android: 전체 파일 시스템 추출본(tar/zip), 추출 폴더, adb, 기존 수집본
2. **서비스 식별·수집**: 설치된 에이전트와 원격 제어 지표를 찾고, 분석에 필요한 아티팩트만 원래 경로 구조대로 수집합니다. 수집본에는 해시 목록(manifest)이 남습니다.
3. **아티팩트 분석**: 파싱된 아티팩트를 파일 트리, 원본, 가공 보기로 살펴봅니다.
4. **원격 제어 분석**: 판정 요약, 세션별 프롬프트, 대화 보기, 원격 입력이 한 일, 수명주기 타임라인, 교차분석을 봅니다.
5. **보고서**: HTML·Markdown 보고서와 CSV를 내보냅니다.

### 명령줄

명령줄 분석은 사건 파일(JSON)을 입력으로 받습니다.

```
python -I rcrecon.py check   <사건 파일.json>              # 수집본 해시 검증(--quick: 크기만 비교)
python -I rcrecon.py parse   <사건 파일.json> -o <출력 폴더>  # 공통 사건 레코드(events.jsonl)만 생성
python -I rcrecon.py build   <사건 파일.json> -o <출력 폴더>  # 파싱 → 세션 연결 → 판정 → 보고서
python -I rcrecon.py compare <사건 파일.json> -o <출력 폴더>  # PC만(H)과 PC+휴대폰(H+M) 판정 비교
python -I rcrecon.py identify offline <수집본 폴더...> -o <service_profile.json>
python -I rcrecon.py parsers                              # 등록된 파서 목록
```

`build`에 `--combo H`를 주면 PC 증거만으로 판정합니다.

### 사건 파일

```json
{
  "case_id": "CASE-001",
  "product": "codex",
  "root": "D:/evidence",
  "sources": {
    "win_full": "windows/<PC 수집본 폴더>",
    "and_l1": "android/<휴대폰 수집본 폴더>",
    "and_l2": ["android_l2/<앱 데이터 추출본.tar>"]
  },
  "timezones": {}
}
```

| 키 | 내용 |
|---|---|
| `product` | `claude` 또는 `codex` |
| `root` | 수집본 경로의 기준 폴더(사건 파일 기준 상대 경로도 가능) |
| `sources.win_full` | PC 수집본 폴더 |
| `sources.win_evtjson` | evtx를 JSON Lines로 바꾼 폴더(선택, Sysmon 등) |
| `sources.and_l1` | 휴대폰 시스템 정보 수집본(dumpsys 등) |
| `sources.and_l2` | 휴대폰 앱 데이터 추출본(폴더 또는 tar, 여러 개 가능) |
| `timezones` | 시간대가 기록되지 않은 원본의 시간대(예: `{"claude_main_log": "+09:00"}`) |

### 출력

`build`는 출력 폴더에 다음 파일을 만듭니다.

| 파일 | 내용 |
|---|---|
| `events.jsonl` | 모든 원본에서 뽑은 공통 사건 레코드 |
| `commands.json`, `sessions.json` | 프롬프트 단위 명령과 세션 묶음 |
| `verdicts.json`, `verdicts.csv` | 프롬프트별 입력 출처 판정과 근거 규칙 |
| `matrix.json`, `matrix.csv` | 프롬프트별 입력·승인·실행·결과 단계 행렬 |
| `behaviors.json` | 원격 입력이 PC에서 한 행위 요약 |
| `levels.json` | 증거 수준 0~5의 입증 여부 |
| `lifecycle.json`, `crossdev.json` | 원격 제어 수명주기와 두 기기 교차분석 |
| `report.html`, `report.md` | 보고서 |

### evtx 변환(선택)

```
powershell -ExecutionPolicy Bypass -File win/evtx_to_jsonl.ps1 -EvtxDir <evtx 폴더> -OutDir <출력 폴더>
```

## 폴더 구조

| 폴더 | 내용 |
|---|---|
| `core/` | 사건 레코드, 시각 정규화, 사건 파일, 세션 연결, 명령 묶기, 판정 엔진, 증거 수준, 보고서 |
| `parsers/` | 원본별 파서(파일을 추가하면 자동 등록) |
| `rules/` | 에이전트별 판정 규칙 |
| `catalog/` | 아티팩트 정의(식별·수집·분석 공통) |
| `acquire/` | 서비스 식별과 수집 엔진 |
| `evidence/` | Windows·Android 증거 어댑터 |
| `analysis/` | 분석 방식 결정과 실행, 아티팩트 색인, 대화 재구성 |
| `gui/` | 로컬 웹 GUI |
| `win/` | Windows용 PowerShell 스크립트 |

## 주의 사항

- 원본 증거는 읽기만 합니다. SQLite 데이터베이스는 임시 사본으로 엽니다.
- 라이브 식별·수집은 도구를 실행한 PC 또는 연결한 휴대폰을 대상으로 하며, 수집 전에 계획을 보여 주고 확인을 받습니다.
- 보고서에는 프롬프트 본문 일부, 파일 경로 같은 사건 정보가 들어갈 수 있으므로 취급에 주의하십시오.
