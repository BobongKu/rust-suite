# 데스크톱 프로젝트와 설정의 코드 구조

프로젝트를 하나 더 열거나 화면 설정을 추가할 때 수정할 위치를 정리했다.
프론트엔드 경로는 `desktop/web/src`, Rust 경로는 `desktop/src-tauri/src` 기준이다.

## 의존 방향

```text
App.tsx
  ├─ features/projects ── bridge/client ── bridge/projectApi
  │                                         ├─ bridge/runtime ── Tauri
  │                                         └─ bridge/previewProjects
  └─ features/settings ── lib/preferences
                            ├─ model
                            ├─ dom ── bridge/window ── bridge/runtime
                            └─ bridge/client

Tauri 명령 등록 (main.rs)
  ├─ desktop_settings.rs
  ├─ fonts.rs
  └─ project.rs ── project/{save,load,snapshot} ── project_db.rs
                           └─────── project_format.rs ────┘
```

`App.tsx`에서 화면과 워크스페이스를 연결한다. 각 기능은 자신의 상태와 동작을 소유한다.
공통 모델과 네이티브 창 어댑터가 React 화면을 가져오면 컴포넌트를 초기화하는 도중 다시 같은 모듈을 불러올 수 있다.
예를 들어 창 테마 적용은 `bridge/window.ts`에서 처리하므로 환경설정을 읽을 때 창 버튼과 번역 공급자를 초기화할 필요가 없다.

## 화면 설정을 추가할 때

1. `lib/preferences/model.ts`에서 타입, 기본값과 기존 저장값의 병합 규칙을 함께 정의한다. 저장된 목록에 새 기본 항목을 보충할 때는 사용자가 정한 순서와 표시 여부를 보존한다.
2. `features/settings/navigation.ts`의 `TREE`에 메뉴 항목을 등록한다. 페이지 ID 타입과 유효한 경로 목록은 트리에서 파생된다. 예전 바로가기 주소가 있으면 `normalizePage`에 연결한다.
3. `ui.*` 페이지 컴포넌트를 만들고 `SettingsDialog.tsx`의 `interfacePages`에 연결한다. 등록이 빠지면 타입 검사에서 알려 준다. 한 페이지에서만 필요한 상태는 그 페이지가 소유한다. 탭 이동 후에도 유지할 검색어와 선택값은 상위에 둔다. 검색과 범위 필터, 제목 경로는 `SettingsFrame.tsx`에 있다.
4. 한국어와 영어 문구는 `lib/i18n/ko.ts`와 `en.ts`에 함께 등록한다. 전역 스타일 반영은 `lib/preferences/dom.ts`에서 처리한다.
5. `lib/preferences/index.tsx`가 로컬 저장과 네이티브 저장을 조정한다. Rust에서 별도 키로도 읽는 항목만 `desktop_settings.rs`의 일괄 쓰기에 포함한다. 현재 편집 중인 선택 영역은 `lib/liveSelection.ts`에서만 공유한다.

## 프로젝트를 저장하고 전환할 때

| 책임 | 프론트엔드 | Rust |
| --- | --- | --- |
| 시작 정보와 활성 세션 | `features/projects/useProjectSession.ts` | `project/session.rs`, `project/recents.rs` |
| 이름과 파일 선택 | `paths.ts`, `ProjectFileFields.tsx`, `ProjectStartupScreen.tsx`, `ProjectSaveAsDialog.tsx` | `project/paths.rs`, `project/picker.rs` |
| 저장과 전환 결정 | `useProjectPersistence.ts`, `ProjectLeaveDialog.tsx` | `project.rs`, `project/save.rs`, `project/load.rs` |
| 단축키와 창 닫기 | `useProjectShortcuts.ts`, `useWindowClose.ts` | 앱 종료 시 `project::auto_save_on_exit` |
| 명령과 미리보기 | `bridge/projectApi.ts`, `bridge/previewProjects.ts` | `main.rs`에서 등록한 `project.rs` 명령 |

- 새 프로젝트와 다른 이름으로 저장은 같은 입력란을 사용한다. 프로젝트 이름에 맞춰 파일명을 제안하다가 사용자가 경로를 직접 입력하거나 파일 선택기에서 결정하면 두 값을 독립적으로 유지한다.
- 최근 목록, 전환 창, 네이티브 창 닫기는 같은 저장 확인 절차를 거친다. 열기 요청은 함수로 전달해 사용자가 취소하거나 저장이 실패하면 실행되지 않게 한다.
- `projectEpoch`는 프로젝트가 열린 뒤 바뀐다. 저장한 시점의 워크스페이스와 현재 편집본을 구분하기 위해 `App.tsx`가 넘기는 스냅샷 함수는 편집 내용이 바뀔 때만 새로 만든다.
- Rust에서는 저장과 전환을 `PROJECT_SAVE_LOCK`으로 직렬화한다. 이미 잠금을 가진 호출자는 `save_project_locked`를 사용한다. `project_db/manager.rs`가 내보내기와 활성 DB 교체를 조정하며 실패 시 기존 세션을 유지한다.

## 저장 형식을 변경할 때

`project_format.rs`는 구형 파일과 현재 DB의 헤더, 상태 및 공통 레코드를 정의한다.
`project/snapshot.rs`에서 실행 상태를 저장 레코드로 변환하고 `project/load.rs`에서 복원한다.
새 필드는 기존 파일에 값이 없을 때의 기본 동작부터 정한다. 호환되지 않는 변경은 버전 판별과 이전 버전 읽기 테스트를 함께 갱신한다.

`project_db.rs`에 테이블과 DB 세션이 있다. 파일 생성과 교체는 `project_db/files.rs`, 읽기는 `open.rs`, 일괄 쓰기와 재시도는 `writer.rs`, 다른 이름으로 내보내기는 `export.rs`에서 관리한다.
데이터베이스 계층은 `project_format.rs`를 직접 참조하므로 Tauri 명령 모듈을 가져오지 않는다.

## 검증과 남은 범위

저장소 루트에서 실행한다.

```sh
npm --prefix desktop/web test
npm --prefix desktop/web run build
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml -- project::project_tests::desktop_ project_db::tests::desktop_ fonts::tests::
cargo check --locked --manifest-path desktop/src-tauri/Cargo.toml --features custom-protocol
```

`tests/imports.test.ts`는 소스의 정적 import와 재내보내기를 따라 순환 참조를 확인한다. 타입 전용 참조와 지연 로딩은 제외한다.
`tests/settings.test.ts`는 이전 설정과의 호환성을, `tests/projectApi.test.ts`와 `tests/project.test.tsx`는 명령 인자와 세션 전환을 확인한다.

이번 분리 범위는 데스크톱 프로젝트 관리와 공통 설정이다. `WorkbenchSettings.tsx`에는 기존 도구별 설정이 함께 남아 있다.
`main.rs`와 `bridge/client.ts`도 다른 기능의 구현을 포함한다. 추가 분리 시에는 한 기능의 호출부와 데이터 구조, 회귀 테스트를 함께 옮기고 기존 공개 진입점에서 연결한다.
