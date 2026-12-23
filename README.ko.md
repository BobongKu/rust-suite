<a name="rust-suite"></a>

![Rust Suite](docs/assets/rust-suite-wordmark.svg)

# AI 에이전트가 보낸 요청을 열어 보세요

**[공식 사이트](https://bobongku.github.io/rust-suite/) · [워크스페이스 체험하기](https://bobongku.github.io/rust-suite/#workspace-preview)** · [English](README.md)

Burp Suite에서 브라우저 요청을 골라 서버 응답을 읽던 방식으로, 에이전트가 실행한 CLI의 통신도 따라가 보세요. Rust Suite는 가상 네트워크 인터페이스(TUN)로 앱별 프록시 설정 없이 IPv4 트래픽을 기록하는 Windows·macOS·Linux용 오픈소스 데스크톱 프록시입니다.

**[v0.5.1 다운로드](#다운로드)** · [첫 요청 확인하기](#빠른-시작) · [Android](#android) · [TUN 동작 원리](#아키텍처) · [AI · MCP 연동](#ai--mcp-연동) · [메뉴 가이드](#메뉴-사용-가이드)

**[v0.5.1](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.1)에서 달라진 점** — Java나 Android Studio 없이도 Windows·macOS·Linux 앱 안에서 Android Platform-Tools(ADB)·Emulator와 시스템 이미지를 직접 설치할 수 있으며, 상단 TUN 메뉴에서 **전체**, **PC**, **모바일** 중 기록할 대상을 고를 수 있습니다.

[![Rust Suite 라이트 테마의 HTTP 히스토리. 영수증 요청을 선택하면 요청과 서버의 JSON 응답이 나란히 보입니다.](docs/assets/readme-http-ko.png)](docs/assets/readme-http-ko.png)

**주문은 접수됐고, 영수증은 아직 준비 중입니다.** [샘플 워크스페이스](https://bobongku.github.io/rust-suite/#workspace-preview)에서 주문 생성 요청 **#322**는 `201 Created`로 성공했습니다. 바로 위의 영수증 조회 요청 **#323**을 선택하면 `409 Conflict` 응답과 함께 5초 뒤에 다시 요청하라는 안내가 보입니다.

<a name="아키텍처"></a>

## 에이전트 아래에서 보이는 통신

![Rust Suite 아키텍처. AI 에이전트와 앱이 서버 및 API와 주고받는 IPv4 통신을 TUN으로 기록하고, 에이전트가 읽기 전용 MCP를 통해 저장된 기록을 조회합니다.](docs/assets/rust-suite-architecture.jpg)

에이전트가 CLI나 브라우저에 작업을 맡겨도, 그 도구가 TUN을 통해 내 테스트 서버와 주고받은 통신은 Rust Suite에서 열어 볼 수 있습니다. HTTP·WebSocket과 그 밖의 TCP 연결은 로컬 프록시를 거치고, UDP 데이터그램은 릴레이를 거칩니다.

<details>
<summary><strong>HTTP · 주문 한 건에서 발생한 두 요청 비교하기</strong></summary>

| 샘플 워크스페이스의 요청 | 서버가 돌려준 응답 |
| --- | --- |
| `POST /api/checkout` | `201 Created` — 주문이 생성됐습니다. |
| `GET /api/orders/42/receipt` | `409 Conflict` — 본문에 `receipt_pending`과 `retryAfterSeconds: 5`가 들어 있습니다. |

</details>

<details>
<summary><strong>TCP · MQTT 클라이언트와 서버의 대화 따라가기</strong></summary>

**TCP → 스트림 히스토리**의 내장 데모에서 클라이언트는 `rustsuite/demo/ping` 토픽에 메시지를 보냅니다. 로컬 서버는 같은 TCP 연결에서 `rustsuite/demo/ack` 토픽으로 답하고, 본문에 `"status":"captured"`를 남깁니다. 이 예시는 로컬 SOCKS5 리스너를 사용합니다.

</details>

<details>
<summary><strong>UDP · 보낸 데이터그램과 돌아온 데이터그램 열기</strong></summary>

**전송 완료** 행에는 데모 클라이언트가 보낸 내용이, **수신 완료** 행에는 로컬 에코 소켓이 돌려준 19바이트가 담깁니다. 어느 쪽이든 행을 선택하면 본문을 읽을 수 있습니다.

[![Rust Suite 라이트 테마의 UDP 히스토리. 수신 완료 행이 선택되어 있고 아래에 19바이트 메시지 본문이 보입니다.](docs/assets/readme-udp-ko.png)](docs/assets/readme-udp-ko.png)

</details>

IPv6는 운영체제의 기존 경로를 따릅니다. **LLM · IDE API 제외** 설정에 해당하는 연결은 프록시 히스토리를 거치지 않고 목적지에 직접 연결될 수 있습니다.

## 빠른 시작

1. **임시 프로젝트 시작**을 선택하세요. 내 컴퓨터에서 실행한 CLI나 브라우저의 통신을 보려면 상단 **TUN** 메뉴에서 **PC**를 선택합니다.
2. 에이전트에게 내 테스트 서버의 HTTP API 하나를 호출하게 합니다.
3. **프록시 → HTTP 히스토리**에서 해당 호스트와 경로를 선택합니다. 요청 옆에 뜬 상태 코드와 응답 본문을 에이전트의 작업 보고와 대조해 보세요.

**테스트 서버 없이도 써볼 수 있습니다.** **UDP → 데이터그램 히스토리 → 테스트 패킷 1건 보내기**를 눌러 보세요. 로컬 소켓 두 개가 `Rust Suite UDP demo`를 주고받으면 19바이트 송신과 19바이트 수신이 각각 한 줄씩 나타납니다. 이 데모는 TUN을 꺼도 동작합니다.

## Android

[가상 기기 만들기 체험](https://bobongku.github.io/rust-suite/?lang=ko&view=avd#workspace-preview)에서 샘플 Pixel 8을 만들어 보세요. 웹 체험판은 샘플 이미지만 사용하며 실제 기기에 연결하거나 SDK를 설치하지 않습니다. 아래 절차는 데스크톱 앱에서 진행하세요.

### 가상 기기 만들기

1. ADB나 Android Emulator가 아직 없다면 **모바일 → 기기 추가 → Android 환경 설치**를 여세요. Rust Suite가 Google 공식 저장소에서 Platform-Tools와 Android Emulator를 직접 내려받아 SHA-1 체크섬 검증 후 설치하며, Java나 Android Studio가 필요하지 않습니다.
2. **가상 기기 생성 (AVD)**에서 기기 모델을 고르고, 설치된 이미지를 선택하거나 **시스템 이미지 다운로드**를 여세요. API 버전과 이미지, 설치 위치를 확인하고 약관에 동의한 뒤 **다운로드 및 설치**를 누릅니다. 다운로드 도중 취소할 수 있습니다.
3. 설치가 끝나면 새 이미지가 자동으로 선택됩니다. 이름을 확인하고 바로 시작하려면 **생성 후 실행**을 체크한 뒤 **AVD 생성**을 누르세요. **기기** 목록에서 API 버전과 CPU 종류, 실행 상태를 확인할 수 있습니다.

<img src="docs/assets/readme-mobile-ko.png" width="480" alt="가상 기기 생성 화면에서 선택한 Pixel 8, API 36과 시스템 이미지 다운로드 버튼">

환경 설치, 시스템 이미지 다운로드, 가상 기기 생성 모두 Java·`sdkmanager`·Android Studio 없이 앱 안에서 바로 동작합니다. 이미 설치된 이미지로 가상 기기를 만들 때는 오프라인에서도 작업할 수 있습니다.

### USB로 휴대폰 연결하기

Android SDK Platform-Tools를 설치하고 테스트 기기에서 USB 디버깅을 켠 뒤 케이블을 연결하세요. **모바일 → 기기 추가 → Android 기기 연결**을 열고 휴대폰의 승인 요청을 확인합니다. **기기** 목록을 새로 고친 뒤 기기를 선택하면 앱 목록과 로그를 볼 수 있습니다.

<details>
<summary>SDK 경로, USB 접근 권한, Linux에서 KVM 없이 실행하는 방법</summary>

- Rust Suite는 Windows의 <code>%LOCALAPPDATA%\Android\Sdk</code>, macOS의 <code>~/Library/Android/sdk</code>, Linux의 <code>~/Android/Sdk</code>, <code>/opt/android-sdk</code>, <code>/usr/lib/android-sdk</code> 등을 찾습니다. 다른 경로에 설치했다면 <code>ANDROID_HOME</code>을 SDK 폴더로 설정하고 앱을 다시 여세요.
- 쓸 수 있는 SDK 폴더가 없으면 <code>~/.rustsuite/mobile/android-sdk</code>에 이미지를 설치합니다. 가상 기기를 실행하려면 컴퓨터의 CPU와 호환되는 이미지가 필요합니다.
- Linux에서 ADB 접근 권한 오류가 보이면 Android용 udev 규칙과 사용자 그룹 권한을 확인하세요.
- x86_64 Linux에 <code>/dev/kvm</code>이 없으면 **기기**에서 정지된 x86 또는 x86_64 AVD를 선택하고 **소프트웨어 CPU 에뮬레이션**을 체크한 뒤 **실행**을 누르세요. 이 모드는 CPU 사용량이 높고 부팅에 몇 분이 걸릴 수 있습니다.

</details>

## 사용 예시

- **웹 앱에서 버튼 하나를 눌렀을 때** — 도구 모음의 **브라우저 열기**로 내 앱을 열고 버튼을 누른 뒤, **프록시 → HTTP 히스토리**에서 해당 요청을 찾으세요.
- **실시간 화면이 멈췄을 때** — **프록시 → WebSocket 히스토리**에서 마지막으로 받은 메시지와 그 직전에 클라이언트가 보낸 메시지를 함께 읽어 보세요.
- **배포 뒤에 API 응답이 달라졌을 때** — 두 응답을 **비교기**로 보내면 어느 헤더나 필드, 바이트가 바뀌었는지 확인할 수 있습니다.
- **내일 같은 기록을 다시 보고 싶을 때** — **파일로 저장**을 선택하면 HTTP·WebSocket 히스토리, 메모, 비교 탭이 로컬 `.rsuite` 프로젝트에 함께 저장됩니다.

## AI · MCP 연동

TUN이 앱의 통신을 기록하면, MCP(Model Context Protocol)를 통해 AI 도우미가 열려 있는 프로젝트의 기록을 조회할 수 있습니다. 위 주문 예시에서는 *“어느 요청에서 409가 났고, 서버는 몇 초 뒤에 다시 요청하라고 했어?”*라고 물어보세요.

### 클라이언트를 연결하고 첫 조회 확인하기

1. **AI → 고급 설정 → 엔진 및 보안**에서 **읽기 전용 안전 모드**를 켜고, 이번 예시의 **기본 도구 프로파일**을 `core`로 선택합니다.
2. **AI → MCP · 스킬**에서 사용할 클라이언트 옆의 **연동 설치**를 누릅니다. Rust Suite가 로컬 서버를 시작하고 접속 설정과 기본 스킬을 등록합니다. 지원 항목은 **Antigravity, OpenCode, DSH (DeepSeek), Claude Code, Gemini CLI, Cursor, Codex CLI, Windsurf**입니다.
3. 해당 클라이언트에서 새 세션을 엽니다. 주문 예시를 기록한 상태에서 위 질문을 하면, 도우미는 `list_proxy_history`로 409가 난 행을 찾고 `get_http_message`에 그 행의 ID를 전달해 응답을 읽을 수 있습니다. 예시 본문에 적힌 값은 `retryAfterSeconds: 5`입니다.
4. **AI → 활동**에서 **HTTP 메시지 상세 열람** 행을 선택합니다. 목록에는 도구 이름·결과·소요 시간이, 상세 창에는 전달한 인자와 반환값이 표시됩니다. **프록시 열기**를 누르면 도우미가 읽은 요청과 응답을 직접 확인할 수 있습니다.

<details>
<summary>샘플 워크스페이스에서 읽기 전용 조회 기록 보기</summary>

![AI 활동 탭에서 영수증 요청 #323을 읽은 get_http_message 호출을 선택한 화면](docs/assets/readme-mcp-ko.png)

</details>

<details>
<summary>MCP 프로필 7종과 프로필별 조회 도구</summary>

프로필은 클라이언트에 표시할 도구 목록을 정합니다. 여기에 읽기 전용 설정과 개별 도구 권한도 적용됩니다. 처음 설치했을 때의 기본값은 `full`이며, 첫 조회에는 도구 목록이 짧은 `core`로 충분합니다.

| 프로필 | 어떤 작업에 쓰나 | 조회 도구 예시 |
| --- | --- | --- |
| `core` | 기록에서 요청을 찾고 응답 본문 읽기 | `list_proxy_history`, `get_http_message` |
| `surface` | 프로젝트에 기록된 호스트와 경로 살펴보기 | `get_site_map` |
| `web` | HTTP 요청·응답과 WebSocket 메시지 읽기 | `list_ws_history` |
| `tcp` | 기록된 TCP 연결과 개별 메시지 확인 | `list_tcp_history`, `get_tcp_packet` |
| `browser` | Rust Suite에 연결된 브라우저의 열린 탭 확인 | `browser_list_tabs` |
| `mobile` | 연결된 Android 기기와 가상 기기 목록 확인 | `mobile_list_devices` |
| `full` | 현재 권한에서 허용된 도구 전체 보기 | `list_organizer_items` |

UDP 데이터그램은 데스크톱 앱의 **UDP → 데이터그램 히스토리**에서 확인합니다. 클라이언트에서 MCP **리소스**를 지원한다면 `rustsuite://proxy/history/recent`로 최근 HTTP 기록을 최대 25건까지 읽을 수 있습니다. **도구**는 기록 ID 같은 인자를 받아 조회하고, **프롬프트**는 클라이언트에서 별도로 불러 쓸 수 있는 질문 템플릿입니다.

</details>

<details>
<summary>다른 클라이언트를 연결하거나 도구 목록이 비었을 때</summary>

- **수동 연결** — **AI → MCP · 스킬 → 다른 도구에 수동으로 연결 (MCP JSON · CLI)**을 펼쳐 클라이언트가 받는 형식을 선택합니다. 기본 전송 방식은 `/mcp`의 Streamable HTTP이고, 레거시 SSE 클라이언트는 `/sse`를 사용합니다. 생성된 설정에 현재 주소와 인증 설정이 반영됩니다.
- **연동됐는데 목록이 비었을 때** — 서버의 **준비됨** 표시를 확인하세요. 클라이언트에 **포트·토큰 불일치**가 뜨면 **동기화**를 누른 뒤 클라이언트에서 새 세션을 엽니다. **AI → 활동 → 프로토콜 이벤트 포함**을 켜면 클라이언트가 도구 목록을 요청했는지(`tools/list`) 확인할 수 있습니다.
- **특정 도구만 안 보일 때** — 클라이언트의 프로필과 **고급 설정 → 도구 권한**을 확인하세요. 읽기 전용 모드에서는 조회 등급의 도구가 목록에 표시됩니다. [클라이언트별 설정 참고](plugin/README.md)

</details>

## 메뉴 사용 가이드

아래는 왼쪽 메뉴 순서입니다. **프록시·TCP·UDP**에서는 앱이 주고받은 데이터를, **AI → 활동**에서는 도우미가 그 기록을 어떻게 조회했는지 볼 수 있습니다.

<details>
<summary>타겟부터 리피터까지 · 통신을 찾고 응답 확인하기</summary>

| 메뉴 | 어디서 무엇을 보나 |
| --- | --- |
| **타겟** | 사이트맵에서 호스트와 경로를 탐색합니다. 기록된 엔드포인트를 고르면 관련 요청을 볼 수 있고, 스코프에서 프로젝트에 포함할 URL 범위를 정합니다. |
| **인트루더** | 완료된 실행의 **결과**를 엽니다. 상태 코드나 응답 길이로 행을 정렬해 그 실행에 기록된 응답을 비교할 수 있습니다. |
| **프록시** | 요청과 응답 한 쌍은 **HTTP 히스토리**, 실시간으로 오간 개별 메시지는 **WebSocket 히스토리**에서 봅니다. 행을 선택하면 아래 창에 내용이 열립니다. |
| **TCP** | **스트림 히스토리**에서 같은 연결의 양방향 메시지와 바이트를 읽습니다. **TCP 리피터**에는 수동으로 보낼 메시지를 준비하고, **리스너**에서는 설정된 리스너를 확인합니다. |
| **UDP** | **데이터그램 히스토리**에서 데이터그램마다 방향·상대 주소·결과·크기를 봅니다. **UDP 리피터**는 개별 데이터그램을 다루고, **리스너**에서는 로컬 전달 규칙을 확인합니다. |
| **모바일** | [휴대폰을 연결하거나 가상 기기를 만듭니다](#android). **기기**에서 실행 상태를 확인하고 **로그**에서 선택한 기기의 메시지를 읽을 수 있습니다. |
| **리피터** | 기록된 HTTP 요청을 탭으로 보냅니다. 예를 들어 대기 시간이 지난 후 내 테스트 API에 영수증 조회를 다시 보내고 직전 응답과 비교할 수 있습니다. |

</details>

<details>
<summary>콜라보레이터부터 AI까지 · 기록 비교, 정리, 활동 확인하기</summary>

| 메뉴 | 어디서 무엇을 보나 |
| --- | --- |
| **콜라보레이터** | 기록된 콜백 목록에서 한 건을 선택해 시각·프로토콜·요청 상세 정보를 확인합니다. |
| **시퀀서** | 수집된 표본의 통계를 봅니다. **수동 불러오기**로 기존 표본 목록을 불러와 같은 화면에서 분석 결과를 확인할 수 있습니다. |
| **디코더** | 값을 텍스트나 바이트로 살펴봅니다. 내 API의 URL 인코딩된 쿼리 값이나 Base64 필드를 풀어 원래 내용을 읽을 때 쓸 수 있습니다. |
| **비교기** | 두 항목을 고른 뒤 **단어 비교**, **바이트 비교**, **구조 비교**를 전환해 텍스트, 바이트, HTTP 구조가 어떻게 달라졌는지 봅니다. |
| **로거** | 여러 도구의 HTTP 기록을 시각·도구·호스트·경로·상태 코드로 따라갑니다. 행을 선택하면 해당 요청과 응답이 열립니다. |
| **오거나이저** | 다시 볼 요청에 메모를 남기고 관련 항목을 컬렉션에 모아 둡니다. |
| **AI** | **MCP · 스킬**에서 클라이언트를 연결하고, **활동**에서 도구 호출을 살펴봅니다. 서버·프로필·권한은 **고급 설정**에서 관리합니다. |

</details>

## 다운로드

[v0.5.1 릴리스](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.1)에서 운영체제에 맞는 파일을 내려받으세요.

| 플랫폼 | 다운로드 | 크기 |
|---|---|---:|
| macOS (Apple Silicon) | [DMG](https://github.com/BobongKu/rust-suite/releases/download/v0.5.1/Rust.Suite_0.5.1_aarch64.dmg) | 14.56 MiB |
| Windows x64 | [MSI](https://github.com/BobongKu/rust-suite/releases/download/v0.5.1/Rust.Suite_0.5.1_x64_en-US.msi) | 13.83 MiB |
| Linux x64 | [DEB](https://github.com/BobongKu/rust-suite/releases/download/v0.5.1/Rust.Suite_0.5.1_amd64.deb) | 15.50 MiB |
| macOS (Apple Silicon) | [앱 번들 (.tar.gz)](https://github.com/BobongKu/rust-suite/releases/download/v0.5.1/Rust.Suite_aarch64.app.tar.gz) | 14.10 MiB |

<details>
<summary>v0.5.1 파일별 SHA-256 체크섬 확인</summary>

| 파일명 | SHA-256 |
|---|---|
| `Rust.Suite_0.5.1_aarch64.dmg` | `4dd6da4e315cf3e67f3ba081a208203263c3df47989de24d2790b8abca477b00` |
| `Rust.Suite_0.5.1_x64_en-US.msi` | `d41b4df90b5bcf9ca0eca27e0f90adb088746be035027a4802abe9c30796e13e` |
| `Rust.Suite_0.5.1_amd64.deb` | `bae1b09ec5f9848e729af971ba54503818b85e1b6bd2ad52e3c960406f0ce4cf` |
| `Rust.Suite_aarch64.app.tar.gz` | `978ca5de1e4d7daa83c51912864583d63609e315e6897412d760d591779002c0` |

```sh
# macOS
shasum -a 256 Rust.Suite_0.5.1_aarch64.dmg

# Linux
sha256sum Rust.Suite_0.5.1_amd64.deb
```

```powershell
# Windows
Get-FileHash Rust.Suite_0.5.1_x64_en-US.msi -Algorithm SHA256
```

</details>

macOS 앱은 임시 서명(ad-hoc) 방식으로 배포되며 Windows에서는 게시자 경고가 표시될 수 있습니다. 운영체제별 설치 안내는 [v0.5.1 릴리스 노트](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.1#installation-notes)에서 확인하세요.

## 주요 기능

<details>
<summary>프로토콜 및 도구 상세 사양 보기</summary>

| 영역 | 지원 기능 |
|---|---|
| **시스템 전역 TUN 캡처** | macOS, Windows, Linux의 IPv4 TCP·UDP 트래픽, 프로세스 식별, UDP 443 전달, 인터페이스 경로 복원 |
| **HTTP / WebSocket 프록시** | 통합 `:8080` 리스너(HTTP/1.1, HTTP/2, WebSocket MITM, SOCKS5/4, Direct TLS), 호스트별 동적 TLS CA(`~/.rustsuite/`), OS CA 신뢰 설정 헬퍼, TLS Pass-Through, 업스트림 프록시/SOCKS/DNS 오버라이드, Match & Replace, Pretty/Raw/Hex/Render 뷰어, Inspector, Chrome/Chromium/Edge/Brave 실행 및 브라우저 노이즈 필터 |
| **Non-HTTP TCP 및 20종+ DPI** | Raw TCP Forward, TLS MITM, SOCKS5 리스너, Stream History(PID·`TlsPassThrough` 배지 표시), TCP Repeater, MQTT(v3.1.1/v5.0)·스키마 없는 gRPC/Protobuf·PostgreSQL·MySQL·MongoDB·Redis(RESP)·Memcached·AMQP·STOMP·SMB·SSH·DNS/TCP·LDAP·SMTP/IMAP/POP3/FTP·STUN·MessagePack·JSON-RPC 자동 와이어 시그니처 디섹터 |
| **TCP 자동 복호화 코덱** | 다단계 파이프라인(`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), C->S/S->C 분리 설정, 바이트 맵 시각화, 길이/CRC32/HMAC 자동 재계산, 스트림 상태 유지, 동적 핸드셰이크 키, Rhai 스크립트 훅 |
| **분석 워크벤치** | Target(Attack Surface Overview + 줌 가능 Sitemap Board + 정규화 Endpoints + Auth 매트릭스 및 데이터 플로우), Repeater(SNI 오버라이드, 전송 옵션, 히스토리), Intruder(4종 모드, 페이로드 규칙, Grep), Decoder(62종 연산 + Smart Decode + 엔트로피), Comparer(Words/Bytes/Semantic HTTP), Sequencer(FIPS), Collaborator(OAST), Logger, Organizer |
| **`.rsuite` v2 저장소 및 UX** | 단일 파일 `redb` + LZ4 `.rsuite` v2 디스크 프로젝트(백그라운드 증분 저장, 64바이트 트라이그램 Bloom 검색, 즉시 열기, 온디맨드 본문 지연 로딩, 자동 메모리 오프로딩, 가상화 테이블), 라이트·다크 테마, 네이티브 타이틀바 통합, 프로젝트 저장 상태 표시, 한국어/영어 실시간 전환 |

</details>

<details>
<summary>자세히 보기: TCP 자동 복호화 및 재암호화 코덱 상세 사양</summary>

- **순서 보장 파이프라인**: 암호화, 압축, 인코딩 단계를 리스너별 원하는 순서로 조합하며 양방향 동일 또는 `C->S` / `S->C` 방향별 분리 설정을 지원합니다.
- **패킷 바이트 맵 및 왕복 검증**: 캡처된 실제 패킷에서 프리픽스 헤더, 길이 필드, IV/Nonce, 암호문, 태그/트레일러 바이트 오프셋을 하이라이트하고 저장 전 바이트 단위 재암호화 일치 여부를 검증합니다.
- **프레임 및 무결성 재계산**: 복호화된 페이로드를 수정하면 `u16`/`u32`(BE/LE) 길이 헤더, `CRC32`, `HMAC-SHA256` 트레일러를 자동 재계산합니다.
- **실전 프로토콜 대응**: 패킷별 IV/Nonce 추출(`prepend`, `append`, `offset`, `fixed`), 스트림 암호(`RC4`, `CTR`, `CFB`) 상태 유지, 핸드셰이크 패킷에서 세션 키 동적 추출, 연결별 수동 키 오버라이드, JSON 필드 및 MQTT 페이로드 범위 제한, 기존 히스토리 소급 복호화, 프로파일 저장, 커스텀 **Rhai** 스크립트 지원.

</details>

## 소스에서 빌드

데스크톱 앱을 빌드하려면 Rust 1.95 이상, Node.js 22 이상, 운영체제별 네이티브 빌드 도구가 필요합니다. 저장소 루트에서 웹 UI와 릴리스 실행 파일을 차례로 빌드하세요.

```sh
cd desktop/web
npm ci
npm run build
cd ../src-tauri
cargo build --locked --release --features custom-protocol
```

운영체제별 의존성과 설치 패키지 빌드 과정은 [릴리스 워크플로](.github/workflows/release.yml)에서 확인할 수 있습니다. Rust 테스트는 저장소 루트에서 실행하세요.

```sh
cargo test --manifest-path desktop/src-tauri/Cargo.toml
cargo test --manifest-path core/Cargo.toml
```

## 라이선스 및 법적 고지

- **라이선스**: **GNU AGPL-3.0-or-later**. 전문은 [LICENSE](LICENSE)를 참고하세요.
- **출처 및 상표 비제휴**: 코어 네트워크 라이브러리 모듈(`core/`)에는 [Open Suite](https://github.com/open-web-security/open-suite)(`AGPL-3.0`) 기반 구성 요소가 포함되어 있습니다. 상세 출처, 서드파티 라이선스 및 상표 비제휴 고지는 [NOTICE](NOTICE)를 참고하세요.
- **합법적 점검 전용**: 사전 서면 승인을 받은 합법적 보안 점검, 프로토콜 디버깅 및 연구 목적으로만 사용해야 합니다. 자세한 내용은 [SECURITY.md](SECURITY.md)를 참고하세요.
- **기여 및 변경 이력**: [CONTRIBUTING.md](CONTRIBUTING.md) 및 [CHANGELOG.md](CHANGELOG.md)를 참고하세요.
