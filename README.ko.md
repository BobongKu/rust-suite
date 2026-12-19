<a name="rust-suite"></a>

![Rust Suite](docs/assets/rust-suite-wordmark.svg)

# AI 에이전트가 보낸 요청을 열어 보세요

Burp Suite에서 브라우저 요청을 골라 서버 응답을 읽던 방식으로, 에이전트가 실행한 CLI의 통신도 따라가 보세요. Rust Suite는 가상 네트워크 인터페이스(TUN)로 앱별 프록시 설정 없이 IPv4 트래픽을 기록하는 Windows·macOS·Linux용 오픈소스 데스크톱 프록시입니다.

[첫 요청 확인하기](#빠른-시작) · [TUN 동작 원리](#아키텍처) · [AI · MCP 연동](#ai--mcp-연동) · [설치 파일](#다운로드) · [English](README.md)

[![Rust Suite 라이트 테마의 HTTP 히스토리. 영수증 요청을 선택하면 요청과 서버의 JSON 응답이 나란히 보입니다.](docs/assets/readme-http-ko.png)](docs/assets/readme-http-ko.png)

**주문은 접수됐고, 영수증은 아직 준비 중입니다.** 로컬 API를 기록한 화면에서 주문 생성은 `201 Created`, 선택한 영수증 조회는 `409 Conflict`입니다. 응답 본문에는 5초 뒤에 다시 요청하라고 적혀 있습니다.

<a name="아키텍처"></a>

## 에이전트 아래에서 보이는 통신

![위에는 에이전트와 테스트 서버가, 아래에는 그 사이의 IPv4 통신을 기록하는 Rust Suite가 있습니다. 예시 기록은 영수증 조회 요청과 서버의 409 응답입니다.](docs/assets/packet-paths-ko.svg)

에이전트가 CLI나 브라우저에 작업을 맡겨도, 그 도구가 TUN을 통해 내 테스트 서버와 주고받은 통신은 Rust Suite에서 열어 볼 수 있습니다. HTTP·WebSocket과 그 밖의 TCP 연결은 로컬 프록시를 거치고, UDP 데이터그램은 릴레이를 거칩니다.

<details>
<summary><strong>HTTP · 주문 한 건에서 발생한 두 요청 비교하기</strong></summary>

| 로컬 데모에서 보낸 요청 | 서버가 돌려준 응답 |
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

1. **임시 프로젝트 시작**을 선택하고 TUN을 켭니다.
2. 에이전트에게 내 테스트 서버의 HTTP API 하나를 호출하게 합니다.
3. **프록시 → HTTP 히스토리**에서 해당 호스트와 경로를 선택합니다. 요청 옆에 뜬 상태 코드와 응답 본문을 에이전트의 작업 보고와 대조해 보세요.

**테스트 서버 없이도 써볼 수 있습니다.** **UDP → 데이터그램 히스토리 → 테스트 패킷 1건 보내기**를 눌러 보세요. 로컬 소켓 두 개가 `Rust Suite UDP demo`를 주고받으면 19바이트 송신과 19바이트 수신이 각각 한 줄씩 나타납니다. 이 데모는 TUN을 꺼도 동작합니다.

## 사용 예시

- **웹 앱에서 버튼 하나를 눌렀을 때** — 도구 모음의 **브라우저 열기**로 내 앱을 열고 버튼을 누른 뒤, **프록시 → HTTP 히스토리**에서 해당 요청을 찾으세요.
- **실시간 화면이 멈췄을 때** — **프록시 → WebSocket 히스토리**에서 마지막으로 받은 메시지와 그 직전에 클라이언트가 보낸 메시지를 함께 읽어 보세요.
- **배포 뒤에 API 응답이 달라졌을 때** — 두 응답을 **비교기**로 보내면 어느 헤더나 필드, 바이트가 바뀌었는지 확인할 수 있습니다.
- **내일 같은 기록을 다시 보고 싶을 때** — **파일로 저장**을 선택하면 HTTP·WebSocket 히스토리, 메모, 비교 탭이 로컬 `.rsuite` 프로젝트에 함께 저장됩니다.

## AI · MCP 연동

연결한 AI 도우미에게 *“어느 요청에서 409가 났고, 서버는 몇 초 뒤에 다시 요청하라고 했어?”* 하고 물어보세요. 읽기 전용 MCP 연결을 쓰면 도우미가 지금 보고 있는 히스토리에서 답을 찾을 수 있습니다. 어떤 도구를 호출했는지도 **AI** 탭에 남습니다. [지원 클라이언트와 설정 방법](plugin/README.md)

## 다운로드

[v0.4.0 릴리스](https://github.com/BobongKu/rust-suite/releases/tag/v0.4.0)에서 운영체제에 맞는 파일을 내려받으세요. Windows MSI에는 [`90917ea`](https://github.com/BobongKu/rust-suite/commit/90917eac8514fb8d7f63321849f88fe499a309a0)의 TUN 연결 수정이 포함되어 있습니다.

| 플랫폼 | 다운로드 | 크기 | VirusTotal 탐지 (2026-12-19 UTC) |
|---|---|---:|---|
| macOS (Apple Silicon) | [DMG](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_aarch64.dmg) | 13.58 MiB | 공개 보고서 없음 |
| Windows x64 | [MSI](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_x64_en-US.msi) | 12.95 MiB | [62개 엔진 중 0개](https://www.virustotal.com/gui/file/0c9b7de26f3030b3e1dd6473ba3b491b81123aff6b5d057d7f060fe19736408c/detection) |
| Linux x64 | [DEB](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_amd64.deb) | 14.43 MiB | [61개 엔진 중 0개](https://www.virustotal.com/gui/file/1715e5e04a2155f02129d428bc561a35d2dfe30196df1a53739ab8e270f9ad37/detection) |
| macOS (Apple Silicon) | [앱 번들 (.tar.gz)](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_aarch64.app.tar.gz) | 13.11 MiB | 공개 보고서 없음 |

<details>
<summary>v0.4.0 파일별 SHA-256 체크섬 확인</summary>

| 파일명 | SHA-256 |
|---|---|
| `Rust.Suite_0.4.0_aarch64.dmg` | `1d4c231c7af66d5e06273ebbc191211cfa697d1c62a87815b0ce729621c9eedb` |
| `Rust.Suite_0.4.0_x64_en-US.msi` | `0c9b7de26f3030b3e1dd6473ba3b491b81123aff6b5d057d7f060fe19736408c` |
| `Rust.Suite_0.4.0_amd64.deb` | `1715e5e04a2155f02129d428bc561a35d2dfe30196df1a53739ab8e270f9ad37` |
| `Rust.Suite_aarch64.app.tar.gz` | `f2b0f10dfb110fe78bdca228aeeaf9343d072e88910914134f0a637d2f49d1e7` |

```sh
# macOS
shasum -a 256 Rust.Suite_0.4.0_aarch64.dmg

# Linux
sha256sum Rust.Suite_0.4.0_amd64.deb
```

```powershell
# Windows
Get-FileHash Rust.Suite_0.4.0_x64_en-US.msi -Algorithm SHA256
```

</details>

macOS 앱은 임시 서명(ad-hoc) 방식으로 배포되며 Windows에서는 게시자 경고가 표시될 수 있습니다. 운영체제별 설치 안내는 [v0.4.0 릴리스 노트](https://github.com/BobongKu/rust-suite/releases/tag/v0.4.0#installation-notes)에서 확인하세요.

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
