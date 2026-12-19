# Rust Suite

[English](README.md)

**에이전트는 테스트를 통과했다고 합니다. 서버는 뭐라고 답했을까요?**

Burp Suite에서 브라우저가 보낸 요청을 열어 보던 방식으로, AI 에이전트가 내 테스트 서버와 주고받은 통신을 살펴보세요. Rust Suite는 macOS·Windows·Linux용 오픈소스 데스크톱 프록시입니다. 가상 네트워크 인터페이스(TUN) 덕분에 CLI나 데스크톱 앱마다 프록시를 설정할 필요 없이 IPv4 통신을 받아올 수 있습니다. 기록을 열면 어느 API를 호출했고 어떤 응답이 돌아왔는지 직접 읽을 수 있습니다.

## 아키텍처

궁금한 경로의 그림을 펼치고, 읽어 볼 메시지를 골라 보세요. 그림 가운데 밝은 영역이 내 컴퓨터에서 Rust Suite가 처리하는 구간입니다.

<details>
<summary><strong>HTTP · 주문은 정말 접수됐을까?</strong><br><picture><img src="docs/assets/packet-path-http.svg" width="660" alt="에이전트 → TUN → 로컬 HTTP 프록시 → 주문 API" /></picture></summary>

로컬 주문 API 예시에서는 **프록시 → HTTP 히스토리**에 요청 두 건이 남습니다. 영수증이 열리지 않은 이유는 어느 쪽에서 알 수 있을까요?

<details>
<summary>주문 생성 요청 열기</summary>

`POST /api/checkout`의 응답은 **201 Created**입니다. 서버가 주문을 접수했습니다. 영수증은 별도 요청으로 가져옵니다.

</details>
<details>
<summary>영수증 요청 열기</summary>

`GET /api/orders/42/receipt`의 응답은 **409 Conflict**입니다. 본문의 `receipt_pending`은 영수증을 준비 중이라는 뜻입니다. 서버는 5초 뒤에 다시 요청하라고 안내합니다. [앱에서 이 응답이 보이는 모습](docs/assets/readme-http-ko.png)

</details>
</details>

<details>
<summary><strong>TCP · 이 연결에서 누가 답을 보냈을까?</strong><br><picture><img src="docs/assets/packet-path-tcp.svg" width="660" alt="앱 → TUN → 로컬 프록시 → TCP 서버" /></picture></summary>

TUN으로 들어온 일반 TCP 연결은 로컬 프록시를 거칩니다. **TCP → 스트림 히스토리**를 열면 한 연결에서 양쪽이 보낸 바이트를 따라갈 수 있습니다. 내장 MQTT 데모는 프록시의 SOCKS5 리스너를 통해 로컬에서 이 대화를 재현합니다.

<details>
<summary>클라이언트가 보낸 메시지 읽기</summary>

데모 클라이언트가 `rustsuite/demo/ping` 토픽에 메시지를 보냅니다. MQTT PUBLISH 메시지 안에 토픽과 본문이 함께 들어 있습니다.

</details>
<details>
<summary>서버가 돌려준 메시지 읽기</summary>

로컬 서버는 `rustsuite/demo/ack` 토픽으로 답합니다. 같은 연결의 반대 방향을 열면 JSON 본문에서 `"status":"captured"`를 읽을 수 있습니다.

</details>
</details>

<details>
<summary><strong>UDP · 보낸 데이터그램이 돌아왔을까?</strong><br><picture><img src="docs/assets/packet-path-udp.svg" width="660" alt="앱 → TUN → UDP 릴레이 → 상대 서버" /></picture></summary>

TUN은 데이터그램을 UDP 릴레이로 전달합니다. 상대가 답하면 릴레이를 거쳐 앱으로 돌아옵니다. **UDP → 데이터그램 히스토리**에는 두 방향이 각각 한 건씩 기록됩니다.

<details>
<summary>보낸 데이터그램 열기</summary>

내장 루프백 예시의 **전송 완료** 행에는 `Rust Suite UDP demo`라는 19바이트 메시지가 보입니다. 클라이언트가 무엇을 보냈는지 여기에서 확인합니다.

</details>
<details>
<summary>돌아온 데이터그램 열기</summary>

**수신 완료** 행에는 로컬 에코 소켓이 돌려준 같은 19바이트가 보입니다. 두 행을 함께 보면 왕복이 확인됩니다. 이 예시는 TUN을 끈 상태에서도 실행할 수 있습니다.

</details>
</details>

그림은 TUN을 거쳐 기록되는 통신의 경로입니다. IPv6는 운영체제의 기존 경로를 따르며, **LLM · IDE API 제외** 설정에 해당하는 연결은 프록시 히스토리를 거치지 않고 직접 연결될 수 있습니다.

## 빠른 시작

에이전트의 통신을 보려면 임시 프로젝트를 열고 TUN을 켜세요. 에이전트에게 내 테스트 서버의 HTTP API 하나를 호출하게 한 뒤, **프록시 → HTTP 히스토리**에서 해당 호스트와 경로를 찾으세요. 응답 본문을 열어 에이전트가 보고한 내용과 대조할 수 있습니다.

내 컴퓨터 안에서 먼저 한 번 왕복해 보려면 내장 UDP 데모를 사용하세요.

1. Rust Suite를 열고 **임시 프로젝트 시작**을 선택합니다.
2. **UDP → 데이터그램 히스토리**에서 **테스트 패킷 1건 보내기**를 누릅니다.
3. **전송 완료**와 **수신 완료**가 한 줄씩 나타납니다. 둘 중 하나를 선택하면 `127.0.0.1`로 보냈다가 돌려받은 19바이트 메시지 `Rust Suite UDP demo`를 읽을 수 있습니다.

내 웹 앱을 살펴보려면 도구 모음의 **브라우저 열기**를 누르세요. 열린 브라우저에서 앱을 열고 버튼 하나를 누른 뒤, **프록시 → HTTP 히스토리**에서 해당 요청을 선택하면 응답을 읽을 수 있습니다.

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

## 사용 예시

| 앱에서 겪는 문제 | Rust Suite에서 살펴볼 곳 |
|---|---|
| API는 정상인데 실시간 화면이 갱신되지 않을 때 | **프록시 → WebSocket 히스토리**에서 마지막으로 받은 메시지와 그 직전에 클라이언트가 보낸 메시지를 확인합니다. |
| 데스크톱 앱이 응답을 기다리다 시간이 초과될 때 | 연속된 데이터 흐름은 **TCP**, 개별 데이터그램은 **UDP**에서 확인합니다. TUN을 켜면 기록에 송수신 방향과 상대 주소가 표시되고, 식별 가능한 경우 프로세스도 함께 보입니다. |
| 배포 전후에 같은 API가 다르게 동작할 때 | 두 응답을 **비교기**로 보냅니다. HTTP 구조를 비교하거나 바이트 단위로 본문이 달라진 지점을 찾을 수 있습니다. |

**파일로 저장**을 선택하면 HTTP·WebSocket 히스토리, 메모, 비교 탭을 로컬 `.rsuite` 프로젝트에 보관할 수 있습니다.

<details>
<summary>워크벤치 둘러보기 (애니메이션)</summary>

![Rust Suite 워크벤치 사용 화면을 담은 애니메이션](docs/assets/demo.webp)

</details>

## AI · MCP 연동

읽기 전용 MCP 연결을 쓰면 프로젝트에 기록된 통신에 대해 AI 도우미에게 물어볼 수 있습니다. 위 주문 예시라면 “어느 요청에서 409가 났고, 응답 본문에는 뭐라고 적혀 있어?”처럼 질문할 수 있습니다.

**AI** 탭에서 연결을 관리하고 도구 호출 기록을 확인할 수 있습니다. [지원 클라이언트와 설정 방법](plugin/README.md).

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
