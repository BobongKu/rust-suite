<div align="center">

<img src="desktop/src-tauri/icons/128x128@2x.png" alt="" width="64" height="64" />

# Rust Suite

**버튼을 눌렀을 때, 내 앱은 어떤 요청을 보냈을까요?**

Rust Suite는 macOS·Windows·Linux용 오픈소스 데스크톱 프록시입니다. HTTP 요청과 WebSocket 메시지부터 TCP 스트림과 UDP 데이터그램까지 앱이 주고받은 데이터를 확인할 수 있습니다.

**[v0.4.0 다운로드](#다운로드)** · [테스트 패킷 보내기](#빠른-시작) · [AI · MCP 연동](#ai--mcp-연동) · [English](README.md)

</div>

[![Rust Suite HTTP 히스토리. 주문 생성은 201로 성공했고, 선택한 영수증 요청의 409 응답과 JSON 본문이 보인다.](docs/assets/readme-http-ko.png)](docs/assets/readme-http-ko.png)

로컬 주문 API 예시입니다. 주문 생성은 `201 Created`로 성공했는데 영수증은 왜 열리지 않을까요? 영수증 요청을 선택하면 `409 Conflict` 응답이 보입니다. 본문에는 영수증을 준비하는 중이니(`receipt_pending`) 5초 뒤에 다시 요청하라고 적혀 있습니다.

## 빠른 시작

먼저 내 컴퓨터 안에서 패킷을 한 번 주고받아 보세요. 내장 UDP 데모는 TUN이 꺼진 상태에서도 동작합니다.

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

## 아키텍처

TUN은 데스크톱 앱의 IPv4 트래픽을 워크벤치로 전달합니다. Rust Suite는 TCP 스트림과 UDP 데이터그램을 각각 처리하며, IPv6는 운영체제의 기존 경로를 따릅니다.

<details>
<summary>TUN 아키텍처 그림 보기</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ai-tun-architecture-ko.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/ai-tun-architecture-ko-light.png" />
  <img src="docs/assets/ai-tun-architecture-ko.png" alt="모든 AI 에이전트 아래에서 HTTP 및 TCP 행동을 투명 수집하는 Rust Suite 아키텍처" width="100%" />
</picture>

</details>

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
