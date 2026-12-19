<div align="center">

<img src="desktop/src-tauri/icons/128x128@2x.png" alt="Rust Suite" width="84" height="84" />

# Rust Suite

**시스템 투명 캡처(TUN), HTTP/2·WebSocket MITM, Non-HTTP TCP 디섹터 및 AI 에이전트 MCP 연동을 갖춘 네이티브 Rust + Tauri v2 보안 프록시 워크벤치.**

[English](README.md) | **한국어**

[![Release](https://img.shields.io/github/v/release/BobongKu/rust-suite?style=flat-square&color=1f2937)](https://github.com/BobongKu/rust-suite/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64%20%7C%20Windows%20x64-1f2937?style=flat-square)](#다운로드)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%20detections-16a34a?style=flat-square)](#다운로드)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-1f2937?style=flat-square)](#소스에서-빌드)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-1f2937?style=flat-square)](LICENSE)

[다운로드](#다운로드) · [아키텍처](#아키텍처) · [사용 예시](#사용-예시) · [주요 기능](#주요-기능) · [AI · MCP 연동](#ai--mcp-연동) · [소스 빌드](#소스에서-빌드)

</div>

<br />

<p align="center">
  <a href="docs/assets/demo.webp"><img src="docs/assets/demo.webp" alt="Rust Suite 워크벤치 실제 UI 데모" width="100%" /></a>
  <br />
  <sub>실제 UI 워크스루: Attack Surface Overview -> Sitemap Board · Endpoint Dossier -> Auth 매트릭스 -> HTTP/2 프록시(다크/라이트) -> Repeater -> 암호화 TCP 자동 복호화 · gRPC 디섹션 -> 멀티스텝 Decoder -> MCP 호출 히스토리.</sub>
</p>

---

## 다운로드

설치 파일은 공개 소스에서 [GitHub Actions](.github/workflows/release.yml)를 통해 투명하게 빌드되며 [GitHub Releases](https://github.com/BobongKu/rust-suite/releases/latest)에서 내려받을 수 있습니다.

| 플랫폼 | 설치 파일 (v0.4.0) |
|---|---|
| macOS Apple Silicon | [DMG](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_aarch64.dmg) |
| Windows x64 | [MSI](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_x64_en-US.msi) |
| Linux x64 | [DEB](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_amd64.deb) |

이전 릴리스:

| 플랫폼 | 아키텍처 | 설치 파일 (`v0.3.0`) | 용량 | VirusTotal 검증 |
|---|---|---|---|---|
| **macOS** | Apple Silicon (`arm64`) | [`Rust.Suite_0.3.0_aarch64.dmg`](https://github.com/BobongKu/rust-suite/releases/download/v0.3.0/Rust.Suite_0.3.0_aarch64.dmg) | 13.4 MB | [**0 / 59 안전 (미탐지)**](https://www.virustotal.com/gui/file/43f056c027cd26690185b937548c9c2a6c70e442ae86ef630a12d08f2042c2a3) |
| **Windows** | 64비트 (`x64`) | [`Rust.Suite_0.3.0_x64_en-US.msi`](https://github.com/BobongKu/rust-suite/releases/download/v0.3.0/Rust.Suite_0.3.0_x64_en-US.msi) | 12.8 MB | [**0 / 62 안전 (미탐지)**](https://www.virustotal.com/gui/file/a3b2c930ffcf774e1f2716df0c332aa86c15369fdbaf5b0fb5232ff82d00d095) |

<details>
<summary>SHA-256 체크섬 및 VirusTotal 검증 상세 보기 (v0.3.0)</summary>

모든 릴리즈 바이너리는 태그된 공개 소스(`v0.3.0` = `0d09756`)에서 GitHub 호스팅 러너로 직접 빌드됩니다. macOS·Windows 공식 설치 파일 모두 VirusTotal 검사에서 **악성 탐지 0건**을 확인했습니다.

| 파일명 | SHA-256 |
|---|---|
| `Rust.Suite_0.3.0_aarch64.dmg` | `43f056c027cd26690185b937548c9c2a6c70e442ae86ef630a12d08f2042c2a3` |
| `Rust.Suite_0.3.0_x64_en-US.msi` | `a3b2c930ffcf774e1f2716df0c332aa86c15369fdbaf5b0fb5232ff82d00d095` |
| `Rust.Suite_aarch64.app.tar.gz` | `e127e8400063e5c7d9e678ca11738c055e41938f94294b2cbd8228de6f744e94` |

```sh
# macOS
shasum -a 256 Rust.Suite_0.3.0_aarch64.dmg

# Windows (PowerShell)
Get-FileHash Rust.Suite_0.3.0_x64_en-US.msi -Algorithm SHA256
```

</details>

> **첫 실행 OS 경고 안내 (미공증 오픈소스 빌드):** 초기 릴리스는 유료 Apple Developer ID 공증 및 EV 코드 서명 인증서 없이 빌드되어 OS 경고가 표시될 수 있습니다. 위에 링크한 v0.3.0 설치 파일의 VirusTotal 결과는 탐지 0건입니다.
> - **macOS (Apple Silicon `arm64`):** `Rust Suite.app`을 `/Applications`에 복사한 뒤 터미널에서 격리 속성을 한 번만 해제하세요:
>   ```sh
>   xattr -cr "/Applications/Rust Suite.app"
>   ```
> - **Windows (`x64`):** SmartScreen 경고 창에서 **추가 정보 -> 실행**을 선택하세요.
> - **시스템 전역 TUN 캡처 안내:** 투명 캡처(TUN)는 macOS `utun`(관리자 권한 프롬프트) 및 Windows `Wintun 0.14.1`(UAC 권한 상승)을 사용하며, IPv4 TCP와 UDP를 처리합니다. IPv6는 기존 OS 경로를 사용하며 TUN으로 들어온 IPv4 ping에는 전달 불가 오류를 반환합니다.

### 빠른 시작
1. **세션 열기**: 임시 세션으로 바로 시작하거나 단일 파일 `redb` + LZ4 기반 `.rsuite` v2 디스크 프로젝트를 생성합니다.
2. **트래픽 캡처**: 내장 **프록시 브라우저** 또는 **프록시 터미널**을 실행하거나, 하단 상태바에서 **시스템 전역 TUN 캡처**를 켜서 OS 전체 HTTP/HTTPS 및 Non-HTTP TCP 트래픽을 프로세스(PID) 단위로 캡처합니다.
3. **AI 에이전트 연동 (선택)**: **AI** 탭에서 Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, DSH를 클릭 한 번으로 연결합니다.

---

## 핵심 특징

- **네이티브 Rust, JVM 불필요**: Rust + Tauri v2 + 시스템 WebView 기반 단일 데스크톱 바이너리로 즉시 기동하며 메모리 점유가 낮습니다(약 150 MB RAM).
- **시스템 전역 투명 캡처 (TUN)**: macOS(`utun`) 및 Windows(`Wintun 0.14.1`)에서 유저스페이스 `smoltcp` TCP/IP 스택으로 IPv4 TCP·UDP 트래픽을 처리합니다. 연결별 프로세스(PID) 식별, UDP 443 전달, TUN 재시작 없는 실시간 `Bypass LLM APIs` 토글, TCP 히스토리 내 `TlsPassThrough` 가시화 및 정상 종료 시 앱이 추가한 `/1` 분할 라우트 정리을 지원합니다.
- **HTTP를 넘어 20종+ 프로토콜 DPI까지**: 통합 `:8080` 리스너에서 HTTP/1.1·HTTP/2·WebSocket·SOCKS5·SOCKS4·RS-TUN/1·Direct TLS를 처리하며, MQTT(v3.1.1/v5.0), 스키마 없는 gRPC/Protobuf, PostgreSQL, MySQL, MongoDB, Redis(RESP), Memcached, AMQP, STOMP, SMB, SSH, DNS/TCP, LDAP, SMTP/IMAP/POP3/FTP, STUN, MessagePack, JSON-RPC 자동 와이어 시그니처 디섹터와 리스너별 자동 복호화/재암호화 코덱을 내장합니다.
- **단일 파일 `redb` + LZ4 `.rsuite` v2 저장소**: 64바이트 트라이그램 Bloom 필터 기반 검색, 백그라운드 증분 저장, RAM 점유 없는 즉시 열기, 온디맨드 본문 지연 로딩, 메모리 한도 초과 시 무손실 오프로딩 및 가상화 테이블을 제공하며 클라우드 전송이나 텔레메트리가 전혀 없습니다.
- **원클릭 AI 에이전트 플러그인 브리지 & 내장 MCP (48개 도구)**: 루프백 Streamable HTTP / SSE MCP 서버(`127.0.0.1:9877`, 6개 프로파일 · 48개 도구, 기본 비활성화)와 함께 Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, DSH 8종 클라이언트에 원클릭 설정 동기화 및 번들 스킬 3종(`plugin/`)을 제공합니다. 셸 설정 파일(`~/.zshenv`, `~/.curlrc`, `~/.bashrc`)을 건드리지 않으며 Bearer 인증, 시크릿 마스킹, IPI 정제, Read-Only 안전 가드, 실시간 Activity History 감사 로그를 지원합니다.

---

## 아키텍처

Rust Suite는 **AI 에이전트 아래 OS TUN 레이어**(`macOS utun` · `Windows Wintun`)에서 동작합니다. TUN으로 라우팅된 IPv4 TCP 연결을 `HTTP_PROXY` 설정 여부와 무관하게 프로세스(PID) 단위로 투명 수집하며, **실시간 `Bypass LLM APIs`** 로 에이전트의 LLM 통신은 끊김 없이 우회하고, 수집·복호화된 트래픽은 **로컬 MCP(`:9877`)** 를 통해 구조화된 컨텍스트로 다시 에이전트에 피드백합니다.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ai-tun-architecture-ko.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/ai-tun-architecture-ko-light.png" />
  <img src="docs/assets/ai-tun-architecture-ko.png" alt="모든 AI 에이전트 아래에서 HTTP 및 TCP 행동을 투명 수집하는 Rust Suite 아키텍처" width="100%" />
</picture>

---

## 사용 예시

### Attack Surface 인텔리전스 및 Sitemap Board
HTTP, WebSocket, GraphQL, MQTT, gRPC 트래픽을 정규화 엔드포인트, 파라미터 스키마, 기술 스택, 권한별 응답 매트릭스, 크로스 엔드포인트 데이터 플로우로 자동 구조화해 사람의 시각 탐색과 AI(MCP) 참조를 동시에 지원합니다.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/attack-surface.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/attack-surface-light.png" />
  <img src="docs/assets/attack-surface.png" alt="Rust Suite Attack Surface Overview" width="100%" />
</picture>

### HTTP/2 프록시 히스토리 및 Inspector
통합 타이틀바와 무채색 중심의 라이트/다크 워크벤치에서 HTTP/1.1, HTTP/2 및 WebSocket 트래픽을 캡처하고 Pretty/Raw/Hex/Render 뷰어와 구조화된 Inspector로 즉시 분석합니다.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/proxy.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/proxy-light.png" />
  <img src="docs/assets/proxy.png" alt="Rust Suite Proxy HTTP History and Inspector" width="100%" />
</picture>

### Non-HTTP TCP 프록시 및 실시간 자동 복호화
MQTT, gRPC 및 암호화된 바이너리 트래픽(`hts.finance.internal:9100`)이 섞인 단일 스트림 화면입니다. `#4` 패킷의 2바이트 길이 헤더와 XOR 페이로드가 실시간 복호화되어 JSON과 Hex 뷰로 동시에 표시되며, 수정 시 프레임 길이까지 맞춰 자동 재암호화됩니다.

<a href="docs/assets/tcp-stream.png"><img src="docs/assets/tcp-stream.png" alt="Non-HTTP TCP Proxy with Live Auto-Decryption" width="100%" /></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/attack-surface-board.png"><img src="docs/assets/attack-surface-board.png" alt="Attack Surface Sitemap Board 및 Endpoint Dossier" width="100%" /></a>
      <br />
      <strong>Sitemap Board 및 Endpoint Dossier</strong><br />
      <sub>도메인·경로 클러스터 단위로 줌 탐색하는 보드와 우측 슬라이드 Dossier에서 파라미터·응답 필드·주체별 응답을 확인하고 Repeater/Intruder로 즉시 전송합니다.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/tcp-grpc.png"><img src="docs/assets/tcp-grpc.png" alt="gRPC and Protobuf Wire-Format Dissection" width="100%" /></a>
      <br />
      <strong>gRPC / Protobuf 와이어 디섹션</strong><br />
      <sub><code>.proto</code> 파일 없이 실시간 5바이트 gRPC 프레임(<code>grpc.openbank.test:443</code>)을 <code>length_delimited</code>, <code>varint</code>, <code>zigzag</code> 필드로 구조화해 파싱합니다.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/decoder.png"><img src="docs/assets/decoder.png" alt="Multi-Step Decoder Recipe" width="100%" /></a>
      <br />
      <strong>멀티스텝 디코더 (62종 연산)</strong><br />
      <sub>URL 인코딩된 세션 토큰에 <code>URL Decode -> JWT Decode</code> 레시피를 연결해 Header, Payload 클레임, Signature를 한 번에 추출합니다.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/mcp-history.png"><img src="docs/assets/mcp-history.png" alt="Native MCP Server Activity History" width="100%" /></a>
      <br />
      <strong>내장 MCP 서버 및 호출 히스토리</strong><br />
      <sub>AI 도구 호출 내역(<code>list_proxy_history</code>, <code>send_to_repeater</code>)을 실시간 기록하며, Read-Only 정책 활성화 시 <code>send_http_request</code> 호출을 차단합니다.</sub>
    </td>
  </tr>
</table>

---

## 주요 기능

| 영역 | 지원 기능 |
|---|---|
| **시스템 전역 TUN 캡처** | macOS(`utun`)·Windows(`Wintun 0.14.1`) 유저스페이스 `smoltcp` 투명 캡처, 연결별 프로세스(PID) 식별, LUID / 인터페이스 범위 `/1` 분할 라우트 및 Pipe-EOF 워치독, UDP 443 전달, 실시간 `Bypass LLM APIs` 토글(RFC 793 RST), TCP 히스토리 내 `TlsPassThrough` 배지 가시화, 원클릭 프록시 터미널 및 프록시 브라우저 실행 |
| **HTTP / WebSocket 프록시** | 통합 `:8080` 리스너(HTTP/1.1, HTTP/2, WebSocket MITM, SOCKS5/4, Direct TLS), 호스트별 동적 TLS CA(`~/.rustsuite/`), OS CA 신뢰 설정 헬퍼, TLS Pass-Through, 업스트림 프록시/SOCKS/DNS 오버라이드, Match & Replace, Pretty/Raw/Hex/Render 뷰어, Inspector, Chrome/Chromium/Edge/Brave 실행 및 브라우저 노이즈 필터 |
| **Non-HTTP TCP 및 20종+ DPI** | Raw TCP Forward, TLS MITM, SOCKS5 리스너, Stream History(PID·`TlsPassThrough` 배지 표시), TCP Repeater, MQTT(v3.1.1/v5.0)·스키마 없는 gRPC/Protobuf·PostgreSQL·MySQL·MongoDB·Redis(RESP)·Memcached·AMQP·STOMP·SMB·SSH·DNS/TCP·LDAP·SMTP/IMAP/POP3/FTP·STUN·MessagePack·JSON-RPC 자동 와이어 시그니처 디섹터 |
| **TCP 자동 복호화 코덱** | 다단계 파이프라인(`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), C->S/S->C 분리 설정, 바이트 맵 시각화, 길이/CRC32/HMAC 자동 재계산, 스트림 상태 유지, 동적 핸드셰이크 키, Rhai 스크립트 훅 |
| **분석 워크벤치** | Target(Attack Surface Overview + 줌 가능 Sitemap Board + 정규화 Endpoints + Auth 매트릭스 및 데이터 플로우), Repeater(SNI 오버라이드, 전송 옵션, 히스토리), Intruder(4종 모드, 페이로드 규칙, Grep), Decoder(62종 연산 + Smart Decode + 엔트로피), Comparer(Words/Bytes/Semantic HTTP), Sequencer(FIPS), Collaborator(OAST), Logger, Organizer |
| **`.rsuite` v2 저장소 및 UX** | 단일 파일 `redb` + LZ4 `.rsuite` v2 디스크 프로젝트(백그라운드 증분 저장, 64바이트 트라이그램 Bloom 검색, 즉시 열기, 온디맨드 본문 지연 로딩, 자동 메모리 오프로딩, 가상화 테이블), 라이트/다크 8종 테마, 네이티브 타이틀바 통합, 프로젝트 저장 상태 표시, 한국어/영어 실시간 전환 |

<details>
<summary>자세히 보기: TCP 자동 복호화 및 재암호화 코덱 상세 사양</summary>

- **순서 보장 파이프라인**: 암호화, 압축, 인코딩 단계를 리스너별 원하는 순서로 조합하며 양방향 동일 또는 `C->S` / `S->C` 방향별 분리 설정을 지원합니다.
- **패킷 바이트 맵 및 왕복 검증**: 캡처된 실제 패킷에서 프리픽스 헤더, 길이 필드, IV/Nonce, 암호문, 태그/트레일러 바이트 오프셋을 하이라이트하고 저장 전 바이트 단위 재암호화 일치 여부를 검증합니다.
- **프레임 및 무결성 재계산**: 복호화된 페이로드를 수정하면 `u16`/`u32`(BE/LE) 길이 헤더, `CRC32`, `HMAC-SHA256` 트레일러를 자동 재계산합니다.
- **실전 프로토콜 대응**: 패킷별 IV/Nonce 추출(`prepend`, `append`, `offset`, `fixed`), 스트림 암호(`RC4`, `CTR`, `CFB`) 상태 유지, 핸드셰이크 패킷에서 세션 키 동적 추출, 연결별 수동 키 오버라이드, JSON 필드 및 MQTT 페이로드 범위 제한, 기존 히스토리 소급 복호화, 프로파일 저장, 커스텀 **Rhai** 스크립트 지원.

</details>

---

## AI · MCP 연동

Rust Suite의 **AI** 탭에서 클릭 한 번으로 로컬 MCP 서버(`127.0.0.1:9877/mcp`, 레거시 SSE는 `/sse`)를 시작하고 **Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, DSH** 8종 AI 클라이언트에 Streamable HTTP 엔드포인트, Bearer 토큰, 번들 에이전트 스킬 3종(`rust-suite-triage`, `rust-suite-tcp-codec`, `rust-suite-browser-verify`)을 자동 동기화할 수 있습니다. 사용자의 셸 설정 파일(`~/.zshenv`, `~/.curlrc`, `~/.bashrc`)은 수정하지 않습니다.

프로파일별 도구 제한(`?profile=core|surface|web|tcp|browser|full`), 통합 시크릿 마스킹(`redact_secrets`), 비신뢰 텍스트 프롬프트 인젝션(IPI) 정제, Read-Only 안전 가드를 기본 지원합니다. 크로스 에이전트 플러그인 매니페스트 구조는 [`plugin/README.md`](plugin/README.md)를 참고하세요.

```json
{
  "mcpServers": {
    "rust-suite": {
      "url": "http://127.0.0.1:9877/mcp?profile=core",
      "headers": {
        "Authorization": "Bearer <AI-탭에서-확인한-토큰>"
      }
    }
  }
}
```
*(AI 탭에서 Bearer 토큰 인증을 비활성화한 경우 `headers` 항목은 생략할 수 있습니다.)*

<details>
<summary>MCP 전체 도구 목록 보기 (48개: Read 31 / Write 11 / Active 6)</summary>

| 권한 분류 | 개수 | 제공 도구 |
|---|---|---|
| **Read** | 31 | `get_proxy_status`, `list_proxy_history`, `get_http_message`, `search_http_traffic`, `get_site_map`, `list_scope_rules`, `list_ws_history`, `list_organizer_items`, `list_issues`, `decoder_transform`, `decoder_smart_decode`, `decoder_recipe`, `decoder_analyze`, `list_tcp_history`, `get_tcp_packet`, `inspect_binary_payload`, `list_tcp_listeners`, `build_protocol_packet`, `get_tcp_codec`, `decrypt_tcp_payload`, `browser_status`, `browser_list_tabs`, `browser_get_page_info`, `browser_screenshot`, `browser_get_storage`, `get_attack_surface_overview`, `query_attack_surface`, `get_endpoint_dossier`, `get_auth_matrix`, `get_data_flows`, `discover_tools` |
| **Write** | 11 | `update_entry_note`, `add_organizer_item`, `delete_organizer_item`, `set_scope_rules`, `send_to_repeater`, `send_to_intruder`, `save_project`, `manage_tcp_listener`, `browser_launch`, `browser_manage_tabs`, `annotate_attack_surface` |
| **Active** | 6 | `send_http_request`, `tcp_send_packet`, `set_intercept`, `browser_navigate`, `browser_interact`, `browser_eval_js` *(기본 비활성화)* |

</details>

---

## 소스에서 빌드

**Rust 1.95+**, **Node.js 22+**, **Tauri CLI v2**(`cargo install tauri-cli --version "^2"`), 운영체제별 빌드 도구(macOS: Xcode Command Line Tools, Windows: Visual Studio C++ Build Tools + WebView2)가 필요합니다.

```sh
# 1. 프론트엔드 번들 빌드
cd desktop/web && npm ci && npm run build

# 2. 개발 모드 실행
cd ../src-tauri && cargo tauri dev

# 3. 운영체제 네이티브 설치 패키지 빌드 (macOS .dmg/.app, Windows .exe/.msi)
cargo tauri build
```

테스트 실행:

```sh
cargo test --manifest-path desktop/src-tauri/Cargo.toml
cargo test --manifest-path core/Cargo.toml
```

---

## 라이선스 및 법적 고지

- **라이선스**: **GNU AGPL-3.0-or-later**. 전문은 [LICENSE](LICENSE)를 참고하세요.
- **출처 및 상표 비제휴**: 코어 네트워크 라이브러리 모듈(`core/`)에는 [Open Suite](https://github.com/open-web-security/open-suite)(`AGPL-3.0`) 기반 구성 요소가 포함되어 있습니다. 상세 출처, 서드파티 라이선스 및 상표 비제휴 고지는 [NOTICE](NOTICE)를 참고하세요.
- **합법적 점검 전용**: 사전 서면 승인을 받은 합법적 보안 점검, 프로토콜 디버깅 및 연구 목적으로만 사용해야 합니다. 자세한 내용은 [SECURITY.md](SECURITY.md)를 참고하세요.
- **기여 및 변경 이력**: [CONTRIBUTING.md](CONTRIBUTING.md) 및 [CHANGELOG.md](CHANGELOG.md)를 참고하세요.
