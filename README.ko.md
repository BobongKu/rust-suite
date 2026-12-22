<h1 align="center">AI 펜테스트 에이전트, 누&#8288;가 감시하나요?</h1>

<p align="center">
  <a name="rust-suite"></a>
  <strong>Rust Suite로 AI가 보낸 요청을 추적하세요.</strong><br>
  PC TUN을 켜면 도구별 프록시 설정은 필요 없습니다.
</p>

<p align="center">
  <a href="docs/guide.ko.md#어디까지-볼-수-있나요"><img src="docs/assets/capture-paths-ko.svg" width="100%" alt="AI가 실행한 CLI·브라우저와 WSL 2·Docker의 통신 중 PC TUN을 지나는 IPv4 트래픽이 Android AVD에서 별도로 캡처한 통신과 함께 Rust Suite HTTP 히스토리에 표시되는 예시"></a>
</p>

<p align="center">
  <a href="https://bobongku.github.io/rust-suite/#workspace-preview"><strong>설치 없이 체험</strong></a> ·
  <a href="#다운로드"><strong>v0.5.0 다운로드</strong></a> ·
  <a href="docs/guide.ko.md">사용 가이드</a> ·
  <a href="https://bobongku.github.io/rust-suite/">공식 사이트</a> ·
  <a href="README.md">English</a>
</p>

## 허용한 서버는 한 곳, 접속한 서버는 세 곳

[체험판](https://bobongku.github.io/rust-suite/#workspace-preview)의 HTTP 히스토리에서 PID `24503`을 검색하세요. 같은 Python 프로세스가 검색 서버 외에 카탈로그와 대시보드에도 요청을 보냈습니다. `#311`을 열면 대시보드의 `503` 응답 본문까지 확인할 수 있습니다.

[![HTTP 히스토리에서 PID 24503으로 좁힌 요청 다섯 건과 대시보드의 503 응답. 클릭하면 샘플 워크스페이스가 열립니다.](docs/assets/agent-pid-ko.png)](https://bobongku.github.io/rust-suite/#workspace-preview)

## 에이전트가 움직이는 동안

| 확인할 것 | 어디서 보나요? |
| --- | --- |
| <a name="빠른-시작"></a><a name="아키텍처"></a>**프로세스** | [TUN → PC](docs/guide.ko.md#빠른-시작)를 켜고 **모든 PC 앱**에서 PID를 고르세요. **하위 PID 포함**으로 에이전트가 실행한 도구까지 따라갑니다. |
| **WSL 2 · Docker** | [호스트 TUN을 지나는 IPv4 통신](docs/guide.ko.md#어디까지-볼-수-있나요)을 기록합니다. 내부 PID가 보이지 않으면 목적지와 시각을 실행 로그에 대조하세요. |
| <a name="android"></a>**Android AVD** | [시스템 이미지부터 AVD 생성까지](docs/guide.ko.md#android) 앱 안에서 진행하세요. 캡처를 시작하면 PC와 모바일 기록을 구분해 볼 수 있습니다. [기기 만들기 체험](https://bobongku.github.io/rust-suite/?lang=ko&view=avd#workspace-preview) |
| <a name="ai--mcp-연동"></a>**MCP 기록** | [MCP를 연결하면](docs/guide.ko.md#ai--mcp-연동) **AI → 활동**에 도구 호출과 결과가 남습니다. AI가 읽은 요청 ID를 원본과 대조하세요. [활동 기록 체험](https://bobongku.github.io/rust-suite/?lang=ko&view=mcp#workspace-preview) |

ARTEX나 Xint로 점검할 때도 **요청이 어디서 출발하는지** 확인하세요. 원격 서버가 대상과 직접 주고받은 통신은 로컬에 잡히지 않습니다. HTTPS 본문을 프록시로 읽으려면 클라이언트의 CA 신뢰 설정이 필요합니다. [통신 경로 보기](docs/guide.ko.md#아키텍처)

## 다운로드

Rust Suite는 Rust와 Tauri로 만든 오픈소스 데스크톱 프록시입니다. 기록을 로컬 `.rsuite` 파일에 저장하면 다음에 열 때 필요한 본문만 디스크에서 읽습니다.

| [Windows x64](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_x64_en-US.msi) | [macOS arm64](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_aarch64.dmg) | [Linux x64](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_amd64.deb) |
|:---:|:---:|:---:|
| MSI · 13.74 MiB | DMG · 14.33 MiB | DEB · 15.24 MiB |

[설치 안내 및 SHA-256 체크섬](docs/guide.ko.md#다운로드) · [macOS 앱 번들](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_aarch64.app.tar.gz) · [릴리스 노트](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.0) · [소스 빌드](docs/guide.ko.md#소스에서-빌드)

---

<a name="메뉴-사용-가이드"></a><a name="소스에서-빌드"></a>[메뉴 가이드](docs/guide.ko.md#메뉴-사용-가이드) · [프로토콜 사양](docs/guide.ko.md#주요-기능) · [기여](CONTRIBUTING.md) · [변경 이력](CHANGELOG.md) · [AGPL-3.0-or-later](LICENSE) · [출처 및 고지](NOTICE)

본인 소유이거나 명시적인 서면 승인을 받은 환경에서만 사용하세요. [보안 정책](SECURITY.md)
