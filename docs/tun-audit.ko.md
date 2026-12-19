# Rust Suite TUN 전수조사

## Windows·Linux 0.4.0 UDP 프로세스 식별

Windows는 IP Helper의 UDP 엔드포인트 표에서 로컬 주소·포트에 일치하는 PID를 찾는다. Linux는 같은 네트워크 네임스페이스의 UDP 소켓 표에서 로컬 주소·포트와 연결된 상대를 확인한 뒤 소켓 inode를 프로세스의 파일 디스크립터와 대조한다. 두 플랫폼 모두 패킷 묶음마다 새로 조회한다. 여러 소유자가 가능하거나 닫힌 소켓이면 미확인으로 표시한다. Windows에서 WSL2 NAT 트래픽을 캡처해도 게스트 내부 PID를 제공하지는 않는다.

| 환경 | 확인한 동작 |
| --- | --- |
| Windows x64 | 실제 연결형·비연결형 UDP 소켓의 소유 PID와 종료 후 조회 결과를 확인했다. 설치 패키지의 앱에서 UDP 세 탭을 열고 데모 송·수신 기록에 앱 이름과 PID가 표시되는 것을 확인했다. 관리자 승인 후 0.4.0 NSIS에서 추출한 앱으로 Wintun을 실행했다. TUN 주소에서 보낸 TCP·UDP DNS 질의가 모두 응답을 받았다. UDP 송신·수신 기록 두 건 모두 테스트 클라이언트 `node`의 실제 PID `20864`와 일치했다. 정상 중지 후 두 분할 경로가 정리됐고 검사 대상 IPv4 경로가 시작 전 상태로 복원됐다. |
| Ubuntu 24.04 x86-64 (WSL2) | DEB에 포함된 앱을 실행했다. 격리된 두 네트워크 네임스페이스에서 패키지의 헬퍼로 커널 TUN을 열고 TCP·UDP를 왕복했다. UDP 송·수신 기록의 이름과 PID가 실제 Python 클라이언트와 일치했다. 실행 중 한쪽 분할 경로를 제거하자 헬퍼가 원인을 보고하고 종료했고 IPv4 경로표가 원래대로 돌아왔다. |

Windows MSI와 Ubuntu DEB에 포함된 앱의 시작 화면에서 `v0.4.0`을 확인했다. Ubuntu 앱에서도 임시 프로젝트를 열고 UDP 데모를 실행해 화면에 소유자 이름과 PID가 표시된 것을 확인했다. 공통 UI 테스트 118건, Windows 데스크톱·코어 단위 테스트 149건·27건, Linux 데스크톱·코어 단위 테스트 147건·26건이 통과했다. 두 플랫폼에서 기본 설정상 제외되는 Chromium 통합 테스트는 각각 1건이다.

## macOS 0.4.0 Apple Silicon 실기 검증

macOS 27.0.1의 Wi-Fi에서 검사했다. 실행 중에도 `utun`의 두 IPv4 분할 경로와 물리 인터페이스의 두 송신 경로를 확인하도록 수정했다. 같은 인터페이스에서 게이트웨이가 바뀌거나 필요한 경로가 사라지면 헬퍼가 중지되고 앱에 원인이 표시된다. 종료 시에는 `utun`을 먼저 닫고 물리 경로를 정리할 때까지 경로 기록 파일의 잠금을 유지한다.

| 검사 | 결과 |
| --- | --- |
| 릴리스 앱에서 설치·시작 | 임시 프로젝트의 UDP 탭에서 TUN을 설치하고 실행했다. `utun4`가 생성됐다. 터널 주소 `10.198.0.1`에서 보낸 TCP·UDP DNS 질의가 모두 응답을 받았다. 프록시 환경 설정을 끈 HTTP 클라이언트도 같은 주소에서 예제 페이지 본문을 받았다. 앱 종료 후 기본 경로와 관리 대상 경로가 검사 전과 일치했다. |
| 상태와 UDP 히스토리 | 별도 세션에서 앱 명령으로 설치·시작·중지·제거했다. 앱이 검사 소켓의 UDP 송신과 수신을 모두 기록했다. 물리 인터페이스와 터널에 각각 두 개의 `/1` 경로가 있는지, 일반 소켓에서 두 주소 대역이 모두 터널을 선택하는지 확인했다. |
| UDP 프로세스 식별 | 관리자 헬퍼가 macOS UDP 소켓 테이블에서 양 끝 주소와 포트에 맞는 PID를 조회한다. `dig`와 Python이 같은 터널 주소·포트를 차례로 사용해 DNS를 질의했을 때, 앱 히스토리의 송신과 응답 네 건 모두 실제 실행한 프로세스의 이름·PID와 일치했다. 두 Python 프로세스가 포트를 동시에 공유한 경우에는 송신과 응답 모두 소유자를 미확인으로 남겼다. 이미 닫힌 소켓이나 기존 기록에도 프로세스를 추정해 붙이지 않는다. |
| 실행 중 경로 소실 | 앱이 설치한 `128.0.0.0/1` 터널 경로 하나를 삭제했다. 앱이 누락된 경로 오류와 중지 상태를 보고했고 나머지 경로도 정리됐다. 동일 인터페이스의 게이트웨이 변경은 라우팅 테이블 단위 테스트로 검사했다. |
| 헬퍼 강제 종료와 재시작 | 검사 세션의 헬퍼를 `SIGKILL`로 종료했다. 앱이 연결 끊김을 보고하고 물리 인터페이스에는 앱이 기록한 경로 두 개가 남았다. 같은 앱에서 TUN을 다시 시작하자 남은 경로가 복구됐고 TCP·UDP DNS 왕복과 UDP 히스토리 기록이 재개됐다. 정상 중지 후 관리 대상 경로는 검사 전과 일치했다. |
| 빌드와 회귀 검사 | 데스크톱 Rust 테스트 147건, 코어 단위 테스트 27건, 프런트엔드 테스트 110건 통과. 기본 제외된 Chromium 통합 테스트 1건. UDP 프로세스명·PID의 수집은 개발 빌드에서 실제 TUN과 앱 히스토리로 검증했다. arm64 릴리스 앱과 DMG를 빌드하고, DMG 무결성과 내부 앱의 ad-hoc 서명 및 릴리스 앱과의 실행 파일 일치를 확인했다. |

## Windows 0.4.0 x64 빌드 검증

0.4.0으로 버전을 올리고 Windows NSIS와 MSI를 다시 빌드했다. 각 설치 파일에서 추출한 앱의 시작 화면과 런타임 버전이 모두 `0.4.0`이었다. 두 패키지에서 UDP 세 탭, 리피터와 리스너의 바이너리 데이터 왕복, 로컬 TCP 프록시의 HTTP 200 응답, 정상 종료를 확인했다. 프런트엔드 테스트 110건과 데스크톱 Rust 테스트 148건이 통과했고, 기본 설정에서 제외된 Chromium 통합 테스트는 1건이었다.

NSIS에 포함된 앱으로 Windows에서 Wintun을 시작했다. 실제 TUN 주소에서 보낸 TCP·UDP DNS 질의가 각각 응답을 받았고 UDP 송·수신 기록을 모두 확인했다. 정상 중지 후 IPv4 경로가 검사 전 상태로 돌아왔다.

## Windows 0.3.0 x64 수정 및 검증

아래 최초 조사에서 발견한 문제를 작업 트리에 반영해 NSIS와 MSI를 다시 빌드했다. 최초 조사 본문의 줄 번호는 수정 전 소스를 기준으로 한다.

| 영역 | 수정 결과 |
| --- | --- |
| UDP 히스토리 | 알림을 모아 한 번에 한 건씩 조회하고 마지막으로 표시된 행부터 새 기록만 가져온다. 정상 종료 시 모든 묶음을 보낸 뒤 종료 확인을 전달한다. 시간 초과나 연결 해제 시 마지막 기록이 불완전할 수 있음을 표시한다. 지연 조회와 본문이 있는 기록 2,000건으로 회귀를 검사했다. |
| TCP 전달 | 실제 열린 소켓 중 IPv4 루프백에서 접근 가능한 리스너를 선택한다. 포트가 바뀌면 갱신하고 적합한 리스너가 사라지면 이유를 표시하고 중지한다. 원래 목적지 IP를 전달하고 HTTP 호스트와 TLS 이름은 별도로 유지한다. DNS 이름 중복과 레코드 TTL, 원격 IP까지 포함한 프로세스 식별, 서버가 먼저 쓰기를 닫은 연결의 버퍼 배출과 연결 리셋을 처리한다. |
| 헬퍼와 프로젝트 | 세션별 시작 자원과 파일을 분리하고 중지·제거를 직렬화했다. 상태 잠금 밖에서 제한 시간을 두고 제어 명령을 보낸다. 프로젝트가 바뀌면 이전 세대의 UDP 기록과 늦게 도착한 응답을 폐기한다. Windows 세션 파일은 소유자와 보호된 접근 제어 목록을 열린 핸들에서 검증한다. |
| 드라이버와 경로 | 관리 대역과 기존 경로가 겹치면 시작을 중단한다. Windows에서는 실행 중 VPN 분할 경로 충돌도 감지한다. 물리 인터페이스가 바뀌면 재시작이 필요한 이유를 전달하고 IPv6 외부 연결은 기본 IPv6 경로를 사용한다. macOS는 이번 버전이 기록한 경로를 다음 시작에서 복구한다. 제거 실패는 호출자에게 전달하고 Linux에서는 별도로 부여된 파일 권한을 보존한다. |
| 진단과 화면 | TUN 상태에 순번과 마지막 헬퍼 응답 시각을 추가했다. 진단 화면은 로컬 제어 상태와 외부 왕복 검사 범위를 보여준다. UDP 조각 만료·퇴출은 히스토리에 기록하고 독립 UDP 리스너의 중계 오류 수와 마지막 오류를 표시한다. |

Windows에서 데스크톱 Rust 테스트 148건, 코어 단위 테스트 25건, HTTP 클라이언트·네트워크 설정·프록시 연결 회귀 테스트 25건, 프런트엔드 테스트 110건이 통과했다. 데스크톱의 별도 Chromium 통합 테스트 1건은 저장소 기본 설정에 따라 제외됐다. NSIS와 MSI에서 각각 꺼낸 실행 파일과 단독 EXE로 프로젝트 전환, UDP 세 탭, 리피터 화면 송신, 바이너리 UDP 왕복, 리스너 생성·중계·삭제, 로컬 TCP 프록시 HTTP 200과 정상 종료를 확인했다.

NSIS에서 추출한 x64 실행 파일로 Windows 관리자 Wintun 검사를 진행했다. 유선 연결에서 앱이 두 IPv4 분할 경로를 설정했다. 공개 DNS에 보낸 TCP·UDP 질의가 각각 응답을 받았고 테스트 UDP 송신과 수신이 앱 히스토리에 표시됐다. 정상 중지 후 검사한 경로가 시작 전과 일치했다.

별도 시험에서 기존 유선 게이트웨이를 향하는 임시 `0.0.0.0/1`과 `128.0.0.0/1`을 Windows 활성 경로표에 추가했다. 실행 중 충돌이 생기면 TUN이 중지됐고, 충돌이 있는 채로 다시 시작하면 거부됐다. 앱이 다른 쪽 경로 두 개를 보존했고 시험 종료 후 원래 경로가 복원됐다.

실제 유선과 Wi-Fi 어댑터가 함께 연결된 상태에서 Windows가 Wi-Fi를 기본 IPv4 경로로 선택하게 했다. 앱이 인터페이스 변경을 보고하고 TUN을 중지했으며, 두 분할 경로가 정리됐다. 검사 후 Wi-Fi 무선 설정을 원래의 꺼짐 상태로 돌리고 유선 기본 경로와 자동 메트릭 설정을 확인했다.

같은 Windows PC에 임시 WireGuard 피어 두 개를 연결하고 VPN 전용 목적지 하나에 `/32` 경로를 설정했다. TUN 시작 전·실행 중·중지 후 모두 VPN을 통한 UDP 왕복이 성공했다. 마지막 실행에서는 TUN 시작이 반환된 뒤 3ms 시점에 Windows가 공개 DNS용 소켓의 출발지로 TUN 주소를 선택했다. TCP와 UDP 질의 모두 이 주소에서 응답을 받았고 UDP 송·수신 기록은 응답 후 256ms 시점에 확인됐다. 종료 후 임시 VPN 경로와 어댑터가 정리됐다.

첫 WireGuard 공존 시험에서는 DNS 응답을 받았지만 약 1.5초 후 한 차례 히스토리를 조회했을 때 해당 UDP 기록이 없었다. 같은 실행 파일로 두 번 재검사한 결과 모두 송·수신 기록을 확인했다. 첫 실행에서는 소켓의 출발지와 이후 기록 도착 시각을 수집하지 않아 그 원인은 확정할 수 없다.

WSL의 격리된 Linux 네트워크에서는 실제 커널 TUN을 통과한 TCP·UDP 왕복, TCP 원래 목적지 유지, 경로 충돌 시 롤백, 종료 후 원래 라우팅 테이블 복원을 확인했다. macOS는 Apple Silicon 대상 컴파일을 확인했다.

## 최초 조사

검토 기준은 커밋 `9ce662f`와 조사 시점의 로컬 변경을 포함한 작업 트리다. 플랫폼 드라이버와 경로, TCP·UDP 처리, 헬퍼의 시작·종료를 병렬로 검토하고 데스크톱 상태 표시, 프로젝트 전환, UDP 화면까지 추적했다.

**사용자가 관찰한 증상과 가장 가까운 결과는 두 가지다.** UDP 기록이 도착해도 화면이 계속 로딩되는 현상을 재현했다. TCP에서는 실제 리스너 주소와 TUN 헬퍼가 연결하는 주소가 달라질 수 있음을 코드로 확인했다. 사용자의 PC에서 발생한 개별 연결 실패의 원인을 특정할 실행 로그는 없다.

## UDP에서 재현한 결함

| 우선순위 | 관찰 결과 | 수정 후 통과 기준 |
| --- | --- | --- |
| 높음 · 히스토리 로딩 | 실제 UDP 화면 컴포넌트에 다음 갱신 알림보다 늦게 완료되는 조회를 연결했다. 기록이 있는 조회 네 건이 연속으로 성공했는데도 화면에는 로딩이 남았다. 새 알림 없이 다섯 번째 조회가 완료되자 첫 행이 나타났다. 화면이 갱신 알림마다 진행 중인 조회를 무효화하고 백엔드는 매번 최대 2,000행을 복제한다. [화면 갱신](../desktop/web/src/tools/UdpView.tsx#L68) · [기록 조회](../desktop/src-tauri/src/tun_capture/mod.rs#L1303) | 조회 진행 중 도착한 알림을 모으고 완료된 최신 결과를 표시한다. 알림 간격보다 응답이 느려도 화면에 행이 나타나고 최신 ID가 계속 전진해야 한다. |
| 높음 · 종료 직전 기록 누락 | 실제 헬퍼의 묶음 직렬화 함수에 96바이트 미리보기가 있는 합성 기록 2,000건을 넣었다. 종료 시 한 번 호출하는 경로에서 ID 1~1,240만 직렬화됐다. 묶음은 349,918바이트였고 최신 760건이 대기열에 남았다. 헬퍼는 그 뒤 종료한다. 이 수치는 진단 기록을 센 값이다. [크기에 따른 묶음 분할](../desktop/src-tauri/src/tun_capture/mod.rs#L91) · [종료 시 마지막 전송](../desktop/src-tauri/src/tun_capture/mod.rs#L1279) | 정상 종료 후 화면에서 마지막 ID 2,000을 확인한다. 크기 제한을 지키며 남은 묶음까지 전송하고, 제한 시간 안에 완료하지 못한 경우 누락을 표시한다. |

리피터와 리스너는 별도의 UDP 소켓을 사용한다. 두 기능의 로컬 왕복은 성공했다. 따라서 두 탭의 성공과 TUN 히스토리 수집·표시는 각각 검증해야 한다. 히스토리에 보관하는 본문은 최대 96바이트이고, 화면은 잘린 기록을 리피터로 보내지 않도록 안내한다. [도구의 송신 소켓](../desktop/src-tauri/src/udp_tools.rs#L39) · [미리보기 저장](../desktop/src-tauri/src/tun_capture/udp.rs#L73) · [잘린 기록 안내](../desktop/web/src/tools/udp/History.tsx#L146)

## 배포 전에 우선 수정할 코드 경로

| 영역 | 발생 조건과 영향 | 확인할 동작 |
| --- | --- | --- |
| TCP 리스너 연결 | 실행 중인 첫 리스너에서 포트만 읽고, 헬퍼는 시작 시 받은 포트의 `127.0.0.1`로 연결한다. 특정 LAN 주소에만 바인딩했거나 실행 중 리스너를 교체하면, TUN과 UDP가 살아 있어도 프록시로 보내는 TCP 연결만 실패할 수 있다. [리스너 선택](../desktop/src-tauri/src/mcp.rs#L2600) · [시작 설정](../desktop/src-tauri/src/tun_capture/mod.rs#L418) · [실제 연결 주소](../desktop/src-tauri/src/tun_capture/stack.rs#L813) | 특정 주소에 바인딩한 리스너, 실행 중 포트 변경, 리스너 정지 각각에서 연결 대상을 갱신하거나 TCP 사용 불가 상태를 표시한다. |
| TCP 원래 목적지 | DNS 캐시는 IPv4 주소마다 최근 이름 하나를 보관하고 A 레코드별 TTL 대신 600초를 쓴다. 이름이 있으면 프록시로 넘기는 연결 정보에서 원래 IP가 빠진다. 공유 IP나 DNS 응답 변경 시 프록시가 다른 IP로 연결하거나 도메인 기반 제외 규칙이 다른 흐름에 적용될 수 있다. [캐시 조회](../desktop/src-tauri/src/tun_capture/stack.rs#L758) · [제외 규칙](../desktop/src-tauri/src/tun_capture/stack.rs#L779) · [프록시 전달](../desktop/src-tauri/src/tun_capture/stack.rs#L820) · [이름 저장](../desktop/src-tauri/src/tun_capture/stack.rs#L1506) · [후속 연결](../core/src/proxy/proxy_server.rs#L2378) | 서로 다른 이름이 같은 IP를 공유하고 DNS 응답이 바뀌어도 명시적인 목적지 변경 설정이 없는 연결은 처음 관찰한 IP·포트에 도착해야 한다. |
| 헬퍼 시작·중지 경합 | 취소된 시작 작업이 세션 소유권 확인과 공유 상태 정리를 서로 다른 시점에 수행한다. 시작 경로도 최종 세션 확인 전에 공용 인터페이스, 연결 토큰, 세션 파일을 갱신한다. 중지 후 바로 재시작하면 이전 작업이 새 세션의 설정을 지우거나 덮을 여지가 있다. 제거 중 새 시작도 겹칠 수 있다. [실패한 시작 정리](../desktop/src-tauri/src/tun_capture/mod.rs#L358) · [공유 자원 설정](../desktop/src-tauri/src/tun_capture/mod.rs#L448) · [세션 확인](../desktop/src-tauri/src/tun_capture/mod.rs#L619) · [중지](../desktop/src-tauri/src/tun_capture/mod.rs#L764) · [제거](../desktop/src-tauri/src/tun_capture/mod.rs#L267) | 권한 승인 대기 중 취소·재시작과 제거·시작을 겹쳐도 최종 세션만 자원을 소유하고 상태·실제 연결이 일치해야 한다. |
| Windows VPN과 경로 충돌 | 기본 경로에서 물리 인터페이스를 고른 뒤 Wintun에 두 IPv4 `/1` 경로를 추가한다. 다른 VPN이 다른 인터페이스에서 같은 접두사를 사용한다면 경로 추가 성공만으로 실제 선택을 알 수 없다. 인터페이스와 경로의 메트릭에 따라 기존 VPN 경로나 TUN 캡처에 영향을 줄 수 있다. [기본 경로 선택](../desktop/src-tauri/src/tun_capture/windows.rs#L165) · [인터페이스 메트릭](../desktop/src-tauri/src/tun_capture/windows.rs#L693) · [경로 추가](../desktop/src-tauri/src/tun_capture/windows.rs#L721) · [Microsoft 경로 생성 규칙](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2) · [Microsoft 경로 메트릭](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2) | 격리한 Windows 장비에서 VPN 선행·후행 순서와 양쪽 `/1`을 검사한다. 기존 경로 소유권을 보존하고 충돌 시 어떤 경로가 선택됐는지 알려야 한다. |
| 네트워크 전환 | 시작할 때 선택한 물리 인터페이스를 헬퍼와 프록시가 계속 사용한다. Wi-Fi에서 유선으로 바뀌거나 기존 어댑터가 내려가면 TUN 장치와 UI는 실행 상태를 유지하면서 새 외부 연결이 실패할 수 있다. Suite 자체의 IPv6 TCP 송신에도 이 바인딩이 적용될 수 있다. [인터페이스 선택](../desktop/src-tauri/src/tun_capture/mod.rs#L444) · [헬퍼 설정](../desktop/src-tauri/src/tun_capture/mod.rs#L1133) · [외부 소켓 바인딩](../core/src/core/outbound_bind.rs#L149) | 활성 어댑터 전환 뒤 신규 TCP·UDP 왕복이 복구되거나 UI에 재시작 필요 상태가 나타나야 한다. IPv4·IPv6 기본 인터페이스가 다른 환경도 확인한다. |

## 추가 발견

- **TCP 종료와 데이터 무결성.** 일부 백엔드 읽기·쓰기 오류가 정상 종료와 같은 상태로 처리돼 응답 잘림을 알아차리기 어렵다. 서버가 먼저 쓰기를 닫고 역방향 데이터가 밀린 상태에서는 `TIME_WAIT`만으로 정리 타이머가 시작돼 헬퍼에 남은 데이터가 사라질 수 있다. 일부 abort 경로도 다음 스택 poll 전에 소켓을 제거한다. 오류, 반쪽 닫기, 양방향 버퍼 비우기를 별도로 검사할 필요가 있다. [백엔드 쓰기](../desktop/src-tauri/src/tun_capture/stack.rs#L921) · [백엔드 읽기](../desktop/src-tauri/src/tun_capture/stack.rs#L975) · [정리 조건](../desktop/src-tauri/src/tun_capture/stack.rs#L1012) · [소켓 제거](../desktop/src-tauri/src/tun_capture/stack.rs#L1047)
- **프로젝트 전환 시 UDP 기록 잔류.** 프로젝트를 열 때 HTTP·TCP 기록을 비우지만 UDP 조회는 앱 전역 저장소를 읽는다. TUN 세션이 이어지면 이전 프로젝트에서 수집한 원격 IP와 최대 96바이트의 본문이 다음 프로젝트 화면에 나타날 수 있다. 소스 상단의 보관 설명도 실제 저장 필드와 다르다. 확인한 범위는 앱 메모리다. [프로젝트 열기](../desktop/src-tauri/src/project/load.rs#L170) · [프로젝트 기록 초기화](../desktop/src-tauri/src/project/snapshot.rs#L302) · [TUN 기록 초기화](../desktop/src-tauri/src/tun_capture/mod.rs#L629) · [저장 필드](../desktop/src-tauri/src/tun_capture/udp.rs#L73)
- **진단의 정상 표시.** 종합 결과는 로컬 프록시, 인증서 파일, SOCKS 등으로 계산한다. 실제 TUN 경로 선택과 TCP·UDP 왕복은 검사 항목에 없다. 초기 화면에서도 여러 상태 조회를 함께 기다리므로 이전 조회가 먼저 도착한 상태 이벤트를 덮을 수 있다. 진단에는 확인한 항목, 마지막 성공 시점, 검사하지 않은 경로를 표시하는 편이 정확하다. [TUN 관련 진단](../desktop/src-tauri/src/platform_proxy/mod.rs#L1098) · [종합 결과](../desktop/src-tauri/src/platform_proxy/mod.rs#L1133) · [초기 상태 조회](../desktop/web/src/App.tsx#L635) · [이벤트 반영](../desktop/web/src/App.tsx#L826)
- **헬퍼 제어 채널 정체.** 실행 중 설정 변경이 TUN 상태 잠금을 잡은 채 제어 소켓에 쓴다. 수신이 멎고 송신 버퍼가 차면 같은 잠금이 필요한 상태 조회와 중지가 함께 대기할 수 있다. 쓰기를 상태 잠금 밖으로 옮기고 제한 시간을 검사한다. [설정 전송](../desktop/src-tauri/src/tun_capture/mod.rs#L322) · [중지 진입](../desktop/src-tauri/src/tun_capture/mod.rs#L764)
- **macOS 비정상 종료 후 경로.** 물리 인터페이스에 추가한 범위 지정 경로 목록을 헬퍼 메모리에 둔다. 헬퍼 강제 종료 또는 삭제 실패로 경로가 남으면 다음 시작에서 충돌로 판단할 수 있다. 기존 VPN 경로와 앱이 남긴 경로를 구분할 복구 수단이 필요하다. [범위 지정 경로](../desktop/src-tauri/src/tun_capture/macos.rs#L334) · [경로 소유권 기록](../desktop/src-tauri/src/tun_capture/macos.rs#L353) · [종료 정리](../desktop/src-tauri/src/tun_capture/macos.rs#L493)
- **제거 성공 표시와 실제 OS 상태.** 플랫폼의 파일·설정 정리 실패를 무시하는 분기가 있어 UI의 설치 해제 상태와 실제 잔여물이 달라질 수 있다. Linux에서는 실행 파일에 추가 권한이 있으면 다른 용도로 부여한 파일 capability까지 함께 제거할 수 있다. [설치 해제 상태](../desktop/src-tauri/src/tun_capture/mod.rs#L267) · [Windows 정리](../desktop/src-tauri/src/tun_capture/windows.rs#L337) · [macOS 정리](../desktop/src-tauri/src/tun_capture/macos.rs#L147) · [Linux 권한 정리](../desktop/src-tauri/src/tun_capture/linux.rs#L65)
- **Windows 세션 파일의 권한 확인.** 상승된 헬퍼가 읽는 세션 파일은 일반 파일과 크기를 검사한다. Windows 전용 경로에서 소유자나 접근 제어 목록을 명시적으로 검사하지 않아 실제 보호 수준이 상위 디렉터리 권한에 의존한다. 이번 조사에서 다른 사용자의 접근은 확인하지 않았다. [파일 권한 설정](../core/src/core/private_files.rs#L265) · [헬퍼 읽기](../desktop/src-tauri/src/tun_capture/mod.rs#L968) · [Microsoft 파일 권한 상속](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights)
- **주소 대역 충돌과 DNS 표시.** 관리 네트워크 `10.198.0.0/24`가 고정돼 같은 LAN이나 VPN 대역과 충돌할 수 있다. 패킷 경로는 이 `/24`를 제외하지만 DNS 캐시는 `10.198.0.0/16` 전체를 제외한다. 따라서 관리망 밖의 일부 사설 주소에서도 도메인 표시가 빠진다. [관리 주소](../desktop/src-tauri/src/tun_capture/driver.rs#L8) · [패킷 필터](../desktop/src-tauri/src/tun_capture/stack.rs#L379) · [DNS 필터](../desktop/src-tauri/src/tun_capture/stack.rs#L1498)
- **프로세스 식별.** TCP 소유 프로세스를 찾는 키에 원격 IP가 없다. 로컬 주소·포트와 원격 포트가 같고 원격 IP만 다른 연결이 동시에 있으면 다른 프로세스로 표시하거나 프로세스 기반 제외 규칙을 잘못 적용할 수 있다. [조회 키](../core/src/core/process_lookup.rs#L30) · [조회 조건](../core/src/core/process_lookup.rs#L482) · [TUN 호출부](../desktop/src-tauri/src/tun_capture/stack.rs#L771)
- **UDP 손실 진단.** IPv4 조각 재조립이 만료되거나 개수 제한으로 밀려나는 경우가 히스토리에 기록되지 않는다. 별도 UDP 리스너도 송신 실패를 무시하고 클라이언트 수가 한도에 도달하면 새 클라이언트의 데이터그램을 버린다. 화면에서 전달 실패 원인을 구분하기 어렵다. [조각 만료와 제한](../desktop/src-tauri/src/tun_capture/stack.rs#L422) · [결과 종류](../desktop/src-tauri/src/tun_capture/udp.rs#L15) · [리스너 중계](../desktop/src-tauri/src/udp_tools.rs#L105)

## 실행한 검증과 남은 범위

| 검증 | 결과 |
| --- | --- |
| Windows에서 Rust 테스트 | `cargo test --offline tun -- --test-threads=1` 이름 필터에 걸린 28건 통과. TUN 모듈 26건, TCP 전달 통합 테스트 1건, 이름에 tun이 포함된 STUN 테스트 1건이다. 별도 UDP 도구 테스트 1건에서 리피터와 리스너의 루프백 왕복을 확인했다. |
| 프런트엔드 | 기존 `systemPrivacy`와 `udpHistory` 테스트 13건 통과. 별도의 지연 응답 실험 1건에서 로딩이 지속되는 조건을 재현했다. |
| Linux 드라이버 | WSL Ubuntu의 격리한 네트워크 네임스페이스에서 실제 커널 TUN을 열었다. 정상 종료 후 라우팅 테이블 복원, 두 번째 분할 경로가 이미 있을 때 기존 경로 보존과 첫 번째 경로 롤백을 각각 확인했다. |
| macOS 드라이버 | Apple Silicon macOS 타깃으로 드라이버 검사 프로그램의 `cargo check` 통과. 실제 utun 장치, 권한 승인, 강제 종료 후 복구는 미검증이다. |
| Windows 드라이버 | Wintun 코드와 테스트를 검토했다. 실제 권한 상승, VPN 공존, 어댑터 전환, 실행 중인 데스크톱에서의 양방향 캡처는 미검증이다. |
| 프로토콜 범위 | 기본 세션은 UDP 443 중계를 허용한다. IPv6는 시스템의 기존 경로를 사용한다. 유효한 비분할 IPv4 Echo 요청에는 TUN이 빈도를 제한해 로컬 거부 응답을 생성하므로 외부 ping 성공 여부로 TCP·UDP 상태를 판정할 수 없다. [기본 정책](../desktop/src-tauri/src/tun_capture/mod.rs#L42) · [ICMP 처리](../desktop/src-tauri/src/tun_capture/stack.rs#L403) |

수정 순서는 UDP 히스토리의 갱신과 종료 시 배출, TCP 리스너 주소와 원래 목적지 보존, 헬퍼 세션 경합 순이다. 그 뒤 Windows 실기기에서 VPN 공존과 네트워크 전환 중 양방향 TCP·UDP를 확인해야 현재 작업 트리의 배포 여부를 판단할 수 있다.
