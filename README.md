# Zero Trust Proxy

Go로 작성된 제로 트러스트 네트워크 프록시. HTTP/HTTPS 트래픽을 가로채어 정책 기반으로 검사, 로깅, 차단할 수 있다. HTTPS의 경우 자체 CA 인증서를 이용한 TLS MITM(Man-in-the-Middle)을 수행하여 암호화된 트래픽도 내용 수준에서 정책을 적용한다.

## 주요 기능

- **HTTP/HTTPS 프록시**: HTTP 평문 트래픽 및 HTTPS 암호화 트래픽 모두 처리
- **TLS MITM**: 호스트별 인증서를 동적 생성하여 HTTPS 트래픽 복호화 및 검사
- **정책 엔진 (PEP/PDP/PIP)**: 호스트, 경로, 메서드, IP, 포트, 헤더 등 다양한 조건으로 allow/deny/log 정책 적용
- **두 가지 동작 모드**:
  - `local` -- 명시적 HTTP 프록시 (클라이언트가 프록시 주소를 직접 설정)
  - `tun` -- TUN 디바이스 + gVisor 유저스페이스 TCP/IP 스택을 이용한 투명 프록시
- **HTTP/2 지원**: ALPN 협상 결과에 따라 HTTP/1.1과 HTTP/2 자동 분기
- **Docker 기반 E2E 테스트**: WireGuard VPN 환경에서 투명 프록시 동작 검증
- **Linux host 배포 자산**: `systemd`, 설치/점검/원복 스크립트로 실제 서버 배포 흐름 제공

## 프로젝트 구조

```
.
├── cmd/
│   └── ztproxy/                # 진입점
├── internal/
│   ├── cert/                    # CA 인증서 생성/로드, 호스트별 인증서 캐시
│   ├── config/                  # YAML 설정 파일 로드
│   ├── netstack/                # gVisor 유저스페이스 TCP/IP 스택 설정
│   ├── policy/                  # 정책 엔진 (PEP, PDP, PIP, Rule 정의)
│   ├── proxy/                   # 프록시 핵심 로직 (dispatcher, TLS MITM, HTTP/1.1, HTTP/2, passthrough, UDP)
│   └── tundev/                  # TUN 디바이스 생성 및 netstack 브릿지
├── configs/
│   ├── config.yaml              # 기본 설정
│   ├── config-docker.yaml       # Docker용 설정
│   ├── config-linux-host.yaml   # Linux host용 설정
│   └── policies.yaml            # 정책 규칙
├── certs/                       # CA 인증서/키 (자동 생성됨)
├── scripts/setup-tun.sh         # macOS TUN 인터페이스 설정 스크립트
├── docker/                      # Docker 테스트 환경 (WireGuard 서버/클라이언트)
├── deploy/linux/                # Linux host 설치/점검/원복 자산
├── Dockerfile
├── docker-compose.yaml
└── go.mod
```

## 아키텍처

### Local 모드

```
클라이언트 --[HTTP CONNECT]--> 프록시(:8080) --[정책 검사]--> 업스트림 서버
              (TLS MITM)
```

클라이언트가 프록시 주소(`localhost:8080`)를 명시적으로 설정한다. `CONNECT` 요청으로 TLS 터널을 열면 프록시가 MITM을 수행하여 복호화된 HTTP 요청에 대해 정책을 적용한다.

### TUN 모드

```
클라이언트 트래픽 --> TUN 디바이스 --> Bridge --> gVisor netstack
                                                     |
                                                TCP Forwarder
                                                     |
                                                Dispatcher (프로토콜 감지)
                                                /    |        \
                                              TLS   HTTP    Passthrough
                                              MITM  proxy   (raw TCP)
```

TUN 디바이스를 통해 모든 트래픽을 투명하게 가로챈다. gVisor 유저스페이스 TCP/IP 스택으로 패킷을 처리하고, Dispatcher가 첫 바이트를 검사하여 TLS/HTTP/기타 프로토콜을 판별한 뒤 적절한 핸들러로 라우팅한다.

## 빌드

Go 1.25 이상이 필요하다.

```bash
go build -o ztproxy ./cmd/ztproxy/
```

## 실행

### Local 모드 (기본)
— macOS 설정 가이드

Local 모드는 명시적 HTTP 프록시로 동작한다. 프록시 자체는 root 권한이 필요 없지만, CA 인증서를 시스템 키체인에 등록할 때 `sudo`가 필요하다.

#### 1. 프록시 실행

```bash
go run ./cmd/ztproxy/ -config ./configs/config.yaml
```

최초 실행 시 `certs/` 디렉터리에 CA 인증서(`ca.crt`)와 개인키(`ca.key`)가 자동 생성된다. 이후 실행에서는 동일한 인증서를 재사용한다.

#### 2. CA 인증서를 macOS 키체인에 등록

프록시는 HTTPS 트래픽을 복호화하기 위해 자체 CA로 가짜 인증서를 발급한다. 브라우저가 이를 신뢰하려면 CA 인증서를 시스템 키체인에 루트 인증서로 등록해야 한다.

```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ./certs/ca.crt
```

> **주의**: 인증서 등록 후 **Chrome 등 브라우저를 완전히 종료 후 재시작**해야 한다. 브라우저가 실행 중일 때 등록하면 `NET::ERR_CERT_AUTHORITY_INVALID` 에러가 발생할 수 있다.

인증서 등록을 해제하려면:

```bash
sudo security remove-trusted-cert -d ./certs/ca.crt
```

#### 3. macOS Wi-Fi 프록시 설정

시스템의 모든 HTTP/HTTPS 트래픽이 프록시를 경유하도록 설정한다.

**GUI**: 시스템 설정 → Wi-Fi → 연결된 네트워크 → 세부사항 → 프록시
- **웹 프록시 (HTTP)**: 서버 `127.0.0.1`, 포트 `8080`
- **보안 웹 프록시 (HTTPS)**: 서버 `127.0.0.1`, 포트 `8080`

**CLI**:

```bash
# 프록시 켜기
networksetup -setwebproxy Wi-Fi 127.0.0.1 8080
networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 8080
```

#### 4. 정책 설정

`configs/policies.yaml`을 편집하여 차단/허용/로깅 규칙을 정의한다. 기본 설정(`default_action: allow`)에서는 규칙에 매칭되지 않는 트래픽은 모두 허용된다.

```yaml
rules:
  - name: "block-naver"
    action: "deny"
    priority: 10
    conditions:
      snis:
        - "naver.com"
        - "*.naver.com"
```

> **참고**: HTTPS 차단에는 `hosts`가 아닌 `snis` 조건을 사용한다. 연결 수준 정책 평가 시점에는 아직 HTTP 요청이 파싱되기 전이므로 TLS ClientHello의 SNI 값으로 매칭한다.

#### 5. 동작 확인

```bash
# curl로 빠르게 테스트 (별도 터미널에서)
curl -x http://localhost:8080 http://example.com
curl -x http://localhost:8080 --cacert ./certs/ca.crt https://example.com
```

브라우저에서 차단된 도메인에 접속하면 연결이 거부되고, 프록시 로그에 `request denied by policy` 메시지가 출력된다.

#### 6. 사용 종료 시 프록시 해제

프록시를 끄기 전에 반드시 시스템 프록시 설정을 해제한다. 해제하지 않으면 인터넷 접속이 안 된다.

```bash
networksetup -setwebproxystate Wi-Fi off
networksetup -setsecurewebproxystate Wi-Fi off
```

### TUN 모드 (투명 프록시)

TUN 모드는 TUN 가상 네트워크 디바이스를 이용해 모든 트래픽을 투명하게 가로채는 방식이다. 애플리케이션의 프록시 설정 없이도 트래픽이 프록시를 경유한다.

> **단일 머신에서의 제약**: 같은 머신에서는 클라이언트(curl)와 프록시가 동일한 라우팅 테이블을 공유한다. 프록시 아웃바운드의 루프 방지용 호스트 라우트(/32)가 클라이언트 트래픽까지 TUN을 우회시키기 때문에, 프로세스별 라우팅 분리(macOS `pf` 패킷 필터, UID 기반 라우팅 등)가 별도로 필요하다. 클라이언트와 프록시가 네트워크적으로 분리된 **Docker E2E 환경에서 테스트하는 것을 권장한다.**

### Linux Host 배포 (TUN)

실제 리눅스 서버에서는 WireGuard를 호스트 커널의 `wg-quick@wg0`로 올리고, `ztproxy`는 별도 `systemd` 서비스로 실행하는 구성을 권장한다. 이때 `wg0`에서 들어온 트래픽만 정책 라우팅으로 프록시 TUN 디바이스(`ztun0` 등)로 보내면 프록시 자체의 아웃바운드 연결 루프를 피할 수 있다.

- 샘플 설정: `configs/config-linux-host.yaml`
- 배포 자산: `deploy/linux/`
- 포함 항목: `systemd` 유닛, WireGuard 예시 설정, 라우팅 스크립트, sysctl, nftables 예시

#### 검증한 배포 시나리오

아래 흐름은 Ubuntu EC2 서버 + macOS WireGuard 클라이언트 기준으로 실제 검증한 절차다.

```
macOS client
  └─ WireGuard tunnel
       └─ EC2 wg0
            └─ policy routing (table 100)
                 └─ ztun0
                      └─ ztproxy (TLS MITM / policy)
                           └─ Internet
```

#### 1. AWS 네트워크 준비

EC2 생성 시에는 복잡하게 하지 말고 아래만 맞추면 된다.

- Ubuntu 인스턴스
- 퍼블릭 IPv4 할당 활성화
- 보안 그룹 인바운드
  - `22/tcp` from `My IP`
  - `51820/udp` from `My IP` 또는 테스트 편의상 `0.0.0.0/0`
- 아웃바운드는 기본값(`All traffic`) 유지

`80/443`은 공개하지 않아도 된다. 이 서버는 웹 서버가 아니라 WireGuard 종단점 + 프록시 게이트웨이다.

#### 2. 서버 접속

```bash
ssh -i ~/Downloads/your-key.pem ubuntu@<EC2_PUBLIC_IP>
```

#### 3. Quick Start

```bash
git clone https://github.com/khs-alt/zero-trust-proxy.git
cd zero-trust-proxy
sudo ./deploy/linux/install.sh
sudo ztproxy-check
```

#### 4. WireGuard 클라이언트 등록

서버 공개키 확인(클라우드에서 진행):

```bash
sudo cat /etc/wireguard/server.pub
```

클라이언트에서 키 생성(로컬 환경(클라이언트)에서 진행):

```bash
wg genkey | tee client.key | wg pubkey > client.pub
```

서버 `/etc/wireguard/wg0.conf` 에 peer 추가:

```ini
[Peer]
PublicKey = <client.pub 내용>
AllowedIPs = 10.20.0.2/32
PersistentKeepalive = 25
```

적용:

```bash
sudo systemctl restart wg-quick@wg0
sudo wg show
```

클라이언트 설정 예시:

```ini
[Interface]
Address = 10.20.0.2/24
PrivateKey = <client.key 내용>
DNS = 1.1.1.1

[Peer]
PublicKey = <server.pub 내용>
Endpoint = <EC2_PUBLIC_IP>:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

#### 5. HTTPS MITM을 위한 CA 신뢰

클라이언트는 서버가 만든 루트 CA를 신뢰해야 한다.

- 서버에서 사용:
  - `/var/lib/ztproxy/ca.crt`
- 절대 배포하면 안 되는 파일:
  - `/var/lib/ztproxy/ca.key`

macOS 예시:

1. `ca.crt`를 로컬로 복사
2. `Keychain Access`에 추가
3. 해당 인증서를 `Always Trust`로 변경
4. 브라우저 전부 종료 후 재시작

테스트 중 Chrome 계열 브라우저의 동작을 단순화하고 싶다면 QUIC/HTTP/3를 비활성화하는 것도 도움이 된다.

#### 6. 동작 확인

서버에서:

```bash
sudo ztproxy-check
sudo wg show
```

클라이언트에서:

- WireGuard 활성화
- 일반 사이트 접속 확인
- `curl ifconfig.me` 결과가 EC2 공인 IP인지 확인

정상이라면:

- `latest handshake: ... ago`
- `transfer: ... received, ... sent`
- 일반 사이트는 열리고 `naver.com`, `*.naver.com` 만 차단된다

#### 7. 원복

설치한 서비스/스크립트/설정을 되돌릴 때:

```bash
sudo ztproxy-uninstall
```

### 한계

현재 **웹 중심 zero-trust data plane prototype** 으로 보는 것이 정확하다.

- HTTP/1.1, HTTP/2 기반 웹 트래픽은 비교적 잘 동작
- `naver.com` 같은 SNI 기반 도메인 차단이 가능
- APNS, `mtalk.google.com`, 기타 비웹 TLS 프로토콜은 완전 지원하지 않음
- 일부 클라이언트/사이트 조합에서는 TLS handshake 실패가 발생할 수 있음
- 범용 상용 VPN보다는 웹 트래픽 enforcement 게이트웨이에 더 가깝다

### Docker Compose (E2E 테스트)

WireGuard VPN 위에서 투명 프록시를 테스트하는 환경이다. 클라이언트(`zt-client`)와 프록시(`zt-server`)가 별도 컨테이너로 분리되어 실제 배포 환경과 같은 네트워크 구조를 재현한다. TUN 모드의 단일 머신 제약이 없으므로 투명 프록시 E2E 테스트에 적합하다.

```
┌─────────────┐   WireGuard VPN   ┌─────────────┐
│  zt-client  │ ───────────────── │  zt-server   │
│  (curl 등)  │   10.0.0.0/24     │  (TUN 프록시) │
└─────────────┘                   └──────┬───────┘
                                         │
                                    인터넷 (실제 서버)
```

```bash
# 1. WireGuard 키 생성 (최초 1회)
./docker/gen-keys.sh

# 2. 컨테이너 빌드 및 실행
docker compose up --build

# 3. E2E 테스트 실행 (다른 터미널에서)
docker exec -it zt-client /test.sh
```

## 설정

### config.yaml

| 섹션 | 키 | 기본값 | 설명 |
|------|----|--------|------|
| `tun` | `ip` | `10.0.0.1` | TUN 인터페이스 IP |
| `tun` | `name` | `""` | 생성할 TUN 이름. Linux host 배포에서는 `ztun0` 같은 고정 이름 권장 |
| `tun` | `mtu` | `1500` | TUN MTU |
| `ca` | `cert_path` | `./certs/ca.crt` | CA 인증서 경로 |
| `ca` | `key_path` | `./certs/ca.key` | CA 개인키 경로 |
| `ca` | `auto_generate` | `true` | CA 인증서 자동 생성 여부 |
| `policy` | `rules_path` | `./configs/policies.yaml` | 정책 규칙 파일 경로 |
| `policy` | `default_action` | `allow` | 매칭 규칙이 없을 때 기본 동작 |
| `log` | `level` | `info` | 로그 레벨 (`debug`, `info`, `warn`, `error`) |
| `log` | `format` | `text` | 로그 포맷 (`text`, `json`) |
| `proxy` | `mode` | `local` | 동작 모드 (`local`, `tun`) |
| `proxy` | `listen_addr` | `:8080` | Local 모드 리슨 주소 |
| `proxy` | `connect_timeout` | `10s` | 업스트림 연결 타임아웃 |
| `proxy` | `cert_cache_ttl` | `1h` | MITM 인증서 캐시 TTL |

### policies.yaml

정책 규칙은 `priority` 값이 낮을수록 우선 적용되며, 첫 번째로 매칭되는 규칙의 `action`이 결정된다. 매칭되는 규칙이 없으면 `default_action`이 적용된다.

```yaml
rules:
  - name: "block-tracking"
    action: "deny"
    priority: 20
    conditions:
      hosts:
        - "*.doubleclick.net"
        - "*.tracking.com"
```

사용 가능한 조건:

| 조건 | 타입 | 매칭 방식 | 예시 |
|------|------|-----------|------|
| `hosts` | 문자열 목록 | glob 패턴 | `*.example.com` |
| `snis` | 문자열 목록 | glob 패턴 | `*.google.com` |
| `paths` | 문자열 목록 | glob 패턴 | `/api/*` |
| `methods` | 문자열 목록 | 정확히 일치 | `GET`, `POST` |
| `source_ips` | 문자열 목록 | CIDR | `192.168.1.0/24` |
| `dest_ips` | 문자열 목록 | CIDR | `10.0.0.0/8` |
| `dest_ports` | 정수 목록 | 정확히 일치 | `[80, 443]` |
| `headers` | 맵 | glob 패턴 | `User-Agent: "*bot*"` |

사용 가능한 액션: `allow`, `deny`, `log`
