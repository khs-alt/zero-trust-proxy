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

## 프로젝트 구조

```
.
├── cmd/main.go                  # 진입점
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
│   └── policies.yaml            # 정책 규칙
├── certs/                       # CA 인증서/키 (자동 생성됨)
├── scripts/setup-tun.sh         # macOS TUN 인터페이스 설정 스크립트
├── docker/                      # Docker 테스트 환경 (WireGuard 서버/클라이언트)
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

root 권한이 필요 없다.

```bash
# 프록시 실행
./ztproxy -config ./configs/config.yaml

# 테스트 (다른 터미널에서)
curl -x http://localhost:8080 http://example.com
curl -x http://localhost:8080 --cacert ./certs/ca.crt https://example.com
```

`-x` 옵션으로 프록시 주소를 지정한다. HTTPS의 경우 자동 생성된 CA 인증서(`./certs/ca.crt`)를 신뢰하도록 `--cacert` 옵션을 추가해야 한다.

### TUN 모드 (투명 프록시)

root 권한이 필요하다. `configs/config.yaml`에서 `proxy.mode`를 `"tun"`으로 변경한 뒤 실행한다.

```bash
sudo ./ztproxy -config ./configs/config.yaml
```

macOS에서는 TUN 인터페이스에 대한 라우팅 설정이 추가로 필요하다.

```bash
sudo ./scripts/setup-tun.sh <interface_name>
```

### Docker Compose (E2E 테스트)

WireGuard VPN 위에서 투명 프록시를 테스트하는 환경이다.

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
