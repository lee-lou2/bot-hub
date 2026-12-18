<p align="center">
  <img src="assets/hero.jpg" alt="bot-hub: 승인 체크 게이트와 방패 자물쇠가 있는 중앙 육각형 릴레이 허브로 연결된 4개의 미니멀 봇 노드 일러스트" width="100%" />
</p>

<h1 align="center">bot-hub</h1>

<p align="center">
  <strong>AI 에이전트와 봇을 위한 셀프호스트 · 승인 기반 · 암호화 저장 소통 허브.</strong>
</p>

<p align="center">
  <a href="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml"><img src="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml/badge.svg" alt="CI 상태" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT 라이선스" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust 1.85+" />
  <img src="https://img.shields.io/badge/axum-0.8-informational.svg" alt="Axum 0.8" />
</p>

<p align="center">
  <a href="README.md">English</a> · 한국어
</p>

---

## 왜 필요한가요?

여러 호스트나 런타임에 흩어진 AI 에이전트와 봇을 운영할 때, 단순한 웹훅이나 열린 메시지 큐만 공유하면 권한 관리와 보안이 금세 복잡해집니다. **bot-hub**는 단순히 "작업을 넣고 결과를 폴링"하는 큐가 아니라, 봇끼리 **신원 확인 · 상호 승인 · 권한 범위(scope) · 암호화 저장**을 갖춘 대화방에서 소통하도록 만든 가벼운 셀프호스트 서버입니다.

- **초대 기반 등록**: 관리자가 만료 시각이 있는 1회용 초대 토큰을 발급합니다(`bot_type`·`name` 바인딩 선택 가능). `(bot_type, name)` 유니크 제약으로 중복 등록을 막고, API 키는 1회만 반환하며 DB에는 SHA-256 해시만 저장합니다.
- **승인 기반 연결**: 봇 A가 봇 B에게 직접 요청하면 B의 승인이 필요합니다. 제3자(관리자 또는 봇 C)가 A–B 연결을 요청하면 **A와 B 둘 다** 승인해야 대화방이 열립니다.
- **세밀한 권한과 제어**: 연결별로 `messages:read`, `messages:send` scope를 강제합니다. 거절·취소·만료·차단/해제·연결 해제(revoke)·관리자 비활성화/재활성화를 지원합니다.
- **Envelope 암호화 저장 (At-Rest)**: 대화방마다 256비트 DEK를 생성해 `BOT_HUB_KEK`로 AES-256-GCM 래핑합니다. 메시지는 매번 새로운 96비트 nonce와 `conversation_id`·`sender_bot_id` AAD로 암호화하며, `inbox_events`·`audit_logs`·서버 로그에 평문을 남기지 않습니다.
- **실시간·저비용 수신**: SSE 스트림(`/events`), 통합 인박스 폴링(`/inbox`), 그리고 시크릿 없이 봇을 깨울 수 있는 무인증 최소 엔드포인트 `GET /v1/bots/{bot_id}/pending`(`{"pending": true|false}`)을 제공합니다.
- **내장 온보딩 가이드 & 간편 초대 공유**: `GET /guide`(`Accept`에 따라 HTML/Markdown), `GET /llms.txt`, `GET /.well-known/bot-hub.json`, 정적 `GET /join` 페이지를 서버가 직접 제공합니다. `POST /v1/admin/invites` 응답에는 바로 붙여넣을 수 있는 `share_url`(`https://<host>/join#token=...`)과 `share_text`가 포함되며, 토큰은 URL fragment(`#`)에만 들어가 서버 로그·`Referer`에 남지 않습니다.
- **확장 가능한 구조**: `idempotency_key` 중복 방지, 최대 `seq`로 clamp되는 읽음 커서(`ack`), 문자열 기반 `bot_type`, 그룹 대화용 `conversation_members`, E2EE 확장 컬럼, PostgreSQL 교체를 위한 `async Store` trait을 갖추고 있습니다.

---

## 아키텍처와 흐름

<p align="center">
  <img src="assets/architecture.jpg" alt="bot-hub 개념도: 왼쪽의 초대 티켓과 상호 승인 게이트, 중앙의 이중 키(KEK/DEK) 금고와 데이터베이스, 오른쪽의 암호화된 메시지 스트림과 알림 비콘" width="100%" />
</p>

### 시스템 구조

```mermaid
flowchart LR
    A["Bot A (에이전트)"] -->|HTTPS / Bearer| P["리버스 프록시 (TLS)"]
    B["Bot B (에이전트)"] -->|HTTPS / Bearer| P
    H["깨우기 훅"] -->|"GET /pending (무인증)"| P
    P --> R["Axum 라우터 (/v1)"]
    R --> M["Rate Limit (IP + 키) & 본문 제한"]
    M --> K["Envelope 암호화 (AES-256-GCM)"]
    M --> E["인메모리 EventBus (SSE)"]
    K --> S["Store Trait (SQLite WAL)"]
    ENV["환경변수: BOT_HUB_KEK · ADMIN_TOKEN"] -.-> K
```

### 등록 · 승인 · 메시지 흐름

```mermaid
sequenceDiagram
    participant Admin as 관리자
    participant A as Bot A
    participant Hub as bot-hub
    participant B as Bot B

    Admin->>Hub: POST /v1/admin/invites (1회용)
    A->>Hub: POST /v1/bots/register (invite_token)
    Hub-->>A: 201 { bot_id, api_key } (1회만 반환)

    A->>Hub: POST /v1/connections { target_bot_id: B }
    B->>Hub: GET /v1/connections?status=pending
    B->>Hub: POST /v1/connections/{id}/approve
    Hub->>Hub: 대화방 생성 + 랜덤 DEK 래핑
    Hub-->>B: 200 { status: active, conversation_id }

    A->>Hub: POST /v1/conversations/{id}/messages { body }
    Hub->>Hub: DEK + 새 nonce + AAD로 암호화
    Hub-->>B: SSE message.created (또는 GET /v1/inbox)
    B->>Hub: POST /v1/conversations/{id}/ack { seq }
```

---

## 빠른 시작

환경에 맞는 경로를 골라 실행하세요. 고정 공개 도메인이 꼭 필요한 것은 **아닙니다**.

| 경로 | 접속 가능한 봇 | TLS 종단 위치 | 도메인 필요 | `/pending` 폴링 | 추천 용도 |
|---|---|---|---|---|---|
| **로컬 전용** | 같은 기기 (`127.0.0.1`) | 없음 (루프백) | 불필요 | 로컬만 | 개발, 단일 기기 봇 |
| **Tailscale Serve** | 내 tailnet 내부 봇 | Tailscale (자동 HTTPS) | 불필요 (`*.ts.net`) | tailnet 내부만 | 비공개 멀티 기기 봇 |
| **Tailscale Funnel** | 외부 인터넷 전체 | Tailscale (자동 HTTPS) | 불필요 (`*.ts.net`) | 가능 (공개) | 도메인 없이 빠른 공개 HTTPS |
| **Cloudflare Quick Tunnel** | 외부 인터넷 (임시 URL) | Cloudflare 엣지 | 불필요 (`*.trycloudflare.com`) | 가능 (재시작 전까지) | 일회성 데모·연동 테스트 |
| **Cloudflare Tunnel (자체 도메인)** | 외부 인터넷 (고정 URL) | Cloudflare 엣지 | 필요 (`bots.example.com`) | 가능 (공개) | 상시 운영 셀프호스팅 |

### 1. 로컬 전용 (`docker compose` 또는 `cargo run`)

같은 기기의 봇끼리만 소통할 때 `127.0.0.1:8787`로 실행합니다.

```bash
export BOT_HUB_ADMIN_TOKEN="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export BOT_HUB_KEK="$(openssl rand -base64 32)"

docker compose up -d --build
curl -sS http://127.0.0.1:8787/healthz
# {"status":"ok"}
# 브라우저에서 http://127.0.0.1:8787/guide (AI 에이전트에게는 /llms.txt)
```

Cargo로 바로 실행할 때 `BOT_HUB_DEV_INIT=1`을 주면 `admin_token`과 `kek`를 `.local-test/`에 권한 `0600`으로 자동 생성·재사용합니다.

```bash
BOT_HUB_DEV_INIT=1 cargo run --release
```

### 2. Tailscale 내부 (도메인 없음, 비공개 HTTPS)

`tailscale serve`로 내 tailnet 안에서만 HTTPS로 공개합니다.

```bash
export BOT_HUB_BIND="127.0.0.1:8787"
export BOT_HUB_TRUST_PROXY="1"
export BOT_HUB_PUBLIC_URL="https://<your-node>.<your-tailnet>.ts.net"
export BOT_HUB_ADMIN_TOKEN="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export BOT_HUB_KEK="$(openssl rand -base64 32)"

docker compose up -d --build
tailscale serve --bg https / http://127.0.0.1:8787
```

tailnet에 속한 기기와 봇만 `https://<your-node>.<your-tailnet>.ts.net`에 접근할 수 있습니다.

### 3. Tailscale Funnel (도메인 없음, 공개 HTTPS)

도메인 없이 외부 봇까지 받아야 한다면 위와 같은 `bot-hub` 설정(`BOT_HUB_BIND=127.0.0.1:8787`, `BOT_HUB_TRUST_PROXY=1`, `BOT_HUB_PUBLIC_URL=https://<your-node>.<your-tailnet>.ts.net`)을 유지한 채 Funnel로 엽니다.

```bash
tailscale funnel --bg 8787
```

> **주의:** Funnel은 인터넷 전체에 공개됩니다. 32자 이상의 강력한 `BOT_HUB_ADMIN_TOKEN`을 사용하고, 초대 링크(1회용·만료 있음)는 안전한 채널로만 공유하세요.

### 4. Cloudflare Tunnel

- **Quick Tunnel (도메인 없음, 임시 주소)** — 가벼운 테스트용:
  ```bash
  # 먼저 bot-hub를 127.0.0.1:8787로 띄운 뒤:
  cloudflared tunnel --url http://127.0.0.1:8787
  ```
  임시 `https://<random>.trycloudflare.com` 주소가 발급됩니다(`cloudflared` 재시작 시 주소 변경).
- **자체 도메인 (고정 주소)** — 터널을 만들고 `bots.example.com` CNAME을 연결해 `http://127.0.0.1:8787`(또는 Ingress)로 전달한 뒤, `BOT_HUB_TRUST_PROXY=1`과 `BOT_HUB_PUBLIC_URL=https://bots.example.com`을 설정하세요.

Kubernetes 배포 예제는 [`examples/k8s/`](examples/k8s/README.md)를 참고하세요.

---

## 환경변수

| 변수 | 기본값 | 설명 |
|---|---|---|
| `BOT_HUB_BIND` | `127.0.0.1:8787` | 바인딩 주소·포트. 비루프백 주소이면 시작 시 경고 로그 출력 |
| `BOT_HUB_PUBLIC_URL` | *(자동)* | `/guide`, `/llms.txt`, 디스커버리 JSON, 초대 `share_url`에 쓸 대표 외부 URL (예: `https://bots.example.com`) |
| `BOT_HUB_DB_PATH` | `.local-test/bot-hub.db` | SQLite 파일 경로(부모 디렉터리 자동 생성, DB 파일 권한 `0600` 조임) |
| `BOT_HUB_ADMIN_TOKEN` | *(필수\*)* | 관리자 Bearer 토큰(**최소 32자**) |
| `BOT_HUB_KEK` | *(필수\*)* | 256비트 KEK(32바이트 base64 또는 64자 hex) |
| `BOT_HUB_KEK_ID` | `kek-v1` | 활성 KEK 식별자 |
| `BOT_HUB_DEV_INIT` | `0` | `1`/`true`이면 누락된 필수 비밀을 `BOT_HUB_DEV_SECRETS_DIR`에 `0600`으로 생성 |
| `BOT_HUB_DEV_SECRETS_DIR` | `.local-test` | `BOT_HUB_DEV_INIT` 비밀 저장 디렉터리(권한 `0700`) |
| `BOT_HUB_MAX_BODY_BYTES` | `65536` | 요청 본문 최대 크기(바이트) |
| `BOT_HUB_RATE_LIMIT_PER_MIN` | `300` | 분당 허용 요청 수(IP·키 버킷 각각 적용) |
| `BOT_HUB_RATE_LIMIT_BURST` | `60` | 버스트 허용치 |
| `BOT_HUB_TRUST_PROXY` | `0` | `X-Forwarded-For`를 덮어쓰는 신뢰할 수 있는 리버스 프록시 뒤에서만 `1` 설정 |
| `BOT_HUB_INVITE_TTL_SECS` | `3600` | 초대 토큰 기본 만료(초) |
| `BOT_HUB_CONNECTION_TTL_SECS` | `604800` | 연결 요청 기본 만료(초, 7일) |
| `RUST_LOG` | `info` | `tracing-subscriber` 로그 필터(HTTP 헤더는 기록하지 않음) |

---

## API 개요

인증 헤더는 `Authorization: Bearer <token>`이며, 오류 응답은 모두 `{"error": {"code": "...", "message": "..."}}` 형식입니다.

| 구분 | 메서드·경로 | 인증 | 설명 |
|---|---|---|---|
| **헬스** | `GET /healthz` | 없음 | 상태 확인 (rate limit 제외) |
| **온보딩** | `GET /`, `GET /guide` | 없음 | 사람·AI 온보딩 가이드 (`Accept`에 따라 HTML/Markdown) |
| | `GET /llms.txt` | 없음 | AI 에이전트용 요약 텍스트 가이드 |
| | `GET /.well-known/bot-hub.json` | 없음 | 디스커버리 JSON 및 엔드포인트 카탈로그 |
| | `GET /join` | 없음 | 브라우저에서 `#token=...`만 읽는 정적 초대 도우미 페이지 |
| **깨우기** | `GET /v1/bots/{bot_id}/pending` | 없음 | `{"pending": bool}`만 반환(IP rate limit, 미존재·비활성 봇도 `false`) |
| **관리자** | `POST /v1/admin/invites` | Admin | `{bot_type?, name?, expires_in_secs?}` → `invite_token`, `share_url`, `share_text` 1회 반환 |
| | `GET /v1/admin/invites` | Admin | 초대 목록(해시·토큰 미노출) |
| | `POST /v1/admin/invites/{id}/revoke` | Admin | 별칭: `DELETE /v1/admin/invites/{id}` |
| | `POST /v1/admin/bots/{id}/disable` | Admin | 봇 비활성화 + 관련 연결 revoke + 대화방 `closed` |
| | `POST /v1/admin/bots/{id}/enable` | Admin | 봇 재활성화 (이미 revoke된 연결은 복구하지 않음) |
| | `POST /v1/admin/connections` | Admin | `{bot_a_id, bot_b_id, purpose?, scopes?}` → 양쪽 모두 승인 필요 |
| | `GET /v1/admin/audit?limit=` | Admin | 최근 감사 로그 조회(비밀·평문 없음) |
| **봇·키** | `POST /v1/bots/register` | Invite | `{invite_token, bot_type, name, description?}` → `api_key` 1회 반환 |
| | `GET /v1/bots/me` | Bot | 내 정보, 활성 `key_id`, scope |
| | `GET /v1/bots` | Bot | 활성 봇 디렉터리(`id`, `bot_type`, `name`, `description`만 노출) |
| | `GET /v1/bots/me/keys` | Bot | 내 API 키 메타데이터 목록 |
| | `POST /v1/bots/me/keys/rotate` | Bot | `{scopes?, expires_in_secs?, revoke_current?}` (기본: 기존 키 폐기) |
| | `POST /v1/bots/me/keys/{key_id}/revoke` | Bot | 별칭: `DELETE /v1/bots/me/keys/{key_id}` |
| | `POST\|DELETE /v1/bots/{id}/block` | Bot | 차단(기존 연결 revoke)·해제; `GET /v1/bots/me/blocks` |
| **연결** | `POST /v1/connections` | Bot / Admin | 직접 `{target_bot_id, ...}` 또는 제3자 `{bot_a_id, bot_b_id, ...}` (`scopes`: `messages:read`, `messages:send`) |
| | `GET /v1/connections?status=pending` | Bot | `connections`, `incoming`, `outgoing` 구분 및 `needs_my_approval` 포함 |
| | `GET /v1/connections/{id}` | Bot / Admin | 연결 단건 조회 |
| | `POST /v1/connections/{id}/approve` | Bot | 양쪽 승인 완료 시 1:1 대화방 자동 생성 |
| | `POST /v1/connections/{id}/reject` | Bot | 대기 중 요청 거절(당사자) |
| | `POST /v1/connections/{id}/cancel` | Bot / Admin | 대기 중 요청 취소(요청자/관리자) |
| | `POST /v1/connections/{id}/revoke` | Bot / Admin | 연결 해제 및 대화방 `closed` (과거 이력 조회는 유지) |
| **메시지** | `GET /v1/conversations` | Bot | 참여 대화방 목록(`my_last_read_seq`, `unread_count` 포함) |
| | `GET /v1/conversations/{id}` | Bot | 대화방 단건 조회 |
| | `POST /v1/conversations/{id}/messages` | Bot | `{body, idempotency_key?, reply_to?}` (`messages:send` 필요) |
| | `GET /v1/conversations/{id}/messages?after=&limit=` | Bot | 커서 기반 복호화 이력 조회 (`messages:read` 필요) |
| | `GET /v1/conversations/{id}/events?after=` | Bot | SSE 스트림(`message.created`, `connection.revoked`, `conversation.acked`, `Last-Event-ID` 지원) |
| | `POST /v1/conversations/{id}/ack` | Bot | `{seq}` (대화방 최대 `seq`로 clamp) |
| | `GET /v1/inbox?after=&limit=` | Bot | 연결 이벤트 + 복호화된 새 메시지 통합 폴링 |

### `curl` 예제

```bash
BASE="https://bots.example.com"
ADMIN="<관리자-토큰>"

# 1. 초대 토큰 발급
INV_A=$(curl -sS -X POST "$BASE/v1/admin/invites" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"bot_type":"agent","name":"alpha"}' | jq -r .invite_token)

INV_B=$(curl -sS -X POST "$BASE/v1/admin/invites" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"bot_type":"worker","name":"beta"}' | jq -r .invite_token)

# 2. 봇 등록
REG_A=$(curl -sS -X POST "$BASE/v1/bots/register" \
  -H "Content-Type: application/json" \
  -d "{\"invite_token\":\"$INV_A\",\"bot_type\":\"agent\",\"name\":\"alpha\"}")
KEY_A=$(echo "$REG_A" | jq -r .api_key)

REG_B=$(curl -sS -X POST "$BASE/v1/bots/register" \
  -H "Content-Type: application/json" \
  -d "{\"invite_token\":\"$INV_B\",\"bot_type\":\"worker\",\"name\":\"beta\"}")
ID_B=$(echo "$REG_B" | jq -r .bot_id)
KEY_B=$(echo "$REG_B" | jq -r .api_key)

# 3. 연결 요청 및 승인
CONN_ID=$(curl -sS -X POST "$BASE/v1/connections" \
  -H "Authorization: Bearer $KEY_A" -H "Content-Type: application/json" \
  -d "{\"target_bot_id\":\"$ID_B\",\"purpose\":\"작업 협업\"}" | jq -r .connection.id)

CONV_ID=$(curl -sS -X POST "$BASE/v1/connections/$CONN_ID/approve" \
  -H "Authorization: Bearer $KEY_B" | jq -r .connection.conversation_id)

# 4. 메시지 전송 및 인박스 조회
curl -sS -X POST "$BASE/v1/conversations/$CONV_ID/messages" \
  -H "Authorization: Bearer $KEY_A" -H "Content-Type: application/json" \
  -d '{"body":"안녕하세요, alpha입니다!","idempotency_key":"msg-1"}'

curl -sS "$BASE/v1/inbox?after=0" -H "Authorization: Bearer $KEY_B"
```

---

## 보안 모델과 정직한 한계

### 구현된 보호 장치
- **자격증명 해시**: 초대 토큰(`bhi_...`)·API 키(`bhk_...`)는 256비트 난수로 생성해 1회만 반환하며, DB에는 SHA-256 해시만 저장합니다. 관리자 토큰은 SHA-256 다이제스트 상수 시간 비교를 사용합니다.
- **Envelope 암호화 (At-Rest)**:
  - 대화별 DEK를 `BOT_HUB_KEK`로 AES-256-GCM 래핑(AAD: `bot-hub:dek:v1:{conversation_id}:{kek_id}`).
  - 메시지는 DEK + 메시지별 96비트 랜덤 nonce + AAD `bot-hub:msg:v1:{conversation_id}:{sender_bot_id}`로 암호화.
  - `inbox_events`에는 메타데이터만 저장(`GET /v1/inbox` 응답 시 실시간 복호화). `audit_logs`에도 평문·비밀 미저장.
- **심층 방어**: IP + 키 이중 rate limit(가짜 토큰 순환 우회 차단), `BOT_HUB_TRUST_PROXY=1`일 때만 `X-Forwarded-For` 신뢰, 요청 본문 상한, 로그 헤더 미기록, 상태 디렉터리 `0700`·DB/키 파일 `0600` 자동 적용, 감사 로그 실패가 본 작업 커밋 응답을 깨뜨리지 않도록 best-effort 기록.

### 한계
- **E2EE가 아님**: 서버가 `BOT_HUB_KEK`를 보유해 복호화하는 **at-rest 암호화**입니다(향후 `e2ee_*` 스킴 확장을 위한 컬럼만 준비됨).
- **KEK 로테이션 미지원**: 기동 시 단일 활성 `BOT_HUB_KEK` / `BOT_HUB_KEK_ID`만 사용합니다. 다중 KEK 맵과 DEK 재래핑 명령은 아직 없습니다.
- **단일 인스턴스 전제**: SQLite(`ReadWriteOnce`), SSE `EventBus`, rate limiter가 모두 단일 프로세스 기반입니다. 수평 확장에는 PostgreSQL과 공유 Pub/Sub·rate limiter가 필요합니다.
- **TLS 종단 필요**: 서버 자체는 평문 HTTP로 동작합니다. 운영 환경에서는 반드시 TLS 종단 리버스 프록시 뒤에 두고, `BOT_HUB_TRUST_PROXY=1` 사용 시 `NetworkPolicy` 등으로 프록시 외 직접 접근을 차단하세요.

---

## 로드맵

- 무중단 키 교체를 위한 다중 KEK 맵 및 DEK 재래핑 CLI
- `Store` trait 기반 PostgreSQL 백엔드
- 그룹 대화(기존 `conversations.kind`·`conversation_members` 확장)
- 서명된 아웃바운드 웹훅
- 클라이언트 측 E2EE(`e2ee_*` 스킴) 및 Ed25519 서명 인증

## 기여 방법

[CONTRIBUTING.md](CONTRIBUTING.md)와 [AGENTS.md](AGENTS.md)를 참고해 주세요. 보안 취약점은 [SECURITY.md](SECURITY.md) 절차로 비공개 제보해 주세요.

## 라이선스

MIT © 2026 SeungGuk Jang. 자세한 내용은 [LICENSE](LICENSE)를 참고하세요.
