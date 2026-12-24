# agyquota

agy CLI 계정 여러 개의 5시간/주간 잔여 quota를 조회해 가장 여유 있는 계정으로 토큰을 로테이션하고, 공유 디렉토리의 `antigravity-oauth-token` 파일을 원자적으로 갱신하는 Go 단일 바이너리입니다. 클라이언트는 그 파일을 네트워크로 마운트해 주기적으로 폴링하며 로컬 토큰 파일과 macOS 키체인에 병합 동기화합니다.

- 언어: Go 1.25, 외부 의존성 0 (표준 라이브러리만)
- 계획서: `/Users/indo/code/project/.omo/plans/agy-quota-rotation-plan.md`

## 빌드

```sh
go build -o bin/agyquota .
go test ./...
```

## 서버

상태 디렉토리 기본값은 `~/.local/share/agyquota`입니다. 파일은 이렇게 배치됩니다.

```
state.json                  # current, pin, last_rotation, policy, next_tick
accounts/<id>.json          # 계정 토큰 원본 + quota + health (0600)
audit.jsonl                 # rotate/export/probe/adopt 이력 (토큰 값 없음)
probe/<id>/                 # 계정별 격리 HOME (probe 전용)
export/antigravity-oauth-token  # 공유 노출 파일 (원자 교체)
lock                        # flock
```

### 계정 등록

```sh
# 이미 파일로 가진 토큰 가져오기
agyquota add --name acct-01 --from /path/token.json

# 서버의 현재 agy 토큰 파일(~/.gemini/antigravity-cli/antigravity-oauth-token) 가져오기
agyquota add --name acct-01 --from-default

# 격리 HOME에서 agy login --no-browser 실행 후 가져오기 (대화형)
agyquota add --name acct-02 --login

agyquota list
agyquota probe acct-01
agyquota remove acct-01
```

`add`는 계정 ID를 `^[A-Za-z0-9][A-Za-z0-9._-]*$`로 검증하고 기존 계정과 중복이면 login/probe 전에 실패합니다. `remove`는 계정이 없으면 오류로 종료하고, 현재 계정을 제거했을 때 대체 계정이 없으면 export 파일과 `probe/<id>` 디렉터리를 함께 삭제합니다.

### 로테이션 정책

기본 정책(`domain.DefaultPolicy`)은 다음과 같습니다.

- `target_group="Claude and GPT models"`
- `poll_seconds=30` (이전 60)
- `rotate_below=20` (이전 10)
- `sticky_above=20` (이전 15)
- `margin=20` (유지)
- `probe_timeout_seconds=15` (serve/export/add/probe가 정책값 사용; CLI에서 `--probe-timeout`을 명시하면 그 값이 우선)
- `max_consecutive_failures=3`

선택 규칙:

- 계정 점수 `score = min(five_hour, weekly)` (`five_hour`가 없으면 `weekly`)
- health가 `ok`가 아니거나, 대상 그룹이 disabled이거나, `weekly`/`five_hour`가 0이면 사용 불가
- 현재 계정 점수가 `sticky_above` 이상이면 유지
- `score < rotate_below`이고 최고 후보가 `현재 score + margin` 이상이면 교체
- 동률이면 주간 잔여가 큰 쪽 → 주간 리셋이 늦은 쪽 → ID 사전순
- `use <id>`는 pin을 걸고 pin이 있는 동안은 점수와 무관하게 그 계정을 고정
- 후보가 모두 불가하면 마지막 토큰을 유지하고, 대상 그룹(`target_group`)에서 0%로 소진된 한도의 리셋 시각만으로 계정별 가장 늦은 미래 리셋을 구해 계정들 중 가장 빠른 시각 +5초에 다음 tick을 예약합니다. 0% 한도가 없거나 리셋 시각이 없거나 파싱할 수 없으면 `poll_seconds` 후에 다음 tick을 예약합니다.

`set-policy`는 `--poll`>0, `--probe-timeout`>=1s, `--max-failures`>0, `--rotate-below`/`--sticky-above` 0~100, `--margin`>=0만 저장하고 `--target-group`은 `Gemini Models` 또는 `Claude and GPT models`만 허용합니다(`serve`/`export`의 같은 플래그도 동일 검증). `--probe-timeout`은 모든 명령에서 Go duration(예: `30s`)이며 정책 파일에는 정수 초로 내림 저장합니다. 상태 파일에 일부 필드만 있거나 `null`인 필드는 기본값으로 채우고, 백분율이 범위 밖이거나 음수면 기본값으로 되돌리며, 명시된 0은 유지합니다. `target_group`이 알 수 없는 값이면 기본값으로 되돌립니다.

정책은 `set-policy`로 바꿉니다.

```sh
agyquota set-policy --target-group "Gemini Models" --poll 30
agyquota set-policy --rotate-below 20 --sticky-above 20 --margin 20
agyquota set-policy --probe-timeout 30s
agyquota use acct-02     # pin
agyquota unuse
```

### 서버 실행

```sh
agyquota serve --export-dir /srv/agy-export          # 데몬 (SIGINT/SIGTERM까지)
agyquota serve --once --export-dir /srv/agy-export   # 한 tick만
agyquota export --export-dir /srv/agy-export         # serve --once 별칭 (같은 --target-group/--poll 지원)
agyquota status
```

공유 디렉토리(`--export-dir`, 기본 `<state-dir>/export`)에는 `antigravity-oauth-token` 파일 하나만 노출합니다. 파일은 temp + fsync + rename + 디렉토리 fsync로 원자적으로 교체되며 mode `0600`입니다. 클라이언트는 마운트된 파일을 주기적으로 폴링(기본 2초)해 로컬 토큰 파일로 복사·병합 동기화합니다. NFS/SMB는 attribute cache 지연이 있을 수 있으니 `actimeo=1` 같은 짧은 캐시 옵션을 권장합니다. `serve`는 tick 후 `min(next_tick, poll_seconds)`만큼 대기하므로 `add`/`use`/`remove`/`set-policy` 같은 CLI 상태 변경이 늦어도 `poll_seconds` 안에 반영됩니다. `export`와 `serve --once`는 tick 중 export/state 저장 오류가 있으면 경고를 출력하고 exit 1로 종료합니다.

### probe 동작

```
HOME=<state-dir>/probe/<id>  agy usage --json
HOME=<state-dir>/probe/<id>  agy login --status
```

- 격리 HOME에서는 macOS의 `security find-generic-password`가 키체인을 못 찾아서 agy가 파일 저장소로 폴백합니다.
- probe 후 격리 HOME의 토큰 파일이 바뀌었으면(만료 토큰 자동 refresh write-back) 새 토큰이 `ValidateToken`을 통과할 때만 회수해 계정 레코드에 저장하고, 현재 계정이면 export 파일도 다시 씁니다. 유효하지 않은 토큰이면 기존 토큰을 유지합니다.
- `agy login --status` 이메일이 계정 기록과 다르면 `health=storage_mismatch`로 표시하고 선택에서 제외합니다. `login --status`가 실패해 이메일을 확인할 수 없을 때는 기존 `storage_mismatch`와 `last_error`를 유지합니다.
- 무효 토큰(출력에 `sign in`이 대소문자 무시로 포함)은 `health=invalid_token`, 실행 실패/타임아웃은 3회 연속(`max_consecutive_failures=3`) 시 `health=unreachable`입니다.
- **probe 건너뛰기(`probeDue`)**: 정책의 `target_group` quota만 확인합니다(비대상 그룹의 0%는 probe를 막지 않음). 대상 그룹의 0%인 `weekly`/`five_hour` 한도마다 리셋 시각을 확인해, 모든 0% 한도에 파싱 가능한 리셋 시각이 있으면 `max(그 리셋 시각들) + 5초`까지 probe를 건너뜁니다. 이미 지난 리셋과 미래 리셋이 섞여 있으면 미래 리셋들 중 가장 늦은 시각 + 5초가 기준이며, 0% 한도 중 하나라도 리셋 시각이 없거나 파싱할 수 없으면(예: 지난 리셋 + 누락 리셋) 즉시 probe합니다. 0% 한도가 아예 없거나 모든 리셋 + 5초가 지났으면 probe합니다.
- 계정 파일 하나가 깨져 있거나 읽을 수 없어도 나머지 계정은 계속 list/probe합니다.

## 클라이언트

### macOS (기본 `sync` 모드)

macOS의 agy 1.6.2 CLI는 토큰 파일보다 **Keychain 항목 `service=gemini`, `account=antigravity`**를 먼저 읽습니다(SSH 세션에서도 동일). 그래서 클라이언트는 마운트 파일과 로컬 저장소를 비교해 로컬 토큰 파일과 키체인을 함께 동기화합니다.

```sh
agyquota client setup --mount /mnt/agy-export/antigravity-oauth-token
# -> ~/.config/agyquota/client.json 생성
# -> 기존 토큰 파일(~/.config/agyquota/backup-antigravity-oauth-token)과
#    키체인(~/.config/agyquota/keychain-backup.txt)을 1회 백업 (mode 0600)
# -> 로컬 토큰 파일을 원자적으로 교체하고 security -i로 키체인을 갱신
# -> ~/Library/LaunchAgents/ai.indo.agyquota.sync.plist 설치 및 launchctl bootstrap

agyquota client sync --once     # 한 번만 동기화
agyquota client sync            # 2초 폴링 데몬
agyquota client check           # 마운트/로컬 파일/키체인 정합성 + agy login --status 확인
```

`setup`은 `--config`·`--mount`·`--local-token`·바이너리 경로를 절대 경로로 정규화해 저장하며, LaunchAgent plist는 `client sync --config <절대경로>`로 실행하고 기존 agent는 `launchctl bootout` 후 `launchctl bootstrap`합니다(bootstrap 실패 시 exit 1). systemd 유닛 예시의 `ExecStart`에도 같은 `--config`가 포함됩니다.

키체인 쓰기는 `security -i` 표준입력으로 `add-generic-password -U -s "gemini" -a "antigravity" -w "go-keyring-base64:<b64>"`를 보내 토큰을 argv·셸 히스토리에 남기지 않습니다. `security` 호출은 기본 10초 타임아웃(`SecurityKeychain.Timeout`)으로 제한되고, `client sync` 루프는 SIGINT/SIGTERM 컨텍스트로 진행 중인 키체인 호출도 취소합니다.

#### 병합 규칙 (`SyncOnce`)

로컬 `agy`가 토큰을 자체 갱신할 때 `refresh_token`이 재사용되는 것이 실측되었기 때문에, 단순 덮어쓰기를 하면 로컬 갱신 토큰이 마운트의 이전 액세스 토큰으로 되돌아가며 불필요한 재갱신(churn)이 생깁니다. 이를 막기 위해 `SyncOnce`는 다음 기준으로 기준(canonical) 토큰을 결정합니다.

- 마운트 토큰을 기준값으로 시작합니다.
- 로컬 파일 또는 키체인 후보는 **같은 `refresh_token`**(문자열 정확 일치, 공백 트리밍 없음)이고 **파싱 가능한 `expiry`가 기준보다 엄격히 더 늦을 때만** 기준값을 대체할 수 있습니다. 기준(마운트)에 파싱 가능한 `expiry`가 없고 후보에 있으면 후보가 이깁니다. 후보의 `expiry`가 없거나 파싱할 수 없으면 후보는 기준값을 대체하지 않습니다.
- `refresh_token`이 다르면(서버 계정 로테이션) **마운트가 우선**합니다.
- `expiry`가 같으면 **마운트가 우선**합니다. 로컬과 키체인 후보가 마운트보다 늦은 같은 `expiry`로 서로 다르면 바이트 사전순으로 큰 후보를 선택해 후보 순서와 무관하게 결정적입니다.
- 로컬 파일, 키체인 순서로 기준값과 다를 때만 기록합니다. 로컬 토큰이 심링크이거나 일반 파일의 mode가 `0600`이 아니면 바이트가 같아도 `0600` 일반 파일로 교체합니다. 따라서 로컬에서 갱신된 동일 `refresh_token` + 더 늦은 `expiry` 토큰은 동기화 후에도 유지됩니다. `file` 모드에서는 (`no_keychain` 누락 등 레거시 설정이어도) 키체인을 읽거나 쓰지 않습니다. `sync` 모드에서 `no_keychain=false`인데 키체인이 nil이면 동기화를 오류로 중단합니다.

#### `client check` 판정

- 로컬 파일/키체인 토큰이 마운트와 바이트 단위로 같거나, 같은 `refresh_token`이면서 마운트보다 엄격히 늦은 파싱 가능 `expiry`를 가지면 정상으로 판정합니다(마운트에 `expiry`가 없으면 유효한 `expiry` 후보 허용).
- 오래됐거나(stale), `expiry`가 같으면서 바이트가 다르거나, 다른 `refresh_token`·무효 토큰이면 불일치로 판정하고 종료코드 `1`을 반환합니다. `mode=file`이면 설정의 `no_keychain`과 무관하게 키체인 검사를 건너뜁니다.
- `agy login --status`의 `Signed in as <email>`이 mount 토큰의 `id_token_email`과 다르면(대소문자 무시) 불일치로 판정합니다.

### 리눅스 / 키체인 없는 클라이언트 (`file` 모드)

```sh
agyquota client setup --mount /mnt/agy-export/antigravity-oauth-token --link --no-agent
```

`--link`는 하위 호환을 위해 남긴 레거시 플래그 이름이며, 현재 `file` 모드는 **심링크가 아니라 키체인 없는 로컬 복사 동기화 모드**입니다.

- `client setup`은 기존 로컬 토큰(심링크면 링크를 따라 읽은 내용, dangling symlink면 백업 없이 진행)을 `~/.config/agyquota/backup-antigravity-oauth-token`에 1회 백업하고 `no_keychain=true`를 강제합니다(`--no-keychain`을 함께 붙여도 무방). 백업 통계·읽기 오류는 조용히 무시하지 않고 실패로 보고합니다.
- 초기 파일 복사는 기존 로컬 파일을 먼저 삭제하지 않고 `SyncOnce`로 병합합니다. 따라서 `--mount`와 `--local-token`이 같은 파일이어도 안전하고, 다시 `setup`해도 로컬에 있던 더 최신 동일 `refresh_token` 토큰을 되돌리지 않습니다. 초기 동기화가 실패하면 `client.json`을 저장하지 않습니다.
- 로컬 토큰 경로에는 심링크가 아닌 mode `0600` 일반 파일 복사본을 원자적으로 씁니다.
- `client.json`은 `mode=file`로 저장되며, `client sync` 루프가 위 병합 규칙대로 동기화해 로컬에서 갱신된 동일 `refresh_token` 토큰을 보존합니다.
- 과거 심링크 방식으로 생성된 레거시 로컬 토큰도 `client check`가 읽고 허용하며(바이트 일치 또는 동일 `refresh_token` + 더 늦은 유효 `expiry`), 다음 `SyncOnce`에서 바이트가 같아도 일반 파일로 교체됩니다.
- **심링크 폐기 사유(실측)**: 격리 HOME에서 실제 `agy` 1.6.2로 확인한 결과, 만료된 토큰 경로가 심링크일 때 토큰 갱신이 일어나면 대상 디렉토리·파일이 읽기 전용이어도 심링크 자체가 일반 파일로 교체되고 대상 파일은 변경되지 않았습니다.

### 클라이언트 옵션

- `--config PATH`: 기본 `~/.config/agyquota/client.json`
- `--local-token PATH`: 기본 `~/.gemini/antigravity-cli/antigravity-oauth-token`
- `--no-keychain`: 키체인 백업/갱신/검사 생략 (`file` 모드에서는 자동 적용)
- `--no-agent`: LaunchAgent 설치 생략 (macOS 이외 환경에서 이 옵션을 빼면 `~/.config/systemd/user/agyquota-sync.service` 유닛 예시를 출력)
- `--poll SEC` (`client sync`): 폴링 주기 덮어쓰기 (기본 2초)
- `client sync --mount PATH --once`: 설정 파일 없이 한 번만 동기화
- `client check`: 불일치가 있으면 종료코드 `1`

## 다중 머신 운영

- 모든 클라이언트가 동일한 export 파일을 공유하므로 **현재 선택된 계정 1개의 quota를 함께 소모**합니다.
- NFS/SMB의 attribute cache 때문에 서버 교체 시점이 늦게 보일 수 있으므로 마운트에 `actimeo=1` 같은 짧은 캐시 옵션을 권장합니다.
- 서버 기본 폴링은 `poll_seconds=30`입니다. 여러 머신에서 소모가 빠르면 `agyquota set-policy --poll 10`~`15`처럼 주기를 낮출 수 있습니다.
- 동시 사용량을 고려해 `agyquota set-policy --rotate-below ... --sticky-above ... --margin ...`으로 임계치 여유분을 조정하세요.
- 오프라인이거나 마운트 갱신이 지연된 클라이언트는 마지막 로컬 토큰을 그대로 유지합니다.
- 이미 실행 중인 `agy` 요청(in-flight) 도중 토큰이 바뀔 때의 동작은 아직 충분히 검증되지 않았습니다.

## 알려진 제약

- 데몬 제어용 Unix 소켓은 두지 않았습니다. 모든 상태 변경은 `lock` 파일 flock으로 직렬화되고, `serve`는 매 tick마다 state/accounts를 다시 읽습니다. `serve` 대기는 `next_tick`과 `poll_seconds` 중 짧은 쪽이라 CLI 상태 변경은 늦어도 `poll_seconds` 안에 반영됩니다. `use`/`remove`/`probe`는 CLI가 직접 export까지 반영합니다(`probe`는 `--export-dir`를 지원하고 export 실패를 오류로 처리합니다).
- `serve`는 한 tick 안에서 계정을 순차 probe합니다. 타임아웃은 정책 `probe_timeout_seconds`(기본 15초)를 따르며, 명령행 `--probe-timeout`(모든 명령에서 duration, 예: `30s`)을 명시하면 그 값이 우선합니다.
- 장기 실행 중인 `agy` 세션 도중 계정이 로테이션될 때의 동작은 실제 계정 2개로 실측하지 않았습니다.
- 테스트 당시 `agy server`가 비활성 상태여서, 활성화 시 토큰 캐시 여부와 `agy usage` 호출의 쿼터 소모 여부는 미실측입니다.
- macOS 키체인의 실제 E2E 검증은 M0 수준에 한정됩니다.
- `add --login`의 대화형 로그인 전체 경로는 자동 테스트하지 않았습니다.
- 유닛/통합 테스트는 가짜 `agy` 스크립트로 수행하며, 실제 계정 2개를 동시에 붙인 검증은 아직 진행하지 않았습니다.
- 다계정 로테이션이 각 서비스 약관에 저촉되는지는 사용자 판단 영역입니다.

## 공용 서버 모드 (내장 HTTP/HTTPS + 서버 발급 인증키)

NFS/SMB 마운트 대신 바이너리 자체의 HTTP/HTTPS 서버와 서버 발급 API 인증키로 원격 클라이언트를 연결할 수 있습니다.

### 1. 서버: 인증키 발급 및 HTTP/HTTPS 데몬 실행

```bash
# 인증키 발급 (평문은 1회만 출력, 서버에는 SHA-256 해시만 auth-keys.json(0600)에 저장)
agyquota key create --name macbook-pro
agyquota key list
agyquota key revoke <key-id>

# 내장 HTTP 서버 실행 (활성 키가 없으면 시작 시 default 키를 자동 발급해 1회 출력)
agyquota serve --listen :8080

# 직접 TLS를 붙이는 경우 (또는 앞단에 Caddy/Nginx로 HTTPS 종단)
agyquota serve --listen :8443 --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem
```

- `GET /healthz`: 무인증 헬스체크
- `GET /v1/token`: `Authorization: Bearer <API키>` 필수, `ETag` / `If-None-Match`(`304 Not Modified`) 지원, `key create` / `key revoke`는 서버 재시작 없이 즉시 반영
- `GET /v1/pool`: 같은 키 인증, 읽기 전용. 계정별 Gemini·Claude 주간/5시간 남은 % 와 초기화 시각, 현재 계정, 그룹별 합계(쓸 수 있는 계정 수·가장 많이 남은 계정·다음 초기화·소진 계정 복귀 시각). 토큰은 넣지 않고 메일은 `ab***@example.com` 처럼 가립니다.

### 2. 클라이언트: 서버 주소 + 인증키로 연결

```bash
# macOS (로컬 파일 + 키체인 동기화 + LaunchAgent 등록)
agyquota client setup --server https://quota.example.com --api-key agyk_...

# Linux / 키체인 없는 환경 (file 모드)
agyquota client setup --server https://quota.example.com --api-key agyk_... --link --no-agent

# 환경변수로 키 전달 가능 (셸 히스토리 노출 방지)
AGYQUOTA_API_KEY=agyk_... agyquota client setup --server https://quota.example.com

# 수동 동기화 및 정합성 확인
agyquota client sync --once
agyquota client check

# 풀 전체 남은 양·초기화 시각 (client.json 의 서버·키 사용, 시각은 UTC)
agyquota client pool
agyquota client pool --json
# 마운트 모드 설정이거나 설정이 없으면 서버를 직접 지정
AGYQUOTA_API_KEY=agyk_... agyquota client pool --server https://quota.example.com
```
