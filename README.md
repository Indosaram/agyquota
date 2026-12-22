# agyquota

agy CLI 계정 여러 개의 5시간/주간 잔여 quota를 조회해 가장 여유 있는 계정으로 토큰을 로테이션하고, 공유 디렉토리의 `antigravity-oauth-token` 파일을 원자적으로 갱신하는 Go 단일 바이너리입니다. 클라이언트는 그 파일을 네트워크로 마운트해 로컬 토큰 파일과 macOS 키체인에 동기화합니다.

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

### 로테이션 정책

기본 정책은 `target_group="Claude and GPT models"`, `poll_seconds=60`, `rotate_below=10`, `sticky_above=15`, `margin=20`, `probe_timeout_seconds=15`, `max_consecutive_failures=3`입니다.

- 계정 점수 `score = min(five_hour, weekly)` (five_hour가 disabled면 weekly)
- health가 `ok`가 아니거나, 대상 그룹이 disabled이거나, weekly/five_hour가 0이면 사용 불가
- 현재 계정 점수가 `sticky_above` 이상이면 유지
- `score < rotate_below`이고 최고 후보가 `현재 score + margin` 이상이면 교체
- 동률이면 주간 잔여가 큰 쪽 → 주간 리셋이 늦은 쪽 → ID 사전순
- `use <id>`는 pin을 걸고 pin이 있는 동안은 점수와 무관하게 그 계정을 고정
- 후보가 모두 불가하면 마지막 토큰을 유지하고 가장 빠른 리셋 시각에 다음 tick을 예약

정책은 `set-policy`로 바꿉니다.

```sh
agyquota set-policy --target-group "Gemini Models" --poll 60
agyquota use acct-02     # pin
agyquota unuse
```

### 서버 실행

```sh
agyquota serve --export-dir /srv/agy-export          # 데몬 (SIGINT/SIGTERM까지)
agyquota serve --once --export-dir /srv/agy-export   # 한 tick만
agyquota export --export-dir /srv/agy-export         # 한 tick만 (별칭)
agyquota status
```

공유 디렉토리(`--export-dir`, 기본 `<state-dir>/export`)에는 `antigravity-oauth-token` 파일 하나만 노출합니다. 파일은 temp + fsync + rename + 디렉토리 fsync로 교체되며 mode 0600입니다. 클라이언트의 심링크는 경로 기준이라 rename 뒤에도 새 inode를 따라갑니다. NFS/SMB는 attribute cache 지연이 있을 수 있으니 `actimeo=1` 같은 짧은 캐시 옵션을 권장합니다.

### probe 동작

```
HOME=<state-dir>/probe/<id>  agy usage --json
HOME=<state-dir>/probe/<id>  agy login --status
```

- 격리 HOME에서는 macOS의 `security find-generic-password`가 키체인을 못 찾아서 agy가 파일 저장소로 폴백합니다.
- probe 후 격리 HOME의 토큰 파일이 바뀌었으면(만료 토큰 자동 refresh write-back) 새 토큰을 회수해 계정 레코드에 저장하고, 현재 계정이면 export 파일도 다시 씁니다.
- `agy login --status` 이메일이 계정 기록과 다르면 `health=storage_mismatch`로 표시하고 선택에서 제외합니다.
- 무효 토큰(`Please sign in`)은 `health=invalid_token`, 실행 실패/타임아웃은 3회 연속 시 `health=unreachable`입니다.
- 5시간 한도가 0%이고 리셋 시각이 미래인 계정은 리셋 이후까지 probe를 건너뜁니다.

## 클라이언트

### macOS (기본 `sync` 모드)

macOS의 agy 1.6.2 CLI는 토큰 파일보다 **Keychain 항목 `service=gemini`, `account=antigravity`**를 먼저 읽습니다(SSH 세션에서도 동일). 그래서 클라이언트는 마운트 파일이 바뀌면 로컬 토큰 파일과 키체인을 함께 갱신해야 합니다.

```sh
agyquota client setup --mount /mnt/agy-export/antigravity-oauth-token
# -> ~/.config/agyquota/client.json 생성
# -> 기존 토큰 파일/키체인을 ~/.config/agyquota/ 아래에 1회 백업
# -> 로컬 토큰 파일을 원자적으로 교체하고 security -i로 키체인을 갱신
# -> ~/Library/LaunchAgents/ai.indo.agyquota.sync.plist 설치 및 launchctl bootstrap

agyquota client sync --once     # 한 번만 동기화
agyquota client sync            # 2초 폴링 데몬
agyquota client check           # 마운트/로컬 파일/키체인 일치 + agy login --status 확인
```

키체인 쓰기는 `security -i` 표준입력으로 `add-generic-password -U -s "gemini" -a "antigravity" -w "go-keyring-base64:<b64>"`를 보내 토큰을 argv·셸 히스토리에 남기지 않습니다.

### 리눅스 / 키체인 없는 클라이언트 (`file` 모드)

```sh
agyquota client setup --mount /mnt/agy-export/antigravity-oauth-token --link --no-agent --no-keychain
```

로컬 토큰 경로를 마운트 파일로 심링크합니다. 키체인을 쓰지 않는 환경의 claude 등에서 유효합니다.

### 클라이언트 옵션

- `--config PATH`: 기본 `~/.config/agyquota/client.json`
- `--local-token PATH`: 기본 `~/.gemini/antigravity-cli/antigravity-oauth-token`
- `--no-keychain`: 키체인 백업/갱신/검사 생략
- `--no-agent`: LaunchAgent 설치 생략 (리눅스에서는 systemd 유닛 예시를 출력)
- `client sync --mount PATH --once`: 설정 파일 없이 한 번만 동기화
- `client check`는 불일치가 있으면 종료코드 1

## 알려진 제약

- 데몬 제어용 Unix 소켓은 두지 않았습니다. 모든 상태 변경은 `lock` 파일 flock으로 직렬화되고, `serve`는 매 tick마다 state/accounts를 다시 읽습니다. `use`/`remove`/`probe`는 CLI가 직접 export까지 반영합니다.
- `serve`는 한 tick 안에서 계정을 순차 probe합니다(각 최대 15초).
- `agy usage` 호출이 쿼터를 소모하는지, `agy server`를 켰을 때 토큰 캐시가 있는지는 미실측입니다.
- `add --login`의 대화형 로그인 전체 경로는 자동 테스트하지 않았습니다.
- 아직 같은 이메일의 계정 2개를 실제 agy로 동시에 검증하지는 않았고, 유닛/통합 테스트는 가짜 `agy` 스크립트로 합니다.
- 다계정 로테이션이 각 서비스 약관에 저촉되는지는 사용자 판단 영역입니다.
