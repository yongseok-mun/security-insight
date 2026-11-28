# Security Insight

한국어 보안 인텔리전스 대시보드. CVE 우선순위, 영향 범위, 안전한 점검 절차와 뉴스 원문을 한 화면에서 확인한다.

## 실행

```sh
npm run dev
```

브라우저에서 http://localhost:4173/ 을 연다. `npm run check`로 JavaScript 구문을 확인하고 `python3 collect.py`로 스냅샷을 갱신한다.

## 수집과 배포

- cve.now 최신 목록을 NVD 최근 공개 데이터와 CVE ID로 결합한다. CISA KEV 신규 등재 항목도 살펴볼 수 있다. CVSS, EPSS와 KEV는 출처와 결측 상태를 함께 표시한다.
- 보호나라, 데일리시큐, ZDNet Korea, Google 뉴스, The Hacker News, BleepingComputer의 제목·발행 시각·원문 링크를 수집한다. ZDNet Korea는 Google 뉴스 RSS를 경유한다.
- GitHub Pages의 게시 소스를 **GitHub Actions**로 설정한다. 워크플로는 기본 브랜치 푸시, 수동 실행 및 두 시간 간격으로 수집해 정적 스냅샷을 배포한다. 이전 수집 상태는 캐시로 보존한다. 저장소의 `data.json`은 초기 스냅샷이다.
- 이 서비스는 NVD 데이터를 사용하며 NVD의 보증이나 인증을 받지 않았다.

## Teams 알림

수집이 끝날 때마다 `alerts.py`가 새로 생긴 항목만 Microsoft Teams 채널로 보낸다.

- **보내는 항목**: CISA KEV 전체 카탈로그 기준 신규 등재, 랜섬웨어 악용 전환, 조치 기한 변경, 기한 D-3·당일 알림, 출처 수집 실패와 복구. 관심 제품을 설정하면 해당 제품의 신규 공개·KEV 등재·패치 정보 변경도 보낸다.
- **설정**
  1. Teams 채널 → 워크플로 → "웹후크 요청이 수신되면 채널에 게시" 템플릿으로 URL을 만든다. 워크플로에는 공동 소유자를 지정한다.
  2. 저장소 Settings → Secrets and variables → Actions에 `TEAMS_WEBHOOK_URL`을 등록한다.
  3. (선택) 관심 제품을 `WATCH_PRODUCTS` Secret에 한 줄에 하나씩 넣는다. 저장소와 Actions 로그가 공개이므로 관심 제품은 파일로 커밋하지 않는다. 스크립트는 관심 제품 이름과 일치한 CVE를 로그나 캐시에 남기지 않는다.
- URL이 없으면 아무것도 보내지 않고 건수만 로그에 남긴다. 첫 실행은 기준선만 기록한다. 전송에 실패하면 다음 수집 때 다시 보낸다.
- **정기 브리핑**: 같은 웹후크로 오전(07~10시)·오후(12~15시) KST에 한 번씩 브리핑 카드를 게시한다. KEV 신규·기한 임박·기한 지남 건수, 우선 확인할 CVE 5건(기한 7일 내 → 신규 고위험 → 기한 지난 순), 최근 KISA 공지, 2주 내 정기 패치일을 담는다. GitHub Actions 예약 실행이 늦어지면 게시 시각도 늦어질 수 있다.
- 조치 기한은 CISA 기준이며 사내 기한과 다를 수 있다.

## 원격 MCP

공개 CVE·뉴스·변경 이력을 읽기 전용으로 조회하는 Worker와 관리자 키 화면의 배포 방법은 [MCP 안내](mcp/README.md)를 참고하세요.
