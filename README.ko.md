# saferico-audit-mcp

[English](README.md) · [العربية](README.ar.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · **한국어** · [Português (BR)](README.pt-BR.md)

**AI 코딩 에이전트를 위한 무료 Solidity 감사 루프: 공격 표면을 그리고, 스캔하고, 우선순위를 정하고, 고치고, 수정을 검증하고, 오탐을 기록하고, SARIF로 내보냅니다. 탐지 엔진은 당신의 기계에서 돌아갑니다.**

[![version](https://img.shields.io/badge/version-0.3.0-2ea44f)](https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-117%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![이 서버와의 실제 MCP 세션: 클라이언트가 stdio로 시작하고, examples/token의 공격 표면을 묻고, 스캔하고, 우선순위가 매겨진 계획을 받고, 코드가 붙은 지적 하나를 열고, 고친 계약을 다시 스캔해 전후 수치를 받습니다](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ 대안과의 비교](docs/COMPARISON.md)

*모형이 아니라 실제 세션을 녹화한 것입니다. 클라이언트는 이 저장소의 `bin/server.mjs`와 stdio로 MCP를 주고받고, 화면의 모든 값은 서버가 돌려준 응답입니다.*

## 왜 이것이 있는가

스캐너를 돌리는 일은 에이전트도 이미 할 수 있습니다. 할 수 없는 것은 일을 끝내는 것입니다. 30건의 지적 중 무엇을 먼저 고칠지 정하고, 그 편집이 효과가 있었음을 보이고, 오탐이었던 것을 조용히 보고서에 남기지 않고 기록하는 세 가지입니다.

이 세 가지가 스캔과 감사 루프의 차이며, 이 서버가 더하는 것입니다. 원시 스캔은 심각도 순으로 정렬되는데, 읽기에는 맞고 고치기에는 틀립니다. 같은 결함이 함수마다 한 번씩 나타나기 때문입니다. `saferico_verify_fix`는 줄 번호가 아니라 탐지기·파일·함수로 대조하므로, 수정 하나가 다섯 건의 새 지적으로 읽히지 않습니다. `saferico_dismiss`는 오탐을 게이트에서 빼되 이유를 붙여 모든 보고서에 남깁니다.

엔진 자체는 [saferico-cli](https://github.com/Saferico/saferico-cli)(MIT, 의존성으로 설치)이며 203개 취약점 분류에 대한 201개 탐지기를 가집니다. 당신의 프로세스에서, 당신의 파일에 대해 돕니다. 아무것도 업로드되지 않고 새어 나갈 키도 없습니다. 서명된 사람의 감사는 [saferico.com](https://saferico.com)의 별도 계약으로 남고, 이 서버는 자동 경로를 정직하게 유지하고 사람이 필요할 때 인계 문서를 쓰기 위해 존재합니다.

## 설치

명령 한 줄, 빌드 단계 없음, 전역 설치 없음:

```bash
npx -y github:Saferico/saferico-audit-mcp
```

이것이 stdio에서 서버를 띄웁니다. MCP 클라이언트가 원하는 형태입니다. 클라이언트를 그쪽으로 향하게 하세요.

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor, Claude Desktop, 또는 JSON을 받는 아무 클라이언트** (`~/.cursor/mcp.json` 등):

```json
{
  "mcpServers": {
    "saferico-audit": {
      "command": "npx",
      "args": ["-y", "github:Saferico/saferico-audit-mcp"]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.saferico-audit]
command = "npx"
args = ["-y", "github:Saferico/saferico-audit-mcp"]
```

그다음 평범한 말로 에이전트에게 부탁하세요: *`contracts/`를 보안 문제로 스캔하고, 심각한 것을 고치고, 남은 것을 알려줘.*

필요한 것: Node 18 이상. 첫 스캔에서 [saferico.com](https://saferico.com)에서 탐지 엔진을 한 번 내려받고, 공개 매니페스트의 SHA-256으로 확인한 뒤 그 프로세스 동안 보관합니다. 재현 가능한 결과가 필요하면 버전을 고정하세요: `saferico-audit-mcp --engine-version 2026.12.17`.

**아직 증명하지 않은 것, 분명히 적습니다:** 위의 세 가지는 각 클라이언트가 문서화한 설정 형식이고, 서버가 stdio로 MCP를 말한다는 것은 `test/protocol.test.mjs`가 확인합니다. 다만 셋 다 실제 Claude Code, Cursor, Codex 세션 안에서 끝에서 끝까지 돌려본 적은 없습니다. 연결되지 않으면 클라이언트와 버전을 적어 이슈를 열어 주세요.

## 어떻게 보이는가

| 스크린샷 | 보여 주는 것 |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="터미널에서의 스캔"> | **터미널에서의 스캔.** `saferico-audit-mcp scan examples/vault`: 계약 2개, 지적 30건, 각 줄이 발동한 탐지기를 지목하고, 게이트 판정과 "이것은 탐지기 패스이며 감사가 아니다"라는 문장을 냅니다. 게이트 실패 시 종료 코드 1이라 CI에서 쓸 수 있습니다. |
| <img src="docs/triage.png" width="420" alt="수정 한 번당 줄어드는 위험 순으로 정렬된 계획"> | **무엇을 먼저 고칠까.** `saferico_triage`는 30건을 25개 원인으로 묶고 수정 한 번당 줄어드는 위험으로 정렬합니다. `onlyOwner` 하나를 붙이면 심각한 지점 세 곳이 닫히므로 1단계, 두 번 나타나는 재진입이 2단계입니다. |
| <img src="docs/finding.png" width="420" alt="코드, 신뢰도, 코드로 쓴 수정이 있는 지적 하나"> | **지적 하나를 전부.** 분류, 여기서 발동한 이유, 스캔 시점 스냅숏의 코드(파일을 고쳐도 계속 일치합니다), 신뢰도 `located`, 코드로 쓴 수정, 참고 문헌. |
| <img src="docs/verify.png" width="420" alt="수정 검증, 전과 후"> | **그 편집이 효과가 있었나.** `saferico_verify_fix`는 기준선과 같은 엔진 버전과 옵션으로 다시 스캔하고 세 목록으로 답합니다: 고쳐짐, 여전히 있음, 새로 들어옴. 남은 두 건은 숨기지 않고 지목합니다. |
| <img src="docs/ci.png" width="420" alt="CI 게이트가 실패하며 SARIF와 Markdown을 씀"> | **CI 게이트.** `--fail-on high --sarif --markdown`은 두 보고서를 쓰고 1로 끝납니다. `action.yml`을 워크플로에 넣으면 같은 게이트가 모든 pull request에서 돌고 지적은 보안 탭에 나타납니다. |
| <img src="docs/outline.png" width="420" alt="공격 표면 지도"> | **지적 이전의 공격 표면.** `saferico_outline`은 엔진도 컴파일러도 필요 없습니다. 계약, 상속, 가시성을 포함한 모든 함수, 누구나 부를 수 있는 진입점을, 보호되지 않은 특권 이름부터 보여 줍니다. |
| <img src="docs/brief.png" width="420" alt="사람 검토자에게 넘기는 감사 브리프"> | **인계.** `saferico_audit_brief`는 범위, 분류별 지적, 자동 패스의 한계를 하나의 Markdown 문서로 쓰고, 검토자에게 그대로 보낼 수 있습니다. |

## 무엇이 들어 있나

| | 무엇 | 세부 |
| --- | --- | --- |
| 🧭 | **20개 도구** | 폴더, Solidity 문자열, 배포된 계약을 스캔. 공격 표면을 그림. 우선순위. 지적 하나 읽기 또는 여러 건 넘기기. 이유를 붙여 제외. 수정 검증. 익스플로잇 테스트 작성. 지난 스캔 조회. 내보내기. 브리프 쓰기. 카탈로그 보기. 브랜치 비교. SARIF 생성. |
| 🧪 | **지적마다 익스플로잇 테스트** | `saferico_prove`가 지적마다 Foundry 테스트를 작성·실행하고 공격이 성공하면 **proven**으로 표시. 12종 공격, 벤치마크의 심어 둔 결함 12건 모두 증명, 수정본 8건은 0건. |
| 🩹 | **검증된 수정** | `saferico_fix`가 패치를 쓰고 Foundry로 공격 실패와 기능 정상 동작을 확인. 벤치마크 8건 중 8건. |
| 🔁 | **프록시 추적** | 주소 스캔이 프록시 뒤의 구현을 스캔. |
| 📄 | **HTML 보고서와 PR 댓글** | 스크립트 없는 한 페이지, push마다 갱신되는 댓글 하나. |
| 🎯 | **스캔이 아니라 루프** | 우선순위는 수정 한 번당 줄어드는 위험 순, 검증은 고쳐짐/여전히 있음/새로 들어옴으로 답하고, 제외한 지적은 게이트에서 빠지되 이유와 함께 모든 보고서에 남습니다. |
| 🔍 | **201개 탐지기, 203개 분류** | SaferICO 엔진, MIT, 로컬 실행. `saferico_detectors`는 무언가 잘못되기 전에 각 분류의 심각도, SWC, CWE, 쉬운 설명, 코드로 쓴 수정, PoC 스케치를 볼 수 있게 합니다. |
| 🌐 | **배포된 계약** | `saferico_scan_address`는 체인과 주소로 [Sourcify](https://sourcify.dev)의 검증된 소스를 API 키 없이 가져와 폴더처럼 스캔합니다. |
| 🏷️ | **신뢰도에 대해 정직하게** | 모든 지적은 `located`(탐지기가 함수나 줄을 지목함) 또는 `file-level`(패턴이 파일 어딘가에 있음)을 가집니다. 이것은 위치 등급이며 확률이 아니고, 엔진은 확률을 공개하지 않으므로 만들어 내지 않습니다. |
| 🙈 | **오탐 기록** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`, 또는 이유가 있는 `.saferico-ignore.json`. 이유 없는 항목은 거부되고, 검증은 새 주석 뒤로 사라진 지적을 *고쳐진 것이 아니라 억제된 것*으로 보고합니다. |
| 📤 | **SARIF 2.1.0과 Markdown** | GitHub 코드 스캔용으로, 편집을 넘어 추적되는 지문과 함께. 코드가 담긴 Markdown 보고서와 그 밖을 위한 JSON도. |
| 🔀 | **차이를 아는 스캔** | `saferico_scan_diff`는 바뀐 파일만 감사하고 보지 않은 것을 항상 적으므로, 차이에 대한 통과가 저장소의 청결로 오해되지 않습니다. |
| 🧩 | **세 가지 MCP 프롬프트** | `saferico-audit-loop`, `saferico-pre-deploy`, `saferico-review-deployed`. 대부분의 클라이언트가 슬래시 명령으로 보여 줍니다. |
| 🚦 | **CI에 둘 수 있는 게이트** | 종료 코드 0 통과, 1 게이트 실패, 2 스캔 실행 불가. `slither: "on"`은 Slither를 두 번째 엔진으로 더하고, 없을 때는 깔끔하게 물러납니다. |

각 도구, 입력, 실제 예: [docs/TOOLS.md](docs/TOOLS.md).

## 실측 수치

아래 모든 수치는 이 트리에서, 표 아래 적은 기계에서 측정했습니다. 추정치는 없습니다.

| 항목 | 수치 | 측정 방법 |
| --- | --- | --- |
| 콜드 스타트에서 준비 완료까지 | **52 ms** (5회 중앙값) | `node bin/server.mjs`를 띄우고 stderr의 첫 줄(`ready: 20 tools…`)에서 타이머를 멈춤 |
| CLI 시작, 엔진 캐시됨 | **56 ms** (5회 중앙값) | `node bin/server.mjs --version`, 실제 시간 |
| `examples/vault` 스캔(계약 2개, 지적 30건) | **397 ms** (5회 중앙값) | `node bin/server.mjs scan examples/vault`, 실제 시간, 엔진 캐시됨 |
| `examples/token` 스캔(계약 1개, 지적 8건) | **410 ms** (5회 중앙값) | 같은 명령을 더 작은 예에 |
| 공격 표면 그리기, 엔진 불필요 | **61 ms** (5회 중앙값) | `node bin/server.mjs outline examples/vault` |
| 테스트 묶음 | **117개 테스트, 2,938 ms** | `node --test`의 `duration_ms` |
| 벤치마크 코퍼스(계약 15개) | **심어 둔 결함 12개 중 10개 탐지**, 깨끗한 계약 3개에서 지적 10건, 총 51건 | `npm run bench`(`bench/results.json`을 다시 씁니다). 사례별 표는 [bench/RESULTS.md](bench/RESULTS.md) |
| vault 예의 보고서 | **SARIF 47,465바이트**, Markdown 24,983바이트 | `scan examples/vault --sarif … --markdown …` 후 `ls -l` |
| 코드 | `lib/` **3,736줄**, `bin/`과 `server.mjs` 84줄, 테스트 1,425줄, 스크립트와 벤치 481줄 | 각각 `wc -l` |
| 실행 시 의존성 | **1** (`saferico`, 엔진) | `package.json`. 개발 의존성은 없습니다 |

기계: Intel Xeon 6975P-C 1 vCPU, 메모리 2 GB, Linux 7.3.4, Node 22.24.0. 새 프로세스의 첫 스캔은 엔진 번들을 내려받고 검증하는 일도 합니다. 그 요청은 위 수치에 들어 있지 않고, 이 도구가 하는 가장 느린 일입니다.

## 동작 방식

아래 그림은 `docs/gen-architecture.mjs`가 모듈 트리에서 생성한 것입니다. 노드는 이 저장소의 파일이고 화살표는 그들 사이에 실제로 있는 import입니다. 모듈별 줄 수가 담긴 같은 그래프는 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)에 있습니다.

```mermaid
flowchart TD
  subgraph bin["bin"]
    bin_server_mjs["server.mjs"]
  end
  subgraph lib["lib"]
    lib_brief_mjs["brief.mjs"]
    lib_catalog_mjs["catalog.mjs"]
    lib_cli_mjs["cli.mjs"]
    lib_confidence_mjs["confidence.mjs"]
    lib_diff_mjs["diff.mjs"]
    lib_export_mjs["export.mjs"]
    lib_outline_mjs["outline.mjs"]
    lib_precision_mjs["precision.mjs"]
    lib_prompts_mjs["prompts.mjs"]
    lib_protocol_mjs["protocol.mjs"]
    lib_snippet_mjs["snippet.mjs"]
    lib_sourcify_mjs["sourcify.mjs"]
    lib_store_mjs["store.mjs"]
    lib_suppress_mjs["suppress.mjs"]
    lib_text_mjs["text.mjs"]
    lib_tools_mjs["tools.mjs"]
    lib_triage_mjs["triage.mjs"]
    lib_verify_mjs["verify.mjs"]
  end
  subgraph scripts["scripts"]
    scripts_demo_mjs["demo.mjs"]
    scripts_render_screenshots_mjs["render-screenshots.mjs"]
  end
  bin_server_mjs --> lib_protocol_mjs
  bin_server_mjs --> lib_tools_mjs
  bin_server_mjs --> lib_brief_mjs
  bin_server_mjs --> lib_cli_mjs
  lib_catalog_mjs --> lib_text_mjs
  lib_cli_mjs --> lib_tools_mjs
  lib_export_mjs --> lib_snippet_mjs
  lib_export_mjs --> lib_brief_mjs
  lib_prompts_mjs --> lib_brief_mjs
  lib_protocol_mjs --> lib_tools_mjs
  lib_protocol_mjs --> lib_brief_mjs
  lib_protocol_mjs --> lib_prompts_mjs
  lib_store_mjs --> lib_text_mjs
  lib_suppress_mjs --> lib_text_mjs
  lib_tools_mjs --> lib_text_mjs
  lib_tools_mjs --> lib_precision_mjs
  lib_tools_mjs --> lib_store_mjs
  lib_tools_mjs --> lib_snippet_mjs
  lib_tools_mjs --> lib_triage_mjs
  lib_tools_mjs --> lib_verify_mjs
  lib_tools_mjs --> lib_brief_mjs
  lib_tools_mjs --> lib_catalog_mjs
  lib_tools_mjs --> lib_confidence_mjs
  lib_tools_mjs --> lib_diff_mjs
  lib_tools_mjs --> lib_suppress_mjs
  lib_tools_mjs --> lib_outline_mjs
  lib_tools_mjs --> lib_export_mjs
  lib_tools_mjs --> lib_sourcify_mjs
```

## 구조

프로세스 하나, 의존성 하나, 빌드 단계 없음. 분석은 엔진이 하고, 이 저장소는 그 주위의 루프입니다.

```
bin/server.mjs        stdio MCP 서버, 그리고 CLI 진입점
lib/protocol.mjs      JSON-RPC 프레이밍, initialize, tools/list, tools/call, prompts
lib/tools.mjs         16개 도구와 인자 스키마
lib/engine.mjs        엔진 번들 내려받기, SHA-256 검증, 버전 고정
lib/outline.mjs       공격 표면: 계약, 함수, 진입점, 호출 그래프
lib/triage.mjs        원인별로 묶고 수정 한 번당 위험으로 정렬
lib/verify.mjs        기준선 재스캔, 탐지기 + 파일 + 함수로 대조
lib/suppress.mjs      인라인 주석과 .saferico-ignore.json, 이유 필수
lib/confidence.mjs    located 대 file-level, 각각의 의미
lib/export.mjs        SARIF 2.1.0, Markdown, JSON
lib/brief.mjs         사람 검토자를 위한 인계 문서
lib/diff.mjs          어떤 파일이 바뀌었고 무엇을 보지 않았는지
lib/snippet.mjs       지적 주변의 코드, 스캔 시점 스냅숏에서
lib/catalog.mjs       203개 분류 카탈로그
lib/sourcify.mjs      배포된 주소의 검증된 소스
test/                 117개 테스트. 루프는 대체 엔진에 대해 돕니다
bench/                라벨 붙은 계약 15개와 탐지율을 재는 스크립트
```

설계를 떠받치는 세 가지 규칙:

1. **도구는 에이전트가 물은 것에 답한다.** 모든 도구는 산문을 해석하지 않고 행동할 수 있는 형태를 돌려줍니다: 개수, 게이트 판정, 정렬된 계획, 수정을 위한 세 목록. 산문도 있지만 그것이 유일한 반환값인 적은 없습니다.
2. **도구가 말하는 수치는 도구가 잰 수치다.** 벤치마크, 신뢰도 등급, "무엇을 보지 않았는지" 줄은 실행이 만들어 내며, 출력에 손으로 적히지 않습니다.
3. **사람의 감사를 흉내 내지 않는다.** 모든 보고서는 자동 패스가 감사가 아니라고 적고, 브리프는 자동 패스가 어디서 멈추는지 적습니다. 그 문장은 도구의 출력에 있고, 이 문서에만 있지 않습니다.

## 이것이 아닌 것

- **감사가 아닙니다.** 탐지기 패스입니다. 비즈니스 로직, 경제와 오라클 설계, 키 관리, 배포는 다루지 않으며, 깨끗한 보고서는 약속이 아닙니다.
- **의도를 판단하지 않습니다.** 탐지기는 형태에 표시를 할 뿐, 증명된 공격이 아닙니다. 맨 앞에 오는 것을 포함해 모든 지적을 읽으세요.
- **Slither를 대신하지 않습니다.** `slither: "on"`은 Slither가 설치돼 있을 때 두 번째 엔진으로 돌립니다. "두 엔진 일치" 표시는 실제 Slither 설치에 대해 시험하지 않았으니 미검증으로 다루세요.
- **호스팅 서비스가 아닙니다.** 대시보드도, 기계를 넘는 이력도, 계정도 없습니다. 스캔은 그것을 만든 프로세스 안에 있습니다.
- **컴파일러가 아닙니다.** `saferico_outline`은 Solidity를 해석하지만 타입 검사도 빌드도 하지 않습니다.
- **배포된 바이트코드를 증명하지 않습니다.** 주소 스캔은 Sourcify의 검증된 소스를 읽습니다. 배포된 바이트코드가 그 소스인지는 별개의 질문이며 이 도구는 답하지 않습니다.

## 로드맵

아래 어느 것도 완료라고 주장하지 않습니다.

- [ ] 실제 Claude Code, Cursor, Codex 세션에서 각각 한 번씩 끝에서 끝까지 돌리고 무슨 일이 있었는지 기록
- [ ] 실제 Slither 설치에 대해 교차 확인을 시험하고 일치율 공개
- [ ] 스캔 이력을 디스크에 남겨 검증이 지난주 스캔과 비교되게
- [ ] 저장소에 기준선 파일을 두어 오래된 코드베이스가 새 지적만 게이트하게
- [ ] 가장 흔한 비즈니스 로직 형태에 대한 구조화된 지적을, 신뢰도에 대한 같은 정직함으로

더 긴 안내서(빠른 시작, 실제 예, FAQ, 문제 해결)는 [docs/GUIDE.md](docs/GUIDE.md)에 있습니다.

## 기여

```bash
npm install
npm test        # 117개 테스트, 약 3초
npm run bench   # 코퍼스. bench/results.json을 다시 씁니다
```

도구를 더하면 다른 테스트 옆에 테스트를 두고 인자 스키마를 엄격하게 유지하세요. 알 수 없는 인자는 오류이며 암묵적 기본값이 아닙니다. 이 README가 말하는 수치를 바꾸면 같은 pull request에서 다시 재세요. 전체 규칙은 [CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다.

## 커뮤니티

- **Issues:** <https://github.com/Saferico/saferico-audit-mcp/issues>가 버그, 질문, 제안의 유일한 창구입니다. Discord도, 채팅방도, 메일링 리스트도 없습니다. 이 프로젝트는 가지지 않은 커뮤니티를 주장하지 않습니다.
- **보안:** 서버가 하지 말아야 할 일을 하게 만드는 방법을 찾으면, 동작하는 공격 코드 없이 영향을 적은 이슈를 열어 주세요. 비공개 창구를 마련합니다.

## 라이선스

MIT. [LICENSE](LICENSE)를 보세요. 엔진과 탐지기 데이터베이스는 [saferico-cli](https://github.com/Saferico/saferico-cli)의 MIT입니다. [NOTICE](NOTICE)도 보세요.

---

**깨끗한 스캔은 감사가 아닙니다.** [SaferICO](https://saferico.com)는 계약을 줄마다 읽고, 각 지적을 공격 코드로 증명하고, 서명된 보고서를 공개합니다.
