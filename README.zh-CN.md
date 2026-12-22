# saferico-audit-mcp

[English](README.md) · [العربية](README.ar.md) · **中文** · [Español](README.es.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Português (BR)](README.pt-BR.md)

**给 AI 编程代理的免费 Solidity 审计闭环：画出攻击面、扫描、排序、修复、验证修复、记录误报、导出 SARIF —— 检测引擎运行在你自己的机器上。**

[![version](https://img.shields.io/badge/version-0.3.0-2ea44f)](https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-117%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![一次真实的 MCP 会话：客户端通过 stdio 启动本服务器，询问 examples/token 的攻击面，扫描它，拿到排好序的修复计划，打开一条带代码的发现，然后重新扫描修复后的合约并得到前后对比数字](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ 与其他方案对比](docs/COMPARISON.md)

*录自一次真实会话，不是模拟：客户端通过 stdio 与本仓库的 `bin/server.mjs` 对话，画面里的每个数值都是它收到的响应。*

## 为什么有这个项目

代理本来就能跑扫描器。它做不到的是把活干完：在 30 条发现里决定先修哪一条，证明这次修改确实有效，并记录某条发现其实是误报，而不是悄悄留在报告里。

这三点就是"扫描"和"审计闭环"的区别，也是这个服务器增加的东西。原始扫描按严重度排序，适合阅读但不适合修复，因为同一个缺陷会在每个函数里各出现一次。`saferico_verify_fix` 按检测器、文件、函数匹配而不是按行号，所以一次修复不会被读成五条新发现。`saferico_dismiss` 把误报移出闸门，但保留在每一份报告里，并附上理由。

引擎本身是 [saferico-cli](https://github.com/Saferico/saferico-cli)，MIT 许可，作为依赖安装：201 个检测器覆盖 203 类漏洞。它在你自己的进程里、对你的文件运行。不上传任何东西，也没有可泄露的密钥。带签名的人工审计仍然是在 [saferico.com](https://saferico.com) 的独立服务；这个服务器是为了让自动扫描保持诚实，并在需要人工时写好交接文档。

## 安装

一条命令，无需构建步骤，无需全局安装：

```bash
npx -y github:Saferico/saferico-audit-mcp
```

它会在 stdio 上启动服务器，这正是 MCP 客户端需要的。把你的客户端指向它。

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor、Claude Desktop 或任何接受 JSON 的客户端**（`~/.cursor/mcp.json` 或对应文件）：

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

**Codex**（`~/.codex/config.toml`）：

```toml
[mcp_servers.saferico-audit]
command = "npx"
args = ["-y", "github:Saferico/saferico-audit-mcp"]
```

然后用日常语言让你的代理去做：*扫描 `contracts/` 的安全问题，修掉严重的，告诉我还剩什么。*

要求：Node 18 或更新。第一次扫描会从 [saferico.com](https://saferico.com) 下载一次检测引擎，用发布清单里的 SHA-256 校验，并在本次进程内保留。需要可复现的结果时固定版本：`saferico-audit-mcp --engine-version 2026.12.17`。

**尚未验证的部分，如实说明：** 上面三段是各客户端自己文档里的配置格式，服务器确实通过 stdio 说 MCP，`test/protocol.test.mjs` 会检查这一点。但这三者都还没有在真实的 Claude Code、Cursor 或 Codex 会话里端到端跑过。如果某个连不上，带上客户端和版本开 issue。

## 它看起来是什么样

| 截图 | 它展示什么 |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="在终端里扫描示例合约"> | **终端里的一次扫描。** `saferico-audit-mcp scan examples/vault`：两个合约，30 条发现，每行都点名触发的检测器，给出闸门结论，并提醒这是检测器扫描而不是审计。闸门不通过时退出码为 1，CI 可以直接用。 |
| <img src="docs/triage.png" width="420" alt="按每次修复消除的风险排序的修复计划"> | **先修什么。** `saferico_triage` 把 30 条发现归成 25 个根因，按"每次修复消除的风险"排序。一个 `onlyOwner` 修饰符关掉三个严重点，所以是第 1 步；出现两次的重入是第 2 步。 |
| <img src="docs/finding.png" width="420" alt="一条发现，含代码、置信度和代码形式的修复"> | **一条完整的发现。** 类别、为什么在这里触发、扫描时快照里的代码（所以改了文件之后仍然对得上）、置信等级 `located`、以代码写出的修复，以及参考条目。 |
| <img src="docs/verify.png" width="420" alt="验证修复，前后对比"> | **这次修改有效吗。** `saferico_verify_fix` 用基线的引擎版本和选项重扫修复后的合约，给出三张清单：已修复、仍存在、新引入。剩下的两条被点名，而不是被藏起来。 |
| <img src="docs/ci.png" width="420" alt="CI 闸门失败并写出 SARIF 和 Markdown 报告"> | **CI 闸门。** `--fail-on high --sarif --markdown` 写出两份报告并以 1 退出。把 `action.yml` 放进 workflow，同一个闸门就在每个 pull request 上运行，发现会出现在 Security 标签里。 |
| <img src="docs/outline.png" width="420" alt="攻击面地图"> | **任何发现之前的攻击面。** `saferico_outline` 不需要引擎也不需要编译器：合约、继承、每个函数的可见性，以及任何人都能调用的入口，未加保护的敏感函数名排在最前。 |
| <img src="docs/brief.png" width="420" alt="写给人工审阅者的审计简报"> | **交接文档。** `saferico_audit_brief` 把范围、按类别归类的发现、以及自动扫描的局限写进一份 Markdown 文档，可以直接发给审阅者。 |

## 里面有什么

| | 内容 | 细节 |
| --- | --- | --- |
| 🧭 | **20 个工具** | 扫描目录、Solidity 字符串或已部署合约；画攻击面；排序；读一条或翻页看多条；带理由排除；验证修复；编写漏洞利用测试；查看历史扫描；导出；写简报；浏览目录；对比分支；生成 SARIF。 |
| 🧪 | **每条发现一个利用测试** | `saferico_prove` 为每条发现生成并运行 Foundry 测试，攻击成功即标记为 **已证明**：12 类攻击，基准中植入的 12 个缺陷全部证明，8 个修复版本无一误判。 |
| 🩹 | **经验证的修复** | `saferico_fix` 生成补丁并用 Foundry 确认攻击失败且功能照常：基准中 8/8。 |
| 🔁 | **跟随代理** | 按地址扫描会扫描代理背后的实现合约。 |
| 📄 | **HTML 报告与 PR 评论** | 无脚本的单页报告，以及每次推送都更新的一条评论。 |
| 🎯 | **闭环，而不只是扫描** | 排序按每次修复消除的风险；验证回答已修复／仍存在／新引入；被排除的发现离开闸门但带着理由留在每份报告里。 |
| 🔍 | **201 个检测器、203 个类别** | SaferICO 引擎，MIT，本地运行。`saferico_detectors` 在任何东西出问题之前就能浏览每个类别：严重度、SWC、CWE、通俗解释、以代码写出的修复、以及 PoC 思路。 |
| 🌐 | **已部署的合约** | `saferico_scan_address` 按链和地址从 [Sourcify](https://sourcify.dev) 取已验证源码，不需要 API 密钥，然后像文件夹一样扫描。 |
| 🏷️ | **关于置信度，说实话** | 每条发现带 `located`（检测器点到了函数或行）或 `file-level`（模式在文件某处）。这是定位等级，不是概率，引擎不公布概率，我们也不编。 |
| 🙈 | **记录误报** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`，或带理由的 `.saferico-ignore.json`。没有理由的条目会被拒绝，而验证会把"藏在新注释后面"的发现报告为*被压制，而非已修复*。 |
| 📤 | **SARIF 2.1.0 与 Markdown** | 用于 GitHub 代码扫描，每条发现带指纹，编辑后仍能跟踪；另有带代码的 Markdown 报告和 JSON 形式。 |
| 🔀 | **差异感知扫描** | `saferico_scan_diff` 只审计改动过的文件，并且总是说明它没看什么，所以"差异通过"永远不会被当成"仓库干净"。 |
| 🧩 | **三个 MCP 提示** | `saferico-audit-loop`、`saferico-pre-deploy`、`saferico-review-deployed`，多数客户端会把它们显示成斜杠命令。 |
| 🚦 | **可以放进 CI 的闸门** | 退出码 0 通过、1 闸门失败、2 扫描无法运行。`slither: "on"` 把 Slither 加为第二引擎，缺失时优雅降级。 |

每个工具、它的输入和一个示例：[docs/TOOLS.md](docs/TOOLS.md)。

## 实测数字

下表中每个数字都在这份代码上、在表格下方的机器上测得。这里没有估算。

| 项目 | 数字 | 测量方法 |
| --- | --- | --- |
| 冷启动到就绪 | **52 毫秒**（5 次中位数） | 启动 `node bin/server.mjs`，在它的第一行 stderr（`ready: 20 tools…`）到达时停表 |
| 命令行启动，引擎已缓存 | **56 毫秒**（5 次中位数） | `node bin/server.mjs --version`，墙钟时间 |
| 扫描 `examples/vault`（2 个合约，30 条发现） | **397 毫秒**（5 次中位数） | `node bin/server.mjs scan examples/vault`，墙钟时间，引擎已缓存 |
| 扫描 `examples/token`（1 个合约，8 条发现） | **410 毫秒**（5 次中位数） | 同一命令，更小的示例 |
| 画攻击面，不需要引擎 | **61 毫秒**（5 次中位数） | `node bin/server.mjs outline examples/vault` |
| 测试套件 | **117 个测试，2,938 毫秒** | `node --test` 自己的 `duration_ms` |
| 基准语料（15 个合约） | **12 个植入缺陷中抓到 10 个**，3 个干净合约上 10 条发现，总计 51 条 | `npm run bench`，会重写 `bench/results.json`；逐例表格见 [bench/RESULTS.md](bench/RESULTS.md) |
| 金库示例的报告 | **47,465 字节 SARIF**，24,983 字节 Markdown | 执行 `scan examples/vault --sarif … --markdown …` 后 `ls -l` |
| 代码量 | `lib/` **3,736 行**，`bin/` 与 `server.mjs` 84 行，测试 1,425 行，脚本与基准 481 行 | 分别 `wc -l` |
| 运行时依赖 | **1**（`saferico`，引擎） | `package.json`；没有开发依赖 |

机器：1 个 vCPU（Intel Xeon 6975P-C），2 GB 内存，Linux 7.3.4，Node 22.24.0。新进程的第一次扫描还会下载并校验引擎包；那次请求不在上表里，它是这个工具做过的最慢的事。

## 工作原理

下图由 `docs/gen-architecture.mjs` 从模块树生成：节点是本仓库的文件，箭头是它们之间真实存在的引用。同一张图连同每个模块的行数在 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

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

## 架构

一个进程，一个依赖，没有构建步骤。引擎负责分析；这个仓库是围绕它的闭环。

```
bin/server.mjs        stdio MCP 服务器，也是命令行入口
lib/protocol.mjs      JSON-RPC 分帧、initialize、tools/list、tools/call、prompts
lib/tools.mjs         16 个工具及其参数模式
lib/engine.mjs        引擎包下载、SHA-256 校验、版本固定
lib/outline.mjs       攻击面：合约、函数、入口、调用图
lib/triage.mjs        按根因归并、按每次修复消除的风险排序
lib/verify.mjs        基线重扫，按检测器 + 文件 + 函数匹配
lib/suppress.mjs      行内注释与 .saferico-ignore.json，必须带理由
lib/confidence.mjs    located 与 file-level，以及各自的含义
lib/export.mjs        SARIF 2.1.0、Markdown、JSON
lib/brief.mjs         给人工审阅者的交接文档
lib/diff.mjs          哪些文件变了，以及没扫什么
lib/snippet.mjs       发现附近的代码，来自扫描时快照
lib/catalog.mjs       203 类漏洞目录
lib/sourcify.mjs      已部署地址的已验证源码
test/                 117 个测试；闭环对替代引擎运行
bench/                15 个已标注合约与测量召回率的脚本
```

三条规则支撑整个设计：

1. **工具回答代理问的问题。** 每个工具返回代理可以直接行动的形状：计数、闸门结论、排序好的计划、修复的三张清单。文字说明也有，但永远不是唯一返回的东西。
2. **工具说的数字是它测出来的数字。** 基准、置信等级、"没扫什么"那一行，都是运行产生的，不是手写进输出的。
3. **不模拟人工审计。** 每份报告都写明自动扫描不是审计，简报写明自动扫描在哪里停下。这句话在工具输出里，不只在本文档里。

## 这不是什么

- **不是审计。** 这是检测器扫描。业务逻辑、经济与预言机设计、密钥管理、部署，都不在覆盖范围内，一份干净的报告不是承诺。
- **不判断意图。** 检测器标记的是一个形状，不是被证实的漏洞利用。每一条都要读，包括它排在最前的。
- **不是 Slither 的替代品。** `slither: "on"` 在装了 Slither 时把它当第二引擎；"两个引擎一致"的标记还没在真实的 Slither 安装上验证过，请当作未测试。
- **不是托管服务。** 没有面板、没有跨机器历史、没有账号。扫描存在于产生它的进程里。
- **不是编译器。** `saferico_outline` 解析 Solidity，不做类型检查，也不跑构建。
- **不能证明已部署字节码。** 扫描地址读取的是 Sourcify 里的已验证源码。部署的字节码是否就是这份源码，是另一个问题，本工具不回答。

## 路线图

下面没有一项被声称为已完成。

- [ ] 在真实的 Claude Code、Cursor、Codex 会话里各跑一次端到端，并记录发生了什么
- [ ] 在真实安装上验证 Slither 交叉检查并公布一致率
- [ ] 把扫描历史写到磁盘，让验证能和上周的扫描比较
- [ ] 仓库里的基线文件，让老代码库只对新发现设闸门
- [ ] 为最常见的业务逻辑形态提供结构化发现，并保持同样诚实的置信说明

更长的指南——快速开始、一个完整示例、常见问题和故障排查——在 [docs/GUIDE.md](docs/GUIDE.md)。

## 贡献

```bash
npm install
npm test        # 117 个测试，约 3 秒
npm run bench   # 语料库；重写 bench/results.json
```

如果你加一个工具，把它的测试放在其他测试旁边，并保持参数模式严格：未知参数是错误，不是静默默认值。如果你改动了本 README 声明的某个数字，在同一个 pull request 里重新测量并更新。完整规则见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 社区

- **Issues：** <https://github.com/Saferico/saferico-audit-mcp/issues> 是报告 bug、提问和提议的唯一渠道。没有 Discord、没有聊天群、没有邮件列表：这个项目不宣称拥有它没有的社区。
- **安全：** 如果你找到让服务器做不该做的事的方法，开一个描述影响但不含可用利用代码的 issue，我们会安排私下渠道。

## 许可

MIT，见 [LICENSE](LICENSE)。引擎与检测器数据库是 MIT，来自 [saferico-cli](https://github.com/Saferico/saferico-cli)；见 [NOTICE](NOTICE)。

---

**扫描干净不是审计。** [SaferICO](https://saferico.com) 逐行审阅合约，用可利用代码证明每一条发现，并发布带签名的报告。
