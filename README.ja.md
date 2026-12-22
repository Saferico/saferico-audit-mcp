# saferico-audit-mcp

[English](README.md) · [العربية](README.ar.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · **日本語** · [한국어](README.ko.md) · [Português (BR)](README.pt-BR.md)

**AI コーディングエージェントのための無料の Solidity 監査ループ。攻撃面を描き、スキャンし、優先順位を付け、修正し、修正を検証し、誤検知を記録し、SARIF を出力します。検出エンジンはあなたのマシン上で動きます。**

[![version](https://img.shields.io/badge/version-0.3.0-2ea44f)](https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-117%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![このサーバーとの実際の MCP セッション：クライアントが stdio で起動し、examples/token の攻撃面を尋ね、スキャンし、優先順位付きの計画を受け取り、コード付きの指摘を 1 件開き、修正後のコントラクトを再スキャンして前後の数値を得る](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ 代替案との比較](docs/COMPARISON.md)

*モックアップではなく、実際のセッションを録画したものです。クライアントはこのリポジトリの `bin/server.mjs` と stdio で MCP を話し、画面のすべての値はサーバーから返った応答です。*

## なぜこれがあるのか

スキャナを走らせること自体は、エージェントにもうできます。できないのは仕事を終わらせることです。30 件の指摘のうちどれを最初に直すかを決め、その編集が効いたことを示し、誤検知だったものを黙ってレポートに残さず記録する、という 3 つです。

この 3 つがスキャンと監査ループの違いであり、このサーバーが足すものです。生のスキャンは深刻度順に並びますが、それは読むには正しく、直すには不向きです。同じ欠陥が関数ごとに 1 回ずつ現れるからです。`saferico_verify_fix` は行番号ではなく検出器・ファイル・関数で突き合わせるので、1 つの修正が 5 件の新しい指摘として読まれることはありません。`saferico_dismiss` は誤検知をゲートから外しつつ、理由を付けてすべてのレポートに残します。

エンジン本体は [saferico-cli](https://github.com/Saferico/saferico-cli)（MIT、依存として導入）で、203 クラスの脆弱性に対する 201 個の検出器を持ちます。あなたのプロセスで、あなたのファイルに対して動きます。何もアップロードされず、漏れる鍵もありません。署名された人手による監査は [saferico.com](https://saferico.com) の別契約のままで、このサーバーは自動パスを誠実に保ち、人が必要なときに引き継ぎ書を書くためにあります。

## インストール

コマンド 1 行、ビルド手順なし、グローバル導入なし：

```bash
npx -y github:Saferico/saferico-audit-mcp
```

これで stdio 上にサーバーが起動します。MCP クライアントが求める形です。クライアントをそこに向けてください。

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor、Claude Desktop、JSON を受け取る任意のクライアント**（`~/.cursor/mcp.json` など）：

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

あとは普通の言葉でエージェントに頼むだけです：*`contracts/` をセキュリティ問題についてスキャンし、重大なものを直して、残りを教えて。*

必要なもの：Node 18 以上。最初のスキャンで [saferico.com](https://saferico.com) から検出エンジンを 1 度だけダウンロードし、公開マニフェストの SHA-256 で照合して、そのプロセスの間は保持します。再現できる結果が必要なときはバージョンを固定します：`saferico-audit-mcp --engine-version 2026.12.17`。

**まだ証明していないこと、はっきり書きます：** 上の 3 つは各クライアントが文書化している設定形式で、サーバーが stdio で MCP を話すことは `test/protocol.test.mjs` が確認しています。ただし 3 つとも、実際の Claude Code、Cursor、Codex のセッションの中で端から端まで動かしたことはまだありません。つながらない場合は、クライアント名とバージョンを添えて issue を開いてください。

## どんな見た目か

| スクリーンショット | 示しているもの |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="ターミナルからのスキャン"> | **ターミナルからのスキャン。** `saferico-audit-mcp scan examples/vault`：コントラクト 2 件、指摘 30 件、各行が発火した検出器を名指しし、ゲートの判定と「これは検出器のパスであり監査ではない」という注意を出します。ゲート失敗時は終了コード 1 なので CI で使えます。 |
| <img src="docs/triage.png" width="420" alt="修正 1 回あたりの削減リスク順に並んだ計画"> | **何を先に直すか。** `saferico_triage` は 30 件を 25 の原因にまとめ、修正 1 回あたりに削減できるリスクで並べます。`onlyOwner` を 1 つ付ければ重大 3 箇所が閉じるので手順 1、2 回現れる再入が手順 2 です。 |
| <img src="docs/finding.png" width="420" alt="コード・信頼度・コードとしての修正を伴う 1 件の指摘"> | **指摘 1 件を全部。** クラス、ここで発火した理由、スキャン時点のスナップショットのコード（ファイルを編集しても一致し続けます）、信頼度 `located`、コードとして書かれた修正、参考文献。 |
| <img src="docs/verify.png" width="420" alt="修正の検証、前と後"> | **その編集は効いたか。** `saferico_verify_fix` はベースラインと同じエンジンバージョンとオプションで再スキャンし、3 つのリストで答えます：修正済み、まだ存在、新たに導入。残った 2 件は隠さず名指しします。 |
| <img src="docs/ci.png" width="420" alt="CI ゲートが失敗し SARIF と Markdown を書く"> | **CI ゲート。** `--fail-on high --sarif --markdown` は 2 つのレポートを書き、1 で終了します。`action.yml` を workflow に入れれば同じゲートがすべての pull request で走り、指摘はセキュリティタブに出ます。 |
| <img src="docs/outline.png" width="420" alt="攻撃面の地図"> | **指摘より前の攻撃面。** `saferico_outline` はエンジンもコンパイラも不要です。コントラクト、継承、可視性を含む全関数、誰でも呼べるエントリポイントを、保護されていない特権名から順に出します。 |
| <img src="docs/brief.png" width="420" alt="人によるレビュー担当者への監査ブリーフ"> | **引き継ぎ。** `saferico_audit_brief` はスコープ、クラス別の指摘、自動パスの限界を 1 つの Markdown 文書に書き、レビュー担当者にそのまま送れます。 |

## 中身

| | 何 | 詳細 |
| --- | --- | --- |
| 🧭 | **20 のツール** | ディレクトリ、Solidity の文字列、デプロイ済みコントラクトをスキャン。攻撃面を描く。優先順位を付ける。1 件を読む／多数をページで見る。理由付きで除外。修正を検証。エクスプロイトテストを書く。過去のスキャンを見る。出力。ブリーフを書く。カタログを見る。ブランチを差分。SARIF を作る。 |
| 🧪 | **指摘ごとのエクスプロイトテスト** | `saferico_prove` が指摘ごとに Foundry テストを書いて実行し、攻撃が成功したものを **proven** と記録する。12 種の攻撃。ベンチマークでは仕込んだ 12 件すべてを証明し、修正版 8 件は 1 件も誤って証明しない。 |
| 🩹 | **検証済みの修正** | `saferico_fix` がパッチを書き、Foundry で攻撃が失敗し機能が動き続けることを確かめる。ベンチマークで 8 件中 8 件。 |
| 🔁 | **プロキシを追跡** | アドレススキャンはプロキシの裏の実装をスキャンする。 |
| 📄 | **HTML レポートと PR コメント** | スクリプトなしの 1 ページと、push ごとに更新される 1 件のコメント。 |
| 🎯 | **スキャンではなくループ** | 優先順位は修正 1 回あたりの削減リスク順、検証は修正済み／まだ存在／新規導入で答え、除外した指摘はゲートから外れても理由付きですべてのレポートに残ります。 |
| 🔍 | **201 の検出器、203 のクラス** | SaferICO エンジン、MIT、ローカル実行。`saferico_detectors` は何かが壊れる前に、各クラスの深刻度、SWC、CWE、平易な説明、コードとしての修正、PoC の下書きを閲覧できます。 |
| 🌐 | **デプロイ済みコントラクト** | `saferico_scan_address` はチェーンとアドレスから [Sourcify](https://sourcify.dev) の検証済みソースを API キーなしで取得し、フォルダのようにスキャンします。 |
| 🏷️ | **信頼度について正直に** | すべての指摘は `located`（検出器が関数や行を名指しした）か `file-level`（パターンがファイルのどこかにある）を持ちます。これは位置の格付けであり確率ではなく、エンジンは確率を公開していないので作りません。 |
| 🙈 | **誤検知の記録** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`、または理由付きの `.saferico-ignore.json`。理由のない項目は拒否され、検証は新しいコメントの裏に消えた指摘を*修正ではなく抑制*として報告します。 |
| 📤 | **SARIF 2.1.0 と Markdown** | GitHub のコードスキャン向けに、編集をまたいで追跡できる指紋付きで。コード付きの Markdown レポートと、その他向けの JSON も。 |
| 🔀 | **差分を見るスキャン** | `saferico_scan_diff` は変更されたファイルだけを監査し、見なかったものを必ず書くので、差分の通過がリポジトリの健全性と誤解されることはありません。 |
| 🧩 | **3 つの MCP プロンプト** | `saferico-audit-loop`、`saferico-pre-deploy`、`saferico-review-deployed`。多くのクライアントはスラッシュコマンドとして表示します。 |
| 🚦 | **CI に置けるゲート** | 終了コード 0 通過、1 ゲート失敗、2 スキャン実行不可。`slither: "on"` は Slither を第 2 エンジンとして加え、無いときはきれいに縮退します。 |

各ツール、入力、実例：[docs/TOOLS.md](docs/TOOLS.md)。

## 実測値

下のすべての数値は、このツリー上で、表の下に書いたマシンで測ったものです。推定値はありません。

| 項目 | 数値 | 測り方 |
| --- | --- | --- |
| コールドスタートから準備完了まで | **52 ms**（5 回の中央値） | `node bin/server.mjs` を起動し、stderr の最初の行（`ready: 20 tools…`）でタイマーを止めた |
| CLI 起動、エンジンがキャッシュ済み | **56 ms**（5 回の中央値） | `node bin/server.mjs --version`、実時間 |
| `examples/vault` のスキャン（2 コントラクト、30 指摘） | **397 ms**（5 回の中央値） | `node bin/server.mjs scan examples/vault`、実時間、エンジンはキャッシュ済み |
| `examples/token` のスキャン（1 コントラクト、8 指摘） | **410 ms**（5 回の中央値） | 同じコマンドを小さい例に対して |
| 攻撃面の描画、エンジン不要 | **61 ms**（5 回の中央値） | `node bin/server.mjs outline examples/vault` |
| テストスイート | **117 テスト、2,938 ms** | `node --test` 自身の `duration_ms` |
| ベンチマークのコーパス（15 コントラクト） | **仕込んだ 12 個の欠陥のうち 10 個を検出**、クリーンな 3 コントラクトで 10 指摘、合計 51 指摘 | `npm run bench`（`bench/results.json` を書き換えます）。ケース別の表は [bench/RESULTS.md](bench/RESULTS.md) |
| vault 例のレポート | **SARIF 47,465 バイト**、Markdown 24,983 バイト | `scan examples/vault --sarif … --markdown …` の後で `ls -l` |
| コード | `lib/` **3,736 行**、`bin/` と `server.mjs` 84 行、テスト 1,425 行、スクリプトとベンチ 481 行 | それぞれ `wc -l` |
| 実行時依存 | **1**（`saferico`、エンジン） | `package.json`。開発依存はありません |

マシン：Intel Xeon 6975P-C の 1 vCPU、メモリ 2 GB、Linux 7.3.4、Node 22.24.0。新しいプロセスの最初のスキャンはエンジンバンドルのダウンロードと検証も行います。そのリクエストは上の数値に含まれておらず、このツールが行う最も遅い処理です。

## 仕組み

下の図は `docs/gen-architecture.mjs` がモジュールツリーから生成したものです。ノードはこのリポジトリのファイル、矢印はそれらの間に実際にある import です。モジュールごとの行数を含む同じ図は [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) にあります。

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

## アーキテクチャ

1 プロセス、依存 1 つ、ビルド手順なし。解析はエンジンが行い、このリポジトリはその周りのループです。

```
bin/server.mjs        stdio の MCP サーバー、および CLI の入口
lib/protocol.mjs      JSON-RPC のフレーミング、initialize、tools/list、tools/call、prompts
lib/tools.mjs         16 のツールとその引数スキーマ
lib/engine.mjs        エンジンバンドルの取得、SHA-256 検証、バージョン固定
lib/outline.mjs       攻撃面：コントラクト、関数、エントリポイント、呼び出しグラフ
lib/triage.mjs        原因ごとにまとめ、修正 1 回あたりの削減リスクで並べる
lib/verify.mjs        ベースライン再スキャン、検出器＋ファイル＋関数で照合
lib/suppress.mjs      インラインコメントと .saferico-ignore.json、理由必須
lib/confidence.mjs    located と file-level、それぞれの意味
lib/export.mjs        SARIF 2.1.0、Markdown、JSON
lib/brief.mjs         人によるレビュー担当者への引き継ぎ文書
lib/diff.mjs          どのファイルが変わったか、何を見なかったか
lib/snippet.mjs       指摘の周りのコード、スキャン時スナップショットから
lib/catalog.mjs       203 クラスのカタログ
lib/sourcify.mjs      デプロイ済みアドレスの検証済みソース
test/                 117 テスト。ループは代替エンジンに対して走ります
bench/                ラベル付き 15 コントラクトと検出率を測るスクリプト
```

設計を支える 3 つのルール：

1. **ツールはエージェントが尋ねたことに答える。** どのツールも、散文を解析せずに行動できる形を返します：件数、ゲートの判定、並んだ計画、修正のための 3 つのリスト。散文もありますが、それが唯一の戻り値になることはありません。
2. **ツールが述べる数値は、ツールが測った数値。** ベンチマーク、信頼度の格付け、「何を見なかったか」の行は実行が生成するもので、出力に手で書かれたものではありません。
3. **人手の監査を模擬しない。** すべてのレポートは自動パスが監査ではないと書き、ブリーフは自動パスがどこで止まるかを書きます。その一文はツールの出力にあり、この文書だけにあるのではありません。

## これは何ではないか

- **監査ではありません。** 検出器のパスです。ビジネスロジック、経済とオラクルの設計、鍵管理、デプロイは対象外で、きれいなレポートは約束ではありません。
- **意図を判断しません。** 検出器が印を付けるのは形であり、証明されたエクスプロイトではありません。最初に並ぶものも含め、すべての指摘を読んでください。
- **Slither の代替ではありません。** `slither: "on"` は Slither が入っているときに第 2 エンジンとして走らせます。「両エンジン一致」の表示は実際の Slither 導入に対して試していないので、未検証として扱ってください。
- **ホスト型サービスではありません。** ダッシュボードもマシンをまたぐ履歴もアカウントもありません。スキャンはそれを作ったプロセスの中にあります。
- **コンパイラではありません。** `saferico_outline` は Solidity を解析しますが、型検査もビルドもしません。
- **デプロイ済みバイトコードを証明しません。** アドレスのスキャンは Sourcify の検証済みソースを読みます。デプロイされたバイトコードがそのソースかどうかは別の問いで、このツールは答えません。

## ロードマップ

下のどれも完了したとは主張していません。

- [ ] 実際の Claude Code、Cursor、Codex のセッションで端から端まで 1 回ずつ動かし、何が起きたかを記録する
- [ ] 実際の Slither 導入に対してクロスチェックを試し、一致率を公開する
- [ ] スキャン履歴をディスクに残し、先週のスキャンと検証で比較できるようにする
- [ ] リポジトリにベースラインファイルを置き、古いコードベースは新しい指摘だけをゲートできるようにする
- [ ] 最も多いビジネスロジックの形に対する構造化された指摘を、信頼度について同じ誠実さで

より詳しいガイド（クイックスタート、実例、FAQ、トラブルシューティング）は [docs/GUIDE.md](docs/GUIDE.md) にあります。

## コントリビュート

```bash
npm install
npm test        # 117 テスト、約 3 秒
npm run bench   # コーパス。bench/results.json を書き換えます
```

ツールを追加するときは、他のテストの隣にテストを置き、引数スキーマを厳格に保ってください。未知の引数はエラーであり、暗黙の既定値ではありません。この README が述べる数値を変えたら、同じ pull request で測り直してください。ルールの全文は [CONTRIBUTING.md](CONTRIBUTING.md) にあります。

## コミュニティ

- **Issues：** <https://github.com/Saferico/saferico-audit-mcp/issues> がバグ、質問、提案の唯一の窓口です。Discord もチャットルームもメーリングリストもありません。このプロジェクトは持っていないコミュニティを主張しません。
- **セキュリティ：** サーバーにすべきでないことをさせる方法を見つけたら、動くエクスプロイトを含めずに影響を書いた issue を開いてください。非公開の窓口を用意します。

## ライセンス

MIT。[LICENSE](LICENSE) を参照。エンジンと検出器データベースは [saferico-cli](https://github.com/Saferico/saferico-cli) の MIT です。[NOTICE](NOTICE) も参照。

---

**きれいなスキャンは監査ではありません。** [SaferICO](https://saferico.com) はコントラクトを行ごとに読み、各指摘をエクスプロイトで証明し、署名されたレポートを公開します。
