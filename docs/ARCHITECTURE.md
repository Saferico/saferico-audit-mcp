# Architecture

Generated from the module tree by `node docs/gen-architecture.mjs`.
The nodes and the arrows below are the files in this repository and the imports that exist between them; nothing here is drawn by hand.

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

## Modules

| File | Lines | Imports from this repository |
| --- | ---: | --- |
| `bin/server.mjs` | 85 | `lib/protocol.mjs`<br>`lib/tools.mjs`<br>`lib/brief.mjs`<br>`lib/cli.mjs` |
| `lib/brief.mjs` | 156 | — |
| `lib/catalog.mjs` | 133 | `lib/text.mjs` |
| `lib/cli.mjs` | 162 | `lib/tools.mjs` |
| `lib/confidence.mjs` | 40 | — |
| `lib/diff.mjs` | 187 | — |
| `lib/export.mjs` | 140 | `lib/snippet.mjs`<br>`lib/brief.mjs` |
| `lib/outline.mjs` | 346 | — |
| `lib/precision.mjs` | 191 | — |
| `lib/prompts.mjs` | 90 | `lib/brief.mjs` |
| `lib/protocol.mjs` | 206 | `lib/tools.mjs`<br>`lib/brief.mjs`<br>`lib/prompts.mjs` |
| `lib/snippet.mjs` | 41 | — |
| `lib/sourcify.mjs` | 161 | — |
| `lib/store.mjs` | 73 | `lib/text.mjs` |
| `lib/suppress.mjs` | 239 | `lib/text.mjs` |
| `lib/text.mjs` | 26 | — |
| `lib/tools.mjs` | 1318 | `lib/text.mjs`<br>`lib/precision.mjs`<br>`lib/store.mjs`<br>`lib/snippet.mjs`<br>`lib/triage.mjs`<br>`lib/verify.mjs`<br>`lib/brief.mjs`<br>`lib/catalog.mjs`<br>`lib/confidence.mjs`<br>`lib/diff.mjs`<br>`lib/suppress.mjs`<br>`lib/outline.mjs`<br>`lib/export.mjs`<br>`lib/sourcify.mjs` |
| `lib/triage.mjs` | 107 | — |
| `lib/verify.mjs` | 138 | — |
| `scripts/demo.mjs` | 161 | — |
| `scripts/render-screenshots.mjs` | 144 | — |

21 modules, 4,144 lines of JavaScript outside `test/`, `dist/`, `docs/`, `bench/` and `examples/`.

Generated 2026-12-21.
