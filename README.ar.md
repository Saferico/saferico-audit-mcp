# saferico-audit-mcp

[English](README.md) · **العربية** · [中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Português (BR)](README.pt-BR.md)

**حلقة تدقيق عقود Solidity مجانية لوكلاء البرمجة بالذكاء الاصطناعي: ارسم سطح الهجوم، افحص، رتّب الأولويات، أصلح، تحقّق من الإصلاح، سجّل الإيجابيات الكاذبة، وصدّر SARIF — ومحرك الكشف يعمل على جهازك.**

[![version](https://img.shields.io/badge/version-0.3.0-2ea44f)](https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-117%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![جلسة MCP حقيقية مع هذا الخادم: العميل يشغّله على stdio، يسأل عن سطح الهجوم في examples/token، يفحصه، يحصل على خطة مرتبة، يفتح نتيجة واحدة مع كودها، ثم يعيد فحص العقد بعد الإصلاح ويحصل على الأعداد قبل وبعد](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ المقارنة مع البدائل](docs/COMPARISON.md)

*مسجَّل من جلسة حقيقية، لا محاكاة: العميل يتحدث MCP عبر stdio إلى `bin/server.mjs` في هذا المستودع، وكل رقم في الإطارات هو ردّ تلقّاه من الخادم.*

## لماذا يوجد هذا

الوكيل يستطيع بالفعل تشغيل أداة فحص. ما لا يستطيعه بها هو إكمال العمل: أن يقرر أي 30 نتيجة يصلحها أولًا، وأن يثبت أن التعديل أفاد، وأن يسجّل أن نتيجة ما كانت إيجابية كاذبة بدلًا من تركها في التقرير بصمت.

هذه الثلاثة هي الفرق بين فحص وبين حلقة تدقيق، وهي ما يضيفه هذا الخادم. الفحص الخام يُرتَّب من الأسوأ، وهذا صحيح للقراءة وخاطئ للإصلاح، لأن الخلل نفسه يظهر مرة في كل دالة. و`saferico_verify_fix` يجيب هل نجح التعديل بمطابقة الكاشف والملف والدالة بدلًا من أرقام الأسطر، فلا يُقرأ إصلاح واحد كخمس نتائج جديدة. و`saferico_dismiss` يُخرج الإيجابية الكاذبة من البوابة ويُبقيها في كل تقرير، ومعه السبب.

المحرك نفسه هو [saferico-cli](https://github.com/Saferico/saferico-cli) برخصة MIT، يُثبَّت كاعتماد: 201 كاشفًا على 203 صنفًا من الثغرات. يعمل داخل عمليتك، على ملفاتك. لا شيء يُرفع، ولا مفتاح يمكن تسريبه. التدقيق البشري الموقَّع يبقى تعاقدًا منفصلًا على [saferico.com](https://saferico.com)؛ هذا الخادم موجود ليجعل الفحص الآلي صادقًا وليكتب التسليم حين يلزم إنسان.

## التركيب

أمر واحد، بلا خطوة بناء وبلا تثبيت عام:

```bash
npx -y github:Saferico/saferico-audit-mcp
```

هذا يشغّل الخادم على stdio، وهو ما يريده عميل MCP. وجّه عميلك إليه.

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor أو Claude Desktop أو أي عميل يقبل JSON** (`~/.cursor/mcp.json` أو ما يعادله):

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

ثم اطلب من وكيلك بلغة عادية: *افحص `contracts/` عن مشكلات أمنية، أصلح الحرجة، وأخبرني بما بقي.*

المتطلبات: Node 18 أو أحدث. أول فحص ينزّل محرك الكشف من [saferico.com](https://saferico.com) مرة واحدة، ويتحقق منه مقابل SHA-256 في البيان المنشور، ويحتفظ به لبقية العملية. ثبّت نسخة عندما تحتاج نتيجة قابلة للتكرار: `saferico-audit-mcp --engine-version 2026.12.17`.

**ما لم يُثبَت بعد، بصراحة:** المقاطع الثلاثة أعلاه هي صيغة الإعداد الموثقة لكل عميل، والخادم يتحدث MCP عبر stdio كما يتحقق `test/protocol.test.mjs`. لم يُشغَّل أي من الثلاثة من البداية إلى النهاية داخل جلسة Claude Code أو Cursor أو Codex حقيقية بعد. إن لم يتصل أحدها عندك، افتح Issue باسم العميل وإصداره.

## كيف يبدو

| لقطة | ما تُظهره |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="فحص من الطرفية لمثال الخزنة"> | **فحص من الطرفية.** `saferico-audit-mcp scan examples/vault`: عقدان، 30 نتيجة، كل سطر يسمّي الكاشف الذي أطلق، وحكم البوابة، والتذكير بأن هذا فحص كواشف وليس تدقيقًا. رمز الخروج 1 عند فشل البوابة، فتستخدمه CI. |
| <img src="docs/triage.png" width="420" alt="خطة مرتبة بحسب الخطر المُزال لكل إصلاح"> | **ما يُصلَح أولًا.** `saferico_triage` يجمع 30 نتيجة في 25 سببًا ويرتبها بحسب الخطر المُزال لكل إصلاح. مُعدِّل `onlyOwner` واحد يغلق ثلاثة مواضع حرجة، فهو الخطوة 1؛ والـ reentrancy الذي يظهر مرتين هو الخطوة 2. |
| <img src="docs/finding.png" width="420" alt="نتيجة واحدة مع كودها ودرجة ثقتها والإصلاح مكتوبًا كودًا"> | **نتيجة واحدة كاملة.** الصنف، ولماذا أُطلقت هنا، والكود من اللقطة المأخوذة وقت الفحص (فيبقى مطابقًا بعد تعديل الملف)، ودرجة الثقة `located`، والإصلاح مكتوبًا كودًا، والمراجع. |
| <img src="docs/verify.png" width="420" alt="التحقق من إصلاح، قبل وبعد"> | **هل نجح التعديل.** `saferico_verify_fix` يعيد فحص العقد المُصلَح بنسخة المحرك وخياراته نفسها ويجيب بثلاث قوائم: أُصلح، ما زال موجودًا، أُدخل جديدًا. والاثنان الباقيان مسمّيان، لا مخفيان. |
| <img src="docs/ci.png" width="420" alt="بوابة CI تفشل وتكتب SARIF وتقرير Markdown"> | **بوابة CI.** `--fail-on high --sarif --markdown` يكتب التقريرين ويخرج بالرمز 1. ضع `action.yml` في workflow فتعمل البوابة نفسها على كل pull request، والنتائج في تبويب الأمان. |
| <img src="docs/outline.png" width="420" alt="خريطة سطح الهجوم"> | **سطح الهجوم قبل أي نتيجة.** `saferico_outline` لا يحتاج محركًا ولا مترجمًا: العقود، والوراثة، وكل دالة مع ظهورها، ونقاط الدخول التي يستطيع أي أحد استدعاءها، والأسماء ذات الصلاحيات غير المحمية أولًا. |
| <img src="docs/brief.png" width="420" alt="موجز التدقيق المكتوب لمراجع بشري"> | **التسليم.** `saferico_audit_brief` يكتب النطاق، والنتائج بحسب الصنف، وحدود الفحص الآلي في مستند Markdown واحد يمكن إرساله إلى مراجع. |

## ما يحتويه

| | ما | التفصيل |
| --- | --- | --- |
| 🧭 | **20 أداة** | افحص مجلدًا أو نص Solidity أو عقدًا منشورًا؛ ارسم سطح الهجوم؛ رتّب الأولويات؛ اقرأ نتيجة واحدة أو تنقّل بين كثيرة؛ استبعد بسبب؛ تحقّق من إصلاح؛ اكتب اختبار استغلال؛ راجع الفحوصات السابقة؛ صدّر؛ اكتب الموجز؛ تصفّح الكتالوج؛ قارن فرعًا؛ أنتج SARIF. |
| 🧪 | **اختبار استغلال لكل نتيجة** | `saferico_prove` يكتب اختبار Foundry لكل نتيجة ويشغّله، ويعلّم النتيجة **مُثبَتة** لو الهجوم نجح. 12 نوع هجوم، وفي البنش مارك اتثبتت الـ 12 ثغرة كلها، ومفيش ولا نسخة من الـ 8 المتصلّحة اتثبتت غلط. |
| 🩹 | **إصلاح متأكَّد منه** | `saferico_fix` يكتب الإصلاح ويتأكد بـ Foundry إن الهجوم بقى يفشل والوظيفة لسه شغالة. في البنش مارك 8 من 8 إصلاحات اتأكدت. |
| 🔁 | **متابعة البروكسي** | فحص العنوان يتبع البروكسي ويفحص العقد المنفِّذ خلفه، ويذكر أيّ عنوان فحص. |
| 🗂️ | **سجل يبقى بعد إعادة التشغيل** | كل فحص يُحفظ على جهازك، و`saferico_history` يعرضها. |
| 📄 | **تقرير HTML وتعليق على طلب الدمج** | صفحة واحدة بلا سكربت ترسلها للعميل، وتعليق واحد على الـ PR يتحدّث مع كل دفعة. |
| 🎯 | **الحلقة، لا الفحص فقط** | الترتيب بحسب الخطر المُزال لكل إصلاح، والتحقق يجيب أُصلح / ما زال موجودًا / أُدخل، والنتيجة المستبعدة تخرج من البوابة وتبقى في كل تقرير مع سببها. |
| 🔍 | **201 كاشفًا و203 أصناف** | محرك SaferICO برخصة MIT، يعمل محليًا. `saferico_detectors` يتصفّح كل صنف بخطورته وSWC وCWE، وشرح بلغة واضحة، وإصلاح مكتوب كودًا، ورسم لفكرة الاستغلال — قبل أن يكون هناك خطأ. |
| 🌐 | **العقود المنشورة** | `saferico_scan_address` يجلب الكود المتحقق من [Sourcify](https://sourcify.dev) بالسلسلة والعنوان، بلا مفتاح API، ويفحصه كمجلد. |
| 🏷️ | **الثقة، بصدق** | كل نتيجة تحمل `located` (الكاشف سمّى دالة أو سطرًا) أو `file-level` (النمط موجود في الملف). هذا تصنيف لمكان المشكلة، وليس احتمالًا، والمحرك لا ينشر احتمالًا لنخترعه. |
| 🙈 | **تسجيل الإيجابيات الكاذبة** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`، أو `.saferico-ignore.json` مع سبب. الإدخال بلا سبب يُرفض، والتحقق يبلّغ عن نتيجة اختفت خلف تعليق جديد بأنها *مكتومة، لا مُصلَحة*. |
| 📤 | **SARIF 2.1.0 وMarkdown** | لفحص كود GitHub، ببصمة لكل نتيجة كي تُتتبَّع عبر التعديلات، وتقرير Markdown بالكود، وصيغة JSON لأي شيء آخر. |
| 🔀 | **فحص الفروق** | `saferico_scan_diff` يفحص فقط الملفات التي تغيّرت ويقول دائمًا ما لم ينظر إليه، فنجاح على فرق ليس مستودعًا نظيفًا. |
| 🧩 | **ثلاثة أوامر MCP** | `saferico-audit-loop` و`saferico-pre-deploy` و`saferico-review-deployed`، ويظهرها معظم العملاء كأوامر مائلة. |
| 🚦 | **بوابة تصلح لـ CI** | رموز الخروج 0 نجاح، 1 فشلت البوابة، 2 تعذّر الفحص. و`slither: "on"` يضيف Slither كمحرك ثانٍ ويتعامل مع غيابه بلا فشل. |

كل أداة ومدخلاتها ومثال عملي: [docs/TOOLS.md](docs/TOOLS.md).

## أرقام مقيسة

كل رقم أدناه قيس على هذه الشجرة، على الجهاز المذكور تحت الجدول. لا شيء هنا تقدير.

| ما | الرقم | كيف قيس |
| --- | --- | --- |
| الإقلاع البارد حتى الجاهزية | **52 مللي ثانية** (وسيط 5) | تشغيل `node bin/server.mjs` وإيقاف المؤقت عند أول سطر على stderr (`ready: 20 tools…`) |
| إقلاع سطر الأوامر، المحرك مخزَّن | **56 مللي ثانية** (وسيط 5) | `node bin/server.mjs --version` بزمن الحائط |
| فحص `examples/vault` (عقدان، 30 نتيجة) | **397 مللي ثانية** (وسيط 5) | `node bin/server.mjs scan examples/vault`، زمن الحائط، المحرك مخزَّن |
| فحص `examples/token` (عقد واحد، 8 نتائج) | **410 مللي ثانية** (وسيط 5) | الأمر نفسه على المثال الأصغر |
| الرسم، بلا محرك | **61 مللي ثانية** (وسيط 5) | `node bin/server.mjs outline examples/vault` |
| حزمة الاختبارات | **117 اختبارًا، 2,938 مللي ثانية** | `node --test`، و`duration_ms` من المشغّل نفسه |
| مجموعة القياس (15 عقدًا) | **10 من 12 خللًا مزروعًا اكتُشف**، و10 نتائج على العقود الثلاثة النظيفة، و51 نتيجة إجمالًا | `npm run bench`، الذي يعيد كتابة `bench/results.json`؛ الجدول حالة بحالة في [bench/RESULTS.md](bench/RESULTS.md) |
| تقارير مثال الخزنة | **47,465 بايت SARIF**، و24,983 بايت Markdown | `ls -l` بعد `scan examples/vault --sarif … --markdown …` |
| الكود | **3,736 سطرًا** في `lib/`، و84 في `bin/` و`server.mjs`، و1,425 اختبارات، و481 سكربتات وقياس | `wc -l` على كل منها |
| اعتمادات التشغيل | **1** (`saferico`، المحرك) | `package.json`؛ ولا يوجد اعتماد تطوير |

الجهاز: نواة واحدة على Intel Xeon 6975P-C، ذاكرة 2 جيجابايت، Linux 7.3.4، Node 22.24.0. أول فحص في عملية جديدة ينزّل حزمة المحرك ويتحقق منها أيضًا؛ ذلك الطلب ليس ضمن الأرقام أعلاه، وهو أبطأ ما تفعله الأداة.

## كيف يعمل

المخطط أدناه مولَّد من شجرة الوحدات بواسطة `docs/gen-architecture.mjs`: العُقد هي ملفات هذا المستودع والأسهم هي الاستيرادات الموجودة فعلًا بينها. والمخطط نفسه، مع عدد أسطر كل وحدة، في [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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

## البنية

عملية واحدة، اعتماد واحد، بلا خطوة بناء. المحرك يقوم بالتحليل؛ وهذا المستودع هو الحلقة حوله.

```
bin/server.mjs        خادم MCP على stdio، ونقطة دخول سطر الأوامر
lib/protocol.mjs      تأطير JSON-RPC وinitialize وtools/list وtools/call وprompts
lib/tools.mjs         الأدوات الست عشرة ومخططات وسائطها
lib/engine.mjs        تنزيل حزمة المحرك والتحقق من SHA-256 وتثبيت النسخة
lib/outline.mjs       سطح الهجوم: العقود والدوال ونقاط الدخول ورسم الاستدعاء
lib/triage.mjs        النتائج مجمّعة بالسبب ومرتبة بالخطر المُزال لكل إصلاح
lib/verify.mjs        إعادة فحص مرجعية ومطابقة بالكاشف والملف والدالة
lib/suppress.mjs      تعليقات داخلية و.saferico-ignore.json مع الأسباب
lib/confidence.mjs    located مقابل file-level، ومعنى كل منهما
lib/export.mjs        SARIF 2.1.0 وMarkdown وJSON
lib/brief.mjs         مستند التسليم لمراجع بشري
lib/diff.mjs          أي الملفات تغيّرت، وما لم يُفحص
lib/snippet.mjs       الكود حول النتيجة، من لقطة وقت الفحص
lib/catalog.mjs       كتالوج الأصناف الـ203
lib/sourcify.mjs      الكود المتحقق لعنوان منشور
test/                 117 اختبارًا؛ الحلقة تعمل على محرك بديل
bench/                15 عقدًا موسومًا والسكربت الذي يقيس الاسترجاع
```

ثلاث قواعد تحمل التصميم:

1. **الأداة تجيب السؤال الذي سأله الوكيل.** كل أداة تُعيد شكلًا يستطيع الوكيل التصرف به دون تحليل نص: أعداد، وحكم بوابة، وخطة مرتبة، وثلاث قوائم للإصلاح. النص موجود، لكنه ليس الشيء الوحيد المُعاد أبدًا.
2. **كل رقم تقوله الأداة رقم قاسته.** مجموعة القياس، ودرجة الثقة، وسطر «ما لم يُفحص» تُنتجها التشغيلة، لا تُكتب يدويًا في المخرجات.
3. **التدقيق البشري لا يُحاكى.** كل تقرير يقول إن الفحص الآلي ليس تدقيقًا، والموجز يقول أين يتوقف الفحص الآلي. تلك الجملة في مخرجات الأداة، لا في هذا الملف فقط.

## ما ليس هذا

- **ليس تدقيقًا.** إنه فحص كواشف. منطق العمل، وتصميم الاقتصاد والأوراكل، وإدارة المفاتيح، والنشر — غير مغطاة، وتقرير نظيف ليس وعدًا.
- **لا يحكم على النية.** الكاشف يرصد شكلًا، لا استغلالًا مُثبتًا. اقرأ كل نتيجة، ومنها ما يرتبه أولًا.
- **ليس بديلًا عن Slither.** `slither: "on"` يشغّله كمحرك ثانٍ عند وجوده؛ وعلامة «المحركان متفقان» لم تُجرَّب على تثبيت Slither حقيقي، فاعتبرها غير مختبرة.
- **ليس خدمة مستضافة.** لا لوحة تحكم، ولا سجل عبر الأجهزة، ولا حساب. الفحوص تعيش في العملية التي أنشأتها.
- **ليس مترجمًا.** `saferico_outline` يحلّل Solidity؛ لا يتحقق من الأنواع ولا يشغّل بناءً.
- **لا يثبت شيئًا عن البايت كود المنشور.** فحص عنوان يقرأ الكود المتحقق من Sourcify. أما إن كان البايت كود المنشور هو ذلك الكود، فسؤال منفصل لا تجيبه هذه الأداة.

## خطة العمل

لا شيء أدناه يُدَّعى إنجازه.

- [ ] تشغيل جلسة حقيقية واحدة في Claude Code وCursor وCodex حتى النهاية وتسجيل ما حدث
- [ ] تجربة التحقق المتقاطع مع Slither على تثبيت حقيقي ونشر أرقام الاتفاق
- [ ] حفظ سجل الفحوص على القرص كي يقارن التحقق بفحص من الأسبوع الماضي
- [ ] ملف مرجعي في المستودع كي تُبوِّب قاعدة كود قديمة النتائج الجديدة فقط
- [ ] نتائج منظمة لأشهر أشكال منطق العمل، بالصدق نفسه عن الثقة

دليل أطول — بداية سريعة، ومثال عملي، والأسئلة الشائعة، وحل المشكلات — في [docs/GUIDE.md](docs/GUIDE.md).

## المساهمة

```bash
npm install
npm test        # 117 اختبارًا، نحو 3 ثوانٍ
npm run bench   # المجموعة؛ يعيد كتابة bench/results.json
```

إن أضفت أداة، أضف اختبارها بجانب الأخريات وحافظ على مخطط الوسائط صارمًا: وسيط غير معروف خطأ، لا قيمة افتراضية صامتة. وإن غيّرت رقمًا يذكره هذا الـREADME، أعد قياسه في الـpull request نفسه. القواعد كاملة في [CONTRIBUTING.md](CONTRIBUTING.md).

## المجتمع

- **Issues:** <https://github.com/Saferico/saferico-audit-mcp/issues> هو القناة الوحيدة للأخطاء والأسئلة والمقترحات. لا يوجد Discord ولا غرفة محادثة ولا قائمة بريدية: هذا المشروع لا يدّعي مجتمعًا لا يملكه.
- **الأمان:** إن وجدت طريقة تجعل الخادم يفعل ما لا ينبغي، افتح Issue يصف الأثر دون استغلال عامل، وسيُرتَّب قناة خاصة.

## الرخصة

MIT. انظر [LICENSE](LICENSE). المحرك وقاعدة الكواشف برخصة MIT من [saferico-cli](https://github.com/Saferico/saferico-cli)؛ انظر [NOTICE](NOTICE).

---

**فحص نظيف ليس تدقيقًا.** [SaferICO](https://saferico.com) يراجع العقود سطرًا سطرًا، ويثبت كل نتيجة باستغلال، وينشر تقريرًا موقَّعًا.
