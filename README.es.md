# saferico-audit-mcp

[English](README.md) · [العربية](README.ar.md) · [中文](README.zh-CN.md) · **Español**

**Un ciclo de auditoría de Solidity gratuito para agentes de programación con IA: dibuja la superficie de ataque, escanea, prioriza, corrige, verifica la corrección, registra los falsos positivos y exporta SARIF — con el motor de detección corriendo en tu máquina.**

[![version](https://img.shields.io/badge/version-0.3.0-2ea44f)](https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-117%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![Una sesión MCP real contra este servidor: el cliente lo arranca en stdio, pide la superficie de ataque de examples/token, lo escanea, recibe un plan priorizado, abre un hallazgo con su código y vuelve a escanear el contrato corregido para obtener las cifras de antes y después](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ Comparación con las alternativas](docs/COMPARISON.md)

*Grabado de una sesión real, no de una maqueta: el cliente habla MCP por stdio con `bin/server.mjs` de este repositorio y cada valor de los fotogramas es una respuesta que recibió.*

## Por qué existe esto

Un agente ya puede ejecutar un escáner. Lo que no puede hacer con él es terminar el trabajo: decidir cuál de 30 hallazgos corregir primero, demostrar que el cambio sirvió y registrar que un hallazgo era falso en lugar de dejarlo en el informe sin decirlo.

Esas tres cosas separan un escaneo de un ciclo de auditoría, y son lo que añade este servidor. Un escaneo crudo se ordena de peor a mejor, lo cual es correcto para leer e incorrecto para corregir, porque el mismo defecto aparece una vez por función. `saferico_verify_fix` responde si un cambio funcionó emparejando detector, archivo y función en vez de números de línea, así que una corrección no se lee como cinco hallazgos nuevos. `saferico_dismiss` saca un falso positivo de la puerta y lo deja en todos los informes, con su motivo.

El motor es [saferico-cli](https://github.com/Saferico/saferico-cli), con licencia MIT, instalado como dependencia: 201 detectores sobre 203 clases de vulnerabilidad. Se ejecuta en tu proceso, sobre tus archivos. No se sube nada y no hay clave que filtrar. La auditoría humana firmada sigue siendo un servicio aparte en [saferico.com](https://saferico.com); este servidor existe para que la pasada automática sea honesta y para escribir el traspaso cuando hace falta una persona.

## Instalación

Un comando, sin paso de compilación y sin instalación global:

```bash
npx -y github:Saferico/saferico-audit-mcp
```

Eso arranca el servidor en stdio, que es lo que quiere un cliente MCP. Apunta tu cliente ahí.

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor, Claude Desktop o cualquier cliente que acepte JSON** (`~/.cursor/mcp.json` o su equivalente):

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

Después pídeselo a tu agente en lenguaje normal: *escanea `contracts/` en busca de problemas de seguridad, corrige los críticos y dime qué queda.*

Requisitos: Node 18 o superior. El primer escaneo descarga el motor desde [saferico.com](https://saferico.com) una vez, lo verifica contra el SHA-256 del manifiesto publicado y lo conserva durante el resto del proceso. Fija una versión cuando necesites un resultado reproducible: `saferico-audit-mcp --engine-version 2026.12.17`.

**Lo que aún no está probado, dicho claro:** los tres fragmentos de arriba son el formato de configuración documentado por cada cliente, y el servidor habla MCP por stdio como comprueba `test/protocol.test.mjs`. Ninguno de los tres se ha conducido de principio a fin dentro de una sesión real de Claude Code, Cursor o Codex. Si uno no conecta, abre un issue con el cliente y su versión.

## Cómo se ve

| Captura | Qué muestra |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="Un escaneo desde la terminal del ejemplo de la bóveda"> | **Un escaneo desde la terminal.** `saferico-audit-mcp scan examples/vault`: dos contratos, 30 hallazgos, cada línea nombrando el detector que se disparó, el veredicto de la puerta y el recordatorio de que esto es una pasada de detectores y no una auditoría. Sale con código 1 cuando la puerta falla, así que CI puede usarlo. |
| <img src="docs/triage.png" width="420" alt="El plan priorizado por riesgo eliminado por corrección"> | **Qué corregir primero.** `saferico_triage` agrupa los 30 hallazgos en 25 causas y los ordena por riesgo eliminado por corrección. Un modificador `onlyOwner` cierra tres puntos críticos, así que es el paso 1; la reentrancia que aparece dos veces es el paso 2. |
| <img src="docs/finding.png" width="420" alt="Un hallazgo con su código, su confianza y la corrección escrita como código"> | **Un hallazgo, completo.** La clase, por qué se disparó aquí, el código de la instantánea tomada en el escaneo (así sigue coincidiendo después de editar el archivo), el grado de confianza `located`, la corrección escrita como código y las referencias. |
| <img src="docs/verify.png" width="420" alt="Verificar una corrección, antes y después"> | **¿Funcionó el cambio?** `saferico_verify_fix` vuelve a escanear el contrato corregido con la versión y las opciones del motor de la línea base y responde con tres listas: corregido, sigue presente, introducido. Los dos que quedan se nombran, no se esconden. |
| <img src="docs/ci.png" width="420" alt="La puerta de CI fallando y escribiendo SARIF y un informe Markdown"> | **La puerta de CI.** `--fail-on high --sarif --markdown` escribe los dos informes y sale con 1. Pon `action.yml` en un workflow y la misma puerta corre en cada pull request, con los hallazgos en la pestaña de seguridad. |
| <img src="docs/outline.png" width="420" alt="El mapa de la superficie de ataque"> | **La superficie de ataque, antes de cualquier hallazgo.** `saferico_outline` no necesita motor ni compilador: contratos, herencia, cada función con su visibilidad y los puntos de entrada que cualquiera puede llamar, primero los nombres privilegiados sin protección. |
| <img src="docs/brief.png" width="420" alt="El informe de auditoría escrito para un revisor humano"> | **El traspaso.** `saferico_audit_brief` escribe el alcance, los hallazgos por clase y los límites de la pasada automática en un único documento Markdown que puedes enviar a un revisor. |

## Qué contiene

| | Qué | Detalle |
| --- | --- | --- |
| 🧭 | **20 herramientas** | Escanear una carpeta, una cadena de Solidity o un contrato desplegado; dibujar la superficie de ataque; priorizar; leer un hallazgo o recorrer muchos; descartar con motivo; verificar una corrección; escribir un test de explotación; consultar escaneos anteriores; exportar; escribir el informe; recorrer el catálogo; comparar una rama; producir SARIF. |
| 🧪 | **Un test de explotación por hallazgo** | `saferico_prove` escribe y ejecuta un test de Foundry por hallazgo y marca como **probado** el que el ataque confirma: 12 clases de ataque, los 12 fallos plantados del benchmark probados y ninguna de las 8 copias corregidas. |
| 🩹 | **Correcciones verificadas** | `saferico_fix` escribe el parche y comprueba con Foundry que el ataque falla y que la función sigue funcionando: 8 de 8 en el benchmark. |
| 🔁 | **Sigue los proxies** | El escaneo por dirección escanea la implementación detrás de un proxy. |
| 📄 | **Informe HTML y comentario en el PR** | Una página sin scripts para el cliente, y un comentario que se actualiza en cada push. |
| 🎯 | **El ciclo, no solo el escaneo** | La priorización ordena por riesgo eliminado por corrección, la verificación responde corregido / sigue presente / introducido, y un hallazgo descartado sale de la puerta pero queda en todos los informes con su motivo. |
| 🔍 | **201 detectores, 203 clases** | El motor SaferICO, MIT, en local. `saferico_detectors` recorre cada clase con su severidad, SWC y CWE, una explicación llana, una corrección escrita como código y un esbozo de PoC, antes de que nada esté mal. |
| 🌐 | **Contratos desplegados** | `saferico_scan_address` obtiene el código verificado de [Sourcify](https://sourcify.dev) por cadena y dirección, sin clave de API, y lo escanea como una carpeta. |
| 🏷️ | **Confianza, con honestidad** | Cada hallazgo lleva `located` (el detector nombró una función o una línea) o `file-level` (el patrón está en algún lugar del archivo). Es un grado de localización, no una probabilidad, y el motor no publica una para inventarla. |
| 🙈 | **Falsos positivos registrados** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`, o `.saferico-ignore.json` con motivo. Una entrada sin motivo se rechaza, y la verificación informa de un hallazgo que desapareció detrás de un comentario nuevo como *suprimido, no corregido*. |
| 📤 | **SARIF 2.1.0 y Markdown** | Para el escaneo de código de GitHub, con una huella por hallazgo para seguirlo entre ediciones, más un informe Markdown con el código y una forma JSON para lo demás. |
| 🔀 | **Escaneo consciente del diff** | `saferico_scan_diff` audita solo los archivos que cambiaron y siempre dice qué no miró, así que un aprobado sobre un diff nunca se confunde con un repositorio limpio. |
| 🧩 | **Tres prompts MCP** | `saferico-audit-loop`, `saferico-pre-deploy` y `saferico-review-deployed`, que la mayoría de los clientes muestran como comandos con barra. |
| 🚦 | **Una puerta para CI** | Códigos de salida 0 pasa, 1 la puerta falló, 2 el escaneo no pudo ejecutarse. `slither: "on"` añade Slither como segundo motor y degrada con limpieza cuando no está. |

Cada herramienta, sus entradas y un ejemplo trabajado: [docs/TOOLS.md](docs/TOOLS.md).

## Cifras medidas

Cada cifra de abajo se midió sobre este árbol, en la máquina indicada bajo la tabla. Nada aquí es una estimación.

| Qué | Cifra | Cómo se midió |
| --- | --- | --- |
| Arranque en frío hasta listo | **52 ms** (mediana de 5) | se lanzó `node bin/server.mjs` y se paró el cronómetro cuando llegó su primera línea de stderr (`ready: 20 tools…`) |
| Arranque del CLI, motor ya en caché | **56 ms** (mediana de 5) | `node bin/server.mjs --version`, tiempo de reloj |
| Escaneo de `examples/vault` (2 contratos, 30 hallazgos) | **397 ms** (mediana de 5) | `node bin/server.mjs scan examples/vault`, tiempo de reloj, motor en caché |
| Escaneo de `examples/token` (1 contrato, 8 hallazgos) | **410 ms** (mediana de 5) | el mismo comando sobre el ejemplo pequeño |
| Dibujar la superficie, sin motor | **61 ms** (mediana de 5) | `node bin/server.mjs outline examples/vault` |
| Suite de pruebas | **117 pruebas, 2.938 ms** | `node --test`, su propio `duration_ms` |
| Corpus de referencia (15 contratos) | **10 de 12 fallos plantados detectados**, 10 hallazgos en los 3 contratos limpios, 51 hallazgos en total | `npm run bench`, que reescribe `bench/results.json`; la tabla caso por caso está en [bench/RESULTS.md](bench/RESULTS.md) |
| Informes del ejemplo de la bóveda | **47.465 bytes de SARIF**, 24.983 bytes de Markdown | `ls -l` tras `scan examples/vault --sarif … --markdown …` |
| Código | **3.736 líneas** en `lib/`, 84 en `bin/` y `server.mjs`, 1.425 de pruebas, 481 de scripts y benchmark | `wc -l` sobre cada uno |
| Dependencias de ejecución | **1** (`saferico`, el motor) | `package.json`; no hay dependencias de desarrollo |

Máquina: una vCPU Intel Xeon 6975P-C, 2 GB de RAM, Linux 7.3.4, Node 22.24.0. El primer escaneo de un proceso nuevo además descarga y verifica el paquete del motor; esa petición no está en las cifras de arriba, y es lo más lento que hace la herramienta.

## Cómo funciona

El diagrama de abajo se genera desde el árbol de módulos con `docs/gen-architecture.mjs`: los nodos son los archivos de este repositorio y las flechas son las importaciones que existen de verdad entre ellos. El mismo grafo, con el número de líneas por módulo, está en [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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

## Arquitectura

Un proceso, una dependencia, sin paso de compilación. El motor hace el análisis; este repositorio es el ciclo a su alrededor.

```
bin/server.mjs        servidor MCP en stdio, y la entrada del CLI
lib/protocol.mjs      tramado JSON-RPC, initialize, tools/list, tools/call, prompts
lib/tools.mjs         las 16 herramientas y sus esquemas de argumentos
lib/engine.mjs        descarga del motor, verificación SHA-256, fijado de versión
lib/outline.mjs       la superficie de ataque: contratos, funciones, entradas, grafo de llamadas
lib/triage.mjs        hallazgos agrupados por causa, ordenados por riesgo eliminado
lib/verify.mjs        reescaneo de la línea base, emparejando detector + archivo + función
lib/suppress.mjs      comentarios en línea y .saferico-ignore.json, con motivos
lib/confidence.mjs    located frente a file-level, y qué significa cada uno
lib/export.mjs        SARIF 2.1.0, Markdown y JSON
lib/brief.mjs         el documento de traspaso para un revisor humano
lib/diff.mjs          qué archivos cambiaron y qué no se escaneó
lib/snippet.mjs       el código alrededor de un hallazgo, de la instantánea del escaneo
lib/catalog.mjs       el catálogo de 203 clases
lib/sourcify.mjs      código verificado de una dirección desplegada
test/                 117 pruebas; el ciclo corre contra un motor de reemplazo
bench/                15 contratos etiquetados y el script que mide la cobertura
```

Tres reglas sostienen el diseño:

1. **La herramienta responde la pregunta que hizo el agente.** Cada herramienta devuelve una forma con la que un agente puede actuar sin analizar prosa: recuentos, un veredicto de puerta, un plan ordenado, tres listas para una corrección. La prosa existe, pero nunca es lo único que se devuelve.
2. **Una cifra que la herramienta declara es una cifra que midió.** El benchmark, el grado de confianza y la línea de "qué no se escaneó" los produce la ejecución, no se escriben a mano en la salida.
3. **La auditoría humana no se simula.** Cada informe dice que la pasada automática no es una auditoría, y el informe de traspaso dice dónde se detiene. Esa frase está en la salida de la herramienta, no solo en este archivo.

## Lo que esto no es

- **No es una auditoría.** Es una pasada de detectores. La lógica de negocio, el diseño económico y de oráculos, la gestión de claves y el despliegue no están cubiertos, y un informe limpio no es una promesa.
- **No juzga la intención.** Un detector marca una forma, no un exploit demostrado. Lee cada hallazgo, incluidos los que ordena primero.
- **No sustituye a Slither.** `slither: "on"` lo ejecuta como segundo motor cuando está instalado; la marca de "ambos motores coinciden" no se ha ejercitado contra una instalación real de Slither, así que trátala como no probada.
- **No es un servicio alojado.** No hay panel, ni historial entre máquinas, ni cuenta. Los escaneos viven en el proceso que los hizo.
- **No es un compilador.** `saferico_outline` analiza Solidity; no comprueba tipos ni ejecuta una compilación.
- **No prueba nada sobre el bytecode desplegado.** Escanear una dirección lee el código verificado de Sourcify. Si el bytecode desplegado es ese código es otra pregunta, que esta herramienta no responde.

## Hoja de ruta

Nada de lo de abajo se declara hecho.

- [ ] Conducir una sesión real en Claude Code, Cursor y Codex de principio a fin y registrar qué pasó
- [ ] Ejercitar la comprobación cruzada con Slither sobre una instalación real y publicar las cifras de coincidencia
- [ ] Guardar el historial de escaneos en disco para que una verificación compare con un escaneo de la semana pasada
- [ ] Un archivo de línea base en el repositorio para que un código heredado solo bloquee hallazgos nuevos
- [ ] Hallazgos estructurados para las formas de lógica de negocio más comunes, con la misma honestidad sobre la confianza

Una guía más larga — inicio rápido, un ejemplo trabajado, las preguntas frecuentes y la resolución de problemas — está en [docs/GUIDE.md](docs/GUIDE.md).

## Contribuir

```bash
npm install
npm test        # 117 pruebas, unos 3 segundos
npm run bench   # el corpus; reescribe bench/results.json
```

Si añades una herramienta, añade su prueba junto a las demás y mantén el esquema de argumentos estricto: un argumento desconocido es un error, no un valor por defecto silencioso. Si cambias una cifra que este README declara, vuelve a medirla en el mismo pull request. Las reglas completas están en [CONTRIBUTING.md](CONTRIBUTING.md).

## Comunidad

- **Issues:** <https://github.com/Saferico/saferico-audit-mcp/issues> es el único canal para errores, preguntas y propuestas. No hay Discord, ni sala de chat, ni lista de correo: este proyecto no reclama una comunidad que no tiene.
- **Seguridad:** si encuentras una forma de que el servidor haga algo que no debería, abre un issue que describa el impacto sin un exploit funcional, y se acordará un canal privado.

## Licencia

MIT. Ver [LICENSE](LICENSE). El motor y la base de detectores son MIT, de [saferico-cli](https://github.com/Saferico/saferico-cli); ver [NOTICE](NOTICE).

---

**Un escaneo limpio no es una auditoría.** [SaferICO](https://saferico.com) revisa los contratos línea por línea, demuestra cada hallazgo con un exploit y publica un informe firmado.
