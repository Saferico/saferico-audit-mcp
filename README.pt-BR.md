# saferico-audit-mcp

[English](README.md) · [العربية](README.ar.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · **Português (BR)**

**Um ciclo de auditoria de Solidity gratuito para agentes de programação com IA: mapeie a superfície de ataque, escaneie, priorize, corrija, verifique a correção, registre os falsos positivos e exporte SARIF — com o motor de detecção rodando na sua máquina.**

[![version](https://img.shields.io/badge/version-0.3.0-2ea44f)](https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-117%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![Uma sessão MCP real contra este servidor: o cliente o inicia em stdio, pede a superfície de ataque de examples/token, escaneia, recebe um plano priorizado, abre um achado com seu código e reescaneia o contrato corrigido para obter os números de antes e depois](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ Comparação com as alternativas](docs/COMPARISON.md)

*Gravado de uma sessão real, não de uma maquete: o cliente fala MCP por stdio com o `bin/server.mjs` deste repositório e cada valor na tela é uma resposta que ele recebeu.*

## Por que isto existe

Um agente já consegue rodar um scanner. O que ele não consegue com um scanner é terminar o trabalho: decidir qual de 30 achados corrigir primeiro, provar que a edição resolveu e registrar que um achado era falso em vez de deixá-lo no relatório em silêncio.

Essas três coisas separam um escaneamento de um ciclo de auditoria, e são o que este servidor acrescenta. Um escaneamento bruto é ordenado do pior para o melhor, o que é certo para ler e errado para corrigir, porque o mesmo defeito aparece uma vez por função. `saferico_verify_fix` responde se uma edição funcionou casando detector, arquivo e função em vez de números de linha, então uma correção não é lida como cinco achados novos. `saferico_dismiss` tira um falso positivo do portão e o mantém em todos os relatórios, com o motivo.

O motor é o [saferico-cli](https://github.com/Saferico/saferico-cli), licença MIT, instalado como dependência: 201 detectores sobre 203 classes de vulnerabilidade. Ele roda no seu processo, nos seus arquivos. Nada é enviado e não há chave para vazar. A auditoria humana assinada continua sendo um serviço separado em [saferico.com](https://saferico.com); este servidor existe para manter a passagem automática honesta e escrever a entrega quando uma pessoa é necessária.

## Instalação

Um comando, sem etapa de build, sem instalação global:

```bash
npx -y github:Saferico/saferico-audit-mcp
```

Isso inicia o servidor em stdio, que é o que um cliente MCP quer. Aponte seu cliente para lá.

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor, Claude Desktop ou qualquer cliente que aceite JSON** (`~/.cursor/mcp.json` ou equivalente):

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

Depois peça ao seu agente em linguagem comum: *escaneie `contracts/` em busca de problemas de segurança, corrija os críticos e me diga o que sobrou.*

Requisitos: Node 18 ou superior. O primeiro escaneamento baixa o motor de [saferico.com](https://saferico.com) uma vez, confere contra o SHA-256 do manifesto publicado e o mantém pelo resto do processo. Fixe uma versão quando precisar de um resultado reproduzível: `saferico-audit-mcp --engine-version 2026.12.17`.

**O que ainda não está provado, dito com clareza:** os três trechos acima são o formato de configuração documentado por cada cliente, e o servidor fala MCP por stdio como `test/protocol.test.mjs` verifica. Nenhum dos três foi conduzido de ponta a ponta dentro de uma sessão real de Claude Code, Cursor ou Codex. Se um não conectar, abra uma issue com o cliente e a versão.

## Como é

| Captura | O que mostra |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="Um escaneamento pelo terminal do exemplo do cofre"> | **Um escaneamento pelo terminal.** `saferico-audit-mcp scan examples/vault`: dois contratos, 30 achados, cada linha nomeando o detector que disparou, o veredito do portão e o lembrete de que isto é uma passagem de detectores e não uma auditoria. Sai com código 1 quando o portão falha, então o CI pode usar. |
| <img src="docs/triage.png" width="420" alt="O plano priorizado por risco removido por correção"> | **O que corrigir primeiro.** `saferico_triage` agrupa os 30 achados em 25 causas e ordena por risco removido por correção. Um modificador `onlyOwner` fecha três pontos críticos, então é o passo 1; a reentrância que aparece duas vezes é o passo 2. |
| <img src="docs/finding.png" width="420" alt="Um achado com seu código, sua confiança e a correção escrita como código"> | **Um achado, inteiro.** A classe, por que disparou aqui, o código do instantâneo tirado no escaneamento (então continua batendo depois que você edita o arquivo), o grau de confiança `located`, a correção escrita como código e as referências. |
| <img src="docs/verify.png" width="420" alt="Verificando uma correção, antes e depois"> | **A edição funcionou?** `saferico_verify_fix` reescaneia o contrato corrigido com a versão e as opções do motor da linha de base e responde com três listas: corrigido, ainda presente, introduzido. Os dois que sobram são nomeados, não escondidos. |
| <img src="docs/ci.png" width="420" alt="O portão de CI falhando e escrevendo SARIF e um relatório Markdown"> | **O portão de CI.** `--fail-on high --sarif --markdown` escreve os dois relatórios e sai com 1. Coloque `action.yml` num workflow e o mesmo portão roda em cada pull request, com os achados na aba de segurança. |
| <img src="docs/outline.png" width="420" alt="O mapa da superfície de ataque"> | **A superfície de ataque, antes de qualquer achado.** `saferico_outline` não precisa de motor nem de compilador: contratos, herança, cada função com sua visibilidade e os pontos de entrada que qualquer um pode chamar, primeiro os nomes privilegiados sem proteção. |
| <img src="docs/brief.png" width="420" alt="O resumo de auditoria escrito para um revisor humano"> | **A entrega.** `saferico_audit_brief` escreve o escopo, os achados por classe e os limites da passagem automática num único documento Markdown que você pode enviar a um revisor. |

## O que tem dentro

| | O quê | Detalhe |
| --- | --- | --- |
| 🧭 | **20 ferramentas** | Escanear uma pasta, uma string de Solidity ou um contrato publicado; mapear a superfície de ataque; priorizar; ler um achado ou folhear muitos; descartar com motivo; verificar uma correção; escrever um teste de exploração; consultar varreduras anteriores; exportar; escrever o resumo; navegar o catálogo; comparar uma branch; produzir SARIF. |
| 🧪 | **Um teste de exploração por achado** | `saferico_prove` escreve e executa um teste Foundry por achado e marca como **provado** o que o ataque confirma: 12 classes de ataque, as 12 falhas plantadas do benchmark provadas e nenhuma das 8 cópias corrigidas. |
| 🩹 | **Correções verificadas** | `saferico_fix` escreve o patch e confirma com Foundry que o ataque falha e que a função continua funcionando: 8 de 8 no benchmark. |
| 🔁 | **Segue proxies** | A varredura por endereço analisa a implementação por trás de um proxy. |
| 📄 | **Relatório HTML e comentário no PR** | Uma página sem script para o cliente, e um comentário atualizado a cada push. |
| 🎯 | **O ciclo, não só o escaneamento** | A priorização ordena por risco removido por correção, a verificação responde corrigido / ainda presente / introduzido, e um achado descartado sai do portão mas fica em todos os relatórios com seu motivo. |
| 🔍 | **201 detectores, 203 classes** | O motor SaferICO, MIT, local. `saferico_detectors` percorre cada classe com sua severidade, SWC e CWE, uma explicação simples, uma correção escrita como código e um esboço de PoC, antes de algo estar errado. |
| 🌐 | **Contratos publicados** | `saferico_scan_address` busca o código verificado no [Sourcify](https://sourcify.dev) por chain e endereço, sem chave de API, e o escaneia como uma pasta. |
| 🏷️ | **Confiança, com honestidade** | Todo achado carrega `located` (o detector nomeou uma função ou uma linha) ou `file-level` (o padrão está em algum lugar do arquivo). É um grau de localização, não uma probabilidade, e o motor não publica uma para inventarmos. |
| 🙈 | **Falsos positivos registrados** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`, ou `.saferico-ignore.json` com motivo. Uma entrada sem motivo é recusada, e a verificação informa um achado que sumiu atrás de um comentário novo como *suprimido, não corrigido*. |
| 📤 | **SARIF 2.1.0 e Markdown** | Para o code scanning do GitHub, com uma impressão digital por achado para segui-lo entre edições, mais um relatório Markdown com o código e uma forma JSON para o resto. |
| 🔀 | **Escaneamento ciente do diff** | `saferico_scan_diff` audita só os arquivos que mudaram e sempre diz o que não olhou, então um passe num diff nunca é confundido com um repositório limpo. |
| 🧩 | **Três prompts MCP** | `saferico-audit-loop`, `saferico-pre-deploy` e `saferico-review-deployed`, que a maioria dos clientes mostra como comandos de barra. |
| 🚦 | **Um portão para o CI** | Códigos de saída 0 passa, 1 o portão falhou, 2 o escaneamento não pôde rodar. `slither: "on"` adiciona o Slither como segundo motor e degrada com limpeza quando ele não está. |

Cada ferramenta, suas entradas e um exemplo trabalhado: [docs/TOOLS.md](docs/TOOLS.md).

## Números medidos

Cada número abaixo foi medido nesta árvore, na máquina indicada sob a tabela. Nada aqui é estimativa.

| O quê | Número | Como foi medido |
| --- | --- | --- |
| Início a frio até pronto | **52 ms** (mediana de 5) | `node bin/server.mjs` foi iniciado e o cronômetro parado na primeira linha de stderr (`ready: 20 tools…`) |
| Início do CLI, motor em cache | **56 ms** (mediana de 5) | `node bin/server.mjs --version`, tempo de relógio |
| Escaneamento de `examples/vault` (2 contratos, 30 achados) | **397 ms** (mediana de 5) | `node bin/server.mjs scan examples/vault`, tempo de relógio, motor em cache |
| Escaneamento de `examples/token` (1 contrato, 8 achados) | **410 ms** (mediana de 5) | o mesmo comando no exemplo menor |
| Desenhar a superfície, sem motor | **61 ms** (mediana de 5) | `node bin/server.mjs outline examples/vault` |
| Suíte de testes | **117 testes, 2.938 ms** | o próprio `duration_ms` do `node --test` |
| Corpus de benchmark (15 contratos) | **10 dos 12 defeitos plantados detectados**, 10 achados nos 3 contratos limpos, 51 achados no total | `npm run bench`, que reescreve `bench/results.json`; a tabela caso a caso está em [bench/RESULTS.md](bench/RESULTS.md) |
| Relatórios do exemplo do cofre | **47.465 bytes de SARIF**, 24.983 bytes de Markdown | `ls -l` depois de `scan examples/vault --sarif … --markdown …` |
| Código | **3.736 linhas** em `lib/`, 84 em `bin/` e `server.mjs`, 1.425 de testes, 481 de scripts e benchmark | `wc -l` sobre cada um |
| Dependências de execução | **1** (`saferico`, o motor) | `package.json`; não há dependência de desenvolvimento |

Máquina: uma vCPU Intel Xeon 6975P-C, 2 GB de RAM, Linux 7.3.4, Node 22.24.0. O primeiro escaneamento de um processo novo também baixa e verifica o pacote do motor; essa requisição não está nos números acima, e é a coisa mais lenta que a ferramenta faz.

## Como funciona

O diagrama abaixo é gerado a partir da árvore de módulos por `docs/gen-architecture.mjs`: os nós são os arquivos deste repositório e as setas são as importações que existem de verdade entre eles. O mesmo grafo, com o número de linhas por módulo, está em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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

## Arquitetura

Um processo, uma dependência, sem etapa de build. O motor faz a análise; este repositório é o ciclo em volta dele.

```
bin/server.mjs        servidor MCP em stdio, e a entrada do CLI
lib/protocol.mjs      enquadramento JSON-RPC, initialize, tools/list, tools/call, prompts
lib/tools.mjs         as 16 ferramentas e seus esquemas de argumentos
lib/engine.mjs        download do motor, verificação SHA-256, fixação de versão
lib/outline.mjs       a superfície de ataque: contratos, funções, entradas, grafo de chamadas
lib/triage.mjs        achados agrupados por causa, ordenados por risco removido
lib/verify.mjs        reescaneamento da linha de base, casando detector + arquivo + função
lib/suppress.mjs      comentários em linha e .saferico-ignore.json, com motivos
lib/confidence.mjs    located contra file-level, e o que cada um significa
lib/export.mjs        SARIF 2.1.0, Markdown e JSON
lib/brief.mjs         o documento de entrega para um revisor humano
lib/diff.mjs          quais arquivos mudaram e o que não foi escaneado
lib/snippet.mjs       o código em volta de um achado, do instantâneo do escaneamento
lib/catalog.mjs       o catálogo de 203 classes
lib/sourcify.mjs      código verificado de um endereço publicado
test/                 117 testes; o ciclo roda contra um motor substituto
bench/                15 contratos rotulados e o script que mede a detecção
```

Três regras sustentam o desenho:

1. **A ferramenta responde à pergunta que o agente fez.** Toda ferramenta devolve uma forma com que um agente pode agir sem interpretar prosa: contagens, um veredito de portão, um plano ordenado, três listas para uma correção. A prosa existe, mas nunca é a única coisa devolvida.
2. **Um número que a ferramenta declara é um número que ela mediu.** O benchmark, o grau de confiança e a linha de "o que não foi escaneado" são produzidos pela execução, não escritos à mão na saída.
3. **A auditoria humana não é simulada.** Todo relatório diz que a passagem automática não é uma auditoria, e o resumo diz onde a passagem automática para. Essa frase está na saída da ferramenta, não só neste arquivo.

## O que isto não é

- **Não é uma auditoria.** É uma passagem de detectores. Lógica de negócio, desenho econômico e de oráculos, gestão de chaves e implantação não são cobertos, e um relatório limpo não é uma promessa.
- **Não julga a intenção.** Um detector marca uma forma, não um exploit provado. Leia cada achado, inclusive os que ele ordena primeiro.
- **Não substitui o Slither.** `slither: "on"` o executa como segundo motor quando ele está instalado; a marca de "os dois motores concordam" não foi exercitada contra uma instalação real do Slither, então trate-a como não testada.
- **Não é um serviço hospedado.** Não há painel, nem histórico entre máquinas, nem conta. Os escaneamentos vivem no processo que os fez.
- **Não é um compilador.** `saferico_outline` analisa Solidity; não checa tipos nem roda um build.
- **Não prova nada sobre o bytecode publicado.** Escanear um endereço lê o código verificado do Sourcify. Se o bytecode publicado é aquele código é outra pergunta, que esta ferramenta não responde.

## Roteiro

Nada abaixo é declarado pronto.

- [ ] Conduzir uma sessão real em Claude Code, Cursor e Codex de ponta a ponta e registrar o que aconteceu
- [ ] Exercitar a checagem cruzada com o Slither numa instalação real e publicar os números de concordância
- [ ] Guardar o histórico de escaneamentos em disco para uma verificação comparar com o escaneamento da semana passada
- [ ] Um arquivo de linha de base no repositório para um código legado barrar só achados novos
- [ ] Achados estruturados para as formas de lógica de negócio mais comuns, com a mesma honestidade sobre confiança

Um guia mais longo — início rápido, um exemplo trabalhado, as perguntas frequentes e a solução de problemas — está em [docs/GUIDE.md](docs/GUIDE.md).

## Contribuindo

```bash
npm install
npm test        # 117 testes, cerca de 3 segundos
npm run bench   # o corpus; reescreve bench/results.json
```

Se você adicionar uma ferramenta, adicione o teste dela junto dos outros e mantenha o esquema de argumentos estrito: um argumento desconhecido é erro, não um padrão silencioso. Se mudar um número que este README declara, meça de novo no mesmo pull request. As regras completas estão em [CONTRIBUTING.md](CONTRIBUTING.md).

## Comunidade

- **Issues:** <https://github.com/Saferico/saferico-audit-mcp/issues> é o único canal para bugs, perguntas e propostas. Não há Discord, nem sala de chat, nem lista de e-mail: este projeto não reivindica uma comunidade que não tem.
- **Segurança:** se encontrar um jeito de fazer o servidor fazer o que não deveria, abra uma issue descrevendo o impacto sem um exploit funcional, e um canal privado será combinado.

## Licença

MIT. Veja [LICENSE](LICENSE). O motor e a base de detectores são MIT, do [saferico-cli](https://github.com/Saferico/saferico-cli); veja [NOTICE](NOTICE).

---

**Um escaneamento limpo não é uma auditoria.** A [SaferICO](https://saferico.com) revisa contratos linha por linha, prova cada achado com um exploit e publica um relatório assinado.
