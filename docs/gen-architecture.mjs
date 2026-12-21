#!/usr/bin/env node
/**
 * Generate docs/ARCHITECTURE.md from the real module tree.
 *
 * It reads every .js/.mjs file in the repository (minus node_modules, dist and
 * test), pulls the import statements out of each one, and writes a Mermaid
 * graph of the modules and the imports that actually exist between them, plus a
 * table of line counts. Nothing in the output is typed by hand.
 *
 *   node docs/gen-architecture.mjs
 */
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const skip = new Set(['node_modules', '.git', 'dist', 'test', 'docs', 'bench', 'examples']);
const files = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (/\.(mjs|js)$/.test(entry.name)) files.push(full);
  }
}
walk(root);

const rel = (f) => path.relative(root, f).split(path.sep).join('/');
const id = (p) => p.replace(/[^a-zA-Z0-9]/g, '_');

const mods = files.map((f) => {
  const src = fs.readFileSync(f, 'utf8');
  const lines = src.split('\n').length;
  const deps = new Set();
  for (const m of src.matchAll(/(?:from\s+|import\s*\(\s*)['"](\.[^'"]+)['"]/g)) {
    let target = path.normalize(path.join(path.dirname(f), m[1]));
    if (!/\.(mjs|js)$/.test(target)) target += '.js';
    if (fs.existsSync(target)) deps.add(rel(target));
  }
  return { file: rel(f), lines, deps: [...deps], src };
});

const byFile = new Map(mods.map((m) => [m.file, m]));

// Group by the top-level folder, so the graph reads as layers, not a hairball.
const groups = new Map();
for (const m of mods) {
  const parts = m.file.split('/');
  const group = parts.length === 1 ? 'root' : parts[0];
  if (!groups.has(group)) groups.set(group, []);
  groups.get(group).push(m);
}

let out = '';
out += '# Architecture\n\n';
out += 'Generated from the module tree by `node docs/gen-architecture.mjs`.\n';
out += 'The nodes and the arrows below are the files in this repository and the imports that exist between them; nothing here is drawn by hand.\n\n';
out += '```mermaid\nflowchart TD\n';
for (const [group, members] of [...groups.entries()].sort()) {
  out += `  subgraph ${id(group)}["${group}"]\n`;
  for (const m of members.sort((a, b) => a.file.localeCompare(b.file))) {
    out += `    ${id(m.file)}["${m.file.split('/').pop()}"]\n`;
  }
  out += '  end\n';
}
for (const m of mods) {
  for (const d of m.deps) out += `  ${id(m.file)} --> ${id(d)}\n`;
}
out += '```\n\n';

out += '## Modules\n\n';
out += '| File | Lines | Imports from this repository |\n| --- | ---: | --- |\n';
for (const m of [...mods].sort((a, b) => a.file.localeCompare(b.file))) {
  const deps = m.deps.length ? m.deps.map((d) => `\`${d}\``).join('<br>') : '—';
  out += `| \`${m.file}\` | ${m.lines} | ${deps} |\n`;
}
const total = mods.reduce((n, m) => n + m.lines, 0);
out += `\n${mods.length} modules, ${total.toLocaleString('en-US')} lines of JavaScript outside \`test/\`, \`dist/\`, \`docs/\`, \`bench/\` and \`examples/\`.\n`;
out += `\nGenerated ${new Date().toISOString().slice(0, 10)}.\n`;

fs.writeFileSync(path.join(root, 'docs', 'ARCHITECTURE.md'), out);
console.log(JSON.stringify({ modules: mods.length, lines: total, edges: mods.reduce((n, m) => n + m.deps.length, 0) }));
