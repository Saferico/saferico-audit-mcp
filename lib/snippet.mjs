/**
 * The code an agent needs to fix a finding, with line numbers.
 *
 * A finding that says "Reentrancy at Vault.sol:29" makes the agent go read the
 * file itself — a second tool call, and one that can read a different revision
 * than the scan did. Returning the excerpt with the scan keeps the agent
 * looking at the bytes that were actually analysed.
 *
 * Line numbers are 1-based, as every editor and every compiler message is.
 */

/**
 * @param {string} source   full file text
 * @param {number} line     1-based line of the finding
 * @param {{context?: number, maxLineLength?: number}} [opts]
 * @returns {{text: string, startLine: number, endLine: number, target: number}}
 */
export function excerpt(source, line, { context = 4, maxLineLength = 160 } = {}) {
  const lines = String(source == null ? "" : source).split("\n");
  const total = lines.length;

  /* A finding with no usable line (the engine uses 1 for "somewhere in this
     file") is still worth showing from the top, but a line past the end of the
     file is a bug somewhere and must not silently render an empty box. */
  const wanted = Number.isFinite(line) && line >= 1 ? Math.floor(line) : 1;
  const target = Math.min(wanted, total);
  const start = Math.max(1, target - context);
  const end = Math.min(total, target + context);

  const width = String(end).length;
  const out = [];
  for (let n = start; n <= end; n++) {
    const raw = lines[n - 1] ?? "";
    const clipped = raw.length > maxLineLength ? raw.slice(0, maxLineLength) + " …" : raw;
    const mark = n === target ? ">" : " ";
    out.push(`${mark} ${String(n).padStart(width)} | ${clipped}`);
  }

  return { text: out.join("\n"), startLine: start, endLine: end, target };
}
