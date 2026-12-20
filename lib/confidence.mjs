/**
 * How sure is a finding?
 *
 * The engine does not publish a probability, and inventing one would be the
 * worst thing this server could do: a number that looks measured and is not.
 * What the engine does publish is where the finding landed. That is a real
 * signal, and it is the one a reviewer uses by hand:
 *
 *   located     the detector named a function or a line inside the file, so
 *               there is a specific piece of code to read and argue with
 *   file-level  the detector matched the file as a whole and named no line,
 *               so the pattern exists somewhere in it and the reader has to
 *               find it before they can judge it
 *
 * So `confidence` here is a localisation grade, labelled as such in every
 * result and in docs/TOOLS.md. It answers "how much does this finding point at
 * something", never "how likely is this exploitable".
 */
export function confidenceOf(finding) {
  const line = Number(finding && finding.line);
  const fn = finding && finding.fn;
  const located = Boolean(fn) || (Number.isFinite(line) && line > 1);
  return located
    ? {
        level: "located",
        basis: fn
          ? `the detector named function ${fn}`
          : `the detector named line ${line}`,
        meaning: "There is a specific place to read. Confirm the code there actually has the problem.",
      }
    : {
        level: "file-level",
        basis: "the detector matched the file as a whole and named no line",
        meaning: "The pattern exists somewhere in this file. Find it before treating it as real.",
      };
}

/** The grade as one word, for sorting and counting. */
export const confidenceRank = (c) => (c && c.level === "located" ? 1 : 0);
