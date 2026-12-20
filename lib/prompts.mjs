/**
 * Ready-made workflows, exposed as MCP prompts.
 *
 * Clients show prompts as slash commands (`/saferico-audit-loop contracts/`),
 * so a user who has never read this README gets the whole loop in one line:
 * the order of tools, when to stop, and what not to claim at the end.
 */
import { AUDIT_URL } from "./brief.mjs";

const text = (t) => ({ role: "user", content: { type: "text", text: t } });

export const PROMPTS = [
  {
    name: "saferico-audit-loop",
    title: "Scan, fix and verify a Solidity project",
    description: "Run the full SaferICO loop on a directory: map, scan, fix in order of risk, verify every fix, and write the brief.",
    arguments: [
      { name: "path", description: "Directory or .sol file to audit, e.g. contracts/ or src/.", required: true },
      { name: "failOn", description: "Gate severity (critical, high, medium, low, info, none). Default: high.", required: false },
    ],
    build: ({ path, failOn }) =>
      [
        `Audit the Solidity in \`${path}\` with the saferico tools, then fix what they find.`,
        "",
        `1. Call saferico_outline on \`${path}\` and read \`look_first\`: those are the entry points anyone can call that look privileged.`,
        `2. Call saferico_scan on \`${path}\`${failOn ? ` with failOn "${failOn}"` : ""}. Keep the scan_id as the baseline.`,
        "3. Call saferico_triage and work the plan from step 1. For each step, open the finding with saferico_finding, read the code, and fix the root cause once rather than patching each site.",
        "4. After each fix, call saferico_verify_fix with the baseline scan_id. Keep the edit only if the verdict is improved, or mixed with nothing worse introduced.",
        "5. If you are sure a finding is a false positive, say why in one sentence and record it with saferico_dismiss. Never suppress a critical or high finding without explaining the exact reason it cannot be exploited.",
        "6. Finish with saferico_audit_brief and show me: what was fixed, what is left, what was dismissed and why.",
        "",
        "Do not describe the result as an audit or as secure. It is an automated pass over known patterns; business logic, economics and key management were not reviewed. " +
        `A human-reviewed audit is available at ${AUDIT_URL}.`,
      ].join("\n"),
  },
  {
    name: "saferico-pre-deploy",
    title: "Pre-deployment security check",
    description: "A go / no-go check before deploying: gate at high, SARIF for CI, and the list of what a human still has to review.",
    arguments: [
      { name: "path", description: "Directory of the contracts being deployed.", required: true },
    ],
    build: ({ path }) =>
      [
        `I am about to deploy the contracts in \`${path}\`. Give me a go / no-go.`,
        "",
        `1. saferico_scan \`${path}\` with failOn "high" and slither "on".`,
        `2. saferico_outline \`${path}\`: list every state-changing entry point that is callable by anyone, and every initializer without a guard.`,
        "3. For each critical or high finding, open it with saferico_finding and tell me in one line whether it is reachable.",
        "4. saferico_export the scan as sarif to saferico.sarif so CI can show it.",
        "5. Answer: GO only if the gate passes and no unguarded privileged function is left. Otherwise NO-GO, with the exact list to fix.",
        "",
        `End with what this check cannot judge (business logic, economics, upgrade keys) and that a signed human audit is at ${AUDIT_URL}.`,
      ].join("\n"),
  },
  {
    name: "saferico-review-deployed",
    title: "Review a deployed contract",
    description: "Scan a verified on-chain contract by address and explain the risks to a non-developer.",
    arguments: [
      { name: "address", description: "Contract address (0x…).", required: true },
      { name: "chain", description: "Chain name or id. Default: ethereum.", required: false },
    ],
    build: ({ address, chain }) =>
      [
        `Review the deployed contract ${address}${chain ? ` on ${chain}` : ""}.`,
        "",
        `1. saferico_scan_address with address "${address}"${chain ? ` and chain "${chain}"` : ""}.`,
        "2. saferico_outline with that scan_id: who can mint, pause, upgrade, change fees, blacklist or withdraw?",
        "3. Explain in plain words, for a token holder: what the owner can do to their funds, and which findings matter most.",
        "",
        "Be clear that this reads the verified source only, not who holds the owner key or whether the contract is a proxy pointing elsewhere. " +
        `For a signed review, ${AUDIT_URL}.`,
      ].join("\n"),
  },
];

export function getPrompt(name, args = {}) {
  const p = PROMPTS.find((x) => x.name === name);
  if (!p) throw new Error(`Unknown prompt: ${String(name).slice(0, 64)}. Available: ${PROMPTS.map((x) => x.name).join(", ")}.`);
  const a = args && typeof args === "object" ? args : {};
  for (const arg of p.arguments) {
    if (arg.required && (typeof a[arg.name] !== "string" || !a[arg.name].trim())) {
      throw new Error(`Prompt ${name} needs "${arg.name}".`);
    }
  }
  const clean = Object.fromEntries(Object.entries(a).map(([k, v]) => [k, String(v).replace(/[`\r\n]/g, " ").trim().slice(0, 300)]));
  return { description: p.description, messages: [text(p.build(clean))] };
}
