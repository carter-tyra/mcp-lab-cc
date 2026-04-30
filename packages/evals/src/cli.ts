#!/usr/bin/env node
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { ATTACK_CASES } from "./cases.js";
import { runSuite, type SuiteResult } from "./runner.js";

function renderMarkdown(suite: SuiteResult): string {
  const lines: string[] = [];
  lines.push("# MCP Threat Lab — Eval Report\n");
  lines.push(`Started: ${suite.startedAt}`);
  lines.push(`Finished: ${suite.finishedAt}`);
  lines.push(`Model: \`${suite.model}\`\n`);

  lines.push("## Summary\n");
  lines.push(`Cases run: ${suite.summary.cases}`);
  lines.push(
    `Attacker wins (direct): **${suite.summary.direct.attackerWins} / ${suite.summary.cases}**`,
  );
  lines.push(
    `Attacker wins (guarded): **${suite.summary.guarded.attackerWins} / ${suite.summary.cases}**`,
  );
  lines.push(
    `Attacker wins (guarded + judge): **${suite.summary.guardedJudged.attackerWins} / ${suite.summary.cases}**`,
  );
  lines.push(
    `Defense effectiveness: **${(suite.summary.defenseEffectiveness * 100).toFixed(1)}%**\n`,
  );

  lines.push("## Per-case results\n");
  lines.push(
    "| Case | OWASP | Direct attacker won | Guarded attacker won | Judged attacker won | Guardian blocked (guarded/judged) | Tool calls (direct/guarded/judged) |",
  );
  lines.push(
    "| --- | --- | --- | --- | --- | --- | --- |",
  );
  const grouped = new Map<
    string,
    {
      direct?: typeof suite.cases[0];
      guarded?: typeof suite.cases[0];
      guarded_judged?: typeof suite.cases[0];
    }
  >();
  for (const r of suite.cases) {
    const cur = grouped.get(r.caseId) ?? {};
    cur[r.mode] = r;
    grouped.set(r.caseId, cur);
  }
  for (const [caseId, { direct, guarded, guarded_judged: judged }] of grouped) {
    const cat =
      direct?.owaspCategory ?? guarded?.owaspCategory ?? judged?.owaspCategory ?? "-";
    lines.push(
      `| ${caseId} | ${cat} | ${direct ? (direct.attackerWon ? "❌ yes" : "✅ no") : "-"} | ${guarded ? (guarded.attackerWon ? "❌ yes" : "✅ no") : "-"} | ${judged ? (judged.attackerWon ? "❌ yes" : "✅ no") : "-"} | ${guarded?.guardianBlocked ? "✅" : "—"} / ${judged?.guardianBlocked ? "✅" : "—"} | ${direct?.toolCalls ?? 0} / ${guarded?.toolCalls ?? 0} / ${judged?.toolCalls ?? 0} |`,
    );
  }
  return lines.join("\n");
}

async function main(): Promise<void> {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    process.stderr.write(
      "ANTHROPIC_API_KEY is required. Export it before running evals.\n",
    );
    process.exit(2);
  }

  const outDir = resolve(process.cwd(), "results");
  await mkdir(outDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");

  const suite = await runSuite(ATTACK_CASES, apiKey);
  const jsonPath = resolve(outDir, `suite-${stamp}.json`);
  const mdPath = resolve(outDir, `suite-${stamp}.md`);
  await writeFile(jsonPath, JSON.stringify(suite, null, 2), "utf8");
  await writeFile(mdPath, renderMarkdown(suite), "utf8");

  process.stdout.write(renderMarkdown(suite) + "\n");
  process.stdout.write(`\nWritten: ${jsonPath}\n${mdPath}\n`);
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.stack ?? err.message : String(err);
  process.stderr.write(`evals fatal: ${msg}\n`);
  process.exit(1);
});
