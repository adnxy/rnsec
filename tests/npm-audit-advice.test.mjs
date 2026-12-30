import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";

import { npmVulnerabilityRules } from "../dist/scanners/modules/npmScanner.js";

test("npm audit advice never words a downgrade as an update", async () => {
  // A stand-in `npm` on PATH, so the test needs no network
  const dir = mkdtempSync(join(tmpdir(), "rnsec-audit-"));
  const vuln = (fixAvailable) => ({ severity: "high", via: [{ title: "x" }], fixAvailable });
  const report = {
    vulnerabilities: {
      "expo-splash-screen": vuln({ name: "expo", version: "49.0.23" }),
      lodash: vuln({ name: "lodash", version: "4.17.21" }),
    },
  };
  writeFileSync(join(dir, "report.json"), JSON.stringify(report));
  writeFileSync(join(dir, "npm"), '#!/bin/sh\ncat "$(dirname "$0")/report.json"\n');
  writeFileSync(join(dir, "npm.cmd"), '@type "%~dp0report.json"\r\n');
  chmodSync(join(dir, "npm"), 0o755);
  const oldPath = process.env.PATH;
  process.env.PATH = dir + delimiter + oldPath;

  try {
    const config = {
      dependencies: { expo: "~55.0.4", "expo-splash-screen": "~55.0.9", lodash: "^4.17.20" },
    };
    const rule = npmVulnerabilityRules.rules.find((r) => r.id === "NPM_VULNERABLE_DEPENDENCY");
    const findings = await rule.apply({
      filePath: `${dir}/package.json`,
      fileContent: JSON.stringify(config, null, 2),
      config,
    });
    assert.deepEqual(
      findings.map((f) => f.suggestion.trim()),
      [
        "No upgrade fix available (npm audit only offers a downgrade to expo@49.0.23). Check: npm audit for details.",
        "Update to lodash@4.17.21. Check: npm audit for details.",
      ]
    );
  } finally {
    process.env.PATH = oldPath;
    rmSync(dir, { recursive: true, force: true });
  }
});
