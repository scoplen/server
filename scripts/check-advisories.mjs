// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";

export function reviewAdvisories(report, status, parents) {
  const { count, list, found } = report.vulnerabilities;
  assert(Array.isArray(list) && count === list.length && found === (count > 0),
    "incomplete cargo audit report");
  assert.equal(status, found ? 1 : 0, "cargo audit did not finish normally");
  for (const { advisory, package: pkg } of list) {
    const finding = `${advisory.id} ${pkg.name} ${pkg.version}`;
    // Check the actual graph each time. A new version or parent requires a new review.
    if (finding === "RUSTSEC-2023-0071 rsa 0.9.10") {
      assert.deepEqual(parents(pkg), [], "the optional MySQL RSA path is now active");
    } else if (finding === "RUSTSEC-2023-0071 rsa 0.10.0-rc.19") {
      assert.deepEqual(parents(pkg), ["ssh-key v0.7.0-rc.11"],
        "RSA reached a dependency outside the reviewed SSH verifier");
    } else {
      throw new Error(`Unreviewed vulnerability: ${finding}`);
    }
  }
}

function parents(pkg) {
  const tree = execFileSync("cargo", [
    "tree", "--locked", "--workspace", "--all-features", "--target", "all",
    "--prefix", "none", "--depth", "1", "--invert", `rsa@${pkg.version}`,
  ], { encoding: "utf8" }).trim();
  if (!tree) return [];
  const [root, ...dependencies] = tree.split(/\r?\n/);
  assert.equal(root, `rsa v${pkg.version}`);
  assert(dependencies.length > 0, "missing RSA dependency path");
  return dependencies.map((line) => line.split(" (")[0]);
}

if (import.meta.main) {
  const audit = spawnSync("cargo", ["audit", "--json"], {
    encoding: "utf8", stdio: ["ignore", "pipe", "inherit"],
  });
  if (audit.error) throw audit.error;
  const report = JSON.parse(audit.stdout);
  for (const { advisory, package: pkg } of report.vulnerabilities.list) {
    console.error(`${advisory.id} ${pkg.name} ${pkg.version}: ${advisory.title}`);
  }
  for (const [category, warnings] of Object.entries(report.warnings)) {
    for (const warning of warnings) {
      console.warn(`${category} ${warning.package.name} ${warning.package.version} ${warning.advisory?.id ?? ""}`);
    }
  }
  reviewAdvisories(report, audit.status, parents);
}
