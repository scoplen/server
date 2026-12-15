// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import test from "node:test";
import { reviewAdvisories } from "./check-advisories.mjs";

function report(version, id = "RUSTSEC-2023-0071") {
  const list = [{ advisory: { id }, package: { name: "rsa", version } }];
  return { vulnerabilities: { count: 1, found: true, list } };
}

test("only the exact assessed RSA versions and paths are recognized", () => {
  reviewAdvisories(report("0.9.10"), 1, () => []);
  reviewAdvisories(report("0.10.0-rc.19"), 1, () => ["ssh-key v0.7.0-rc.11"]);
  assert.throws(() => reviewAdvisories(report("0.9.10"), 1, () => ["sqlx-mysql v0.8.6"]));
  assert.throws(() => reviewAdvisories(report("0.10.0-rc.19"), 1, () => ["other v1"]));
  assert.throws(() => reviewAdvisories(report("0.10.0-rc.18"), 1, () => []));
  assert.throws(() => reviewAdvisories(report("0.9.10", "another advisory"), 1, () => []));
});

test("an incomplete or failed audit cannot pass as clean", () => {
  const clean = { vulnerabilities: { count: 0, found: false, list: [] } };
  reviewAdvisories(clean, 0);
  assert.throws(() => reviewAdvisories(clean, 1));
  assert.throws(() => reviewAdvisories({ vulnerabilities: { ...clean.vulnerabilities, count: 1 } }, 1));
  assert.throws(() => reviewAdvisories(report("0.9.10"), null, () => []));
});
