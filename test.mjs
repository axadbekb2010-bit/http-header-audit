import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { run } from "./index.mjs";
test("behavior 1", async () =>
  assert.deepEqual(await run({ headers: {} }), {
    checked: 5,
    findings: [
      { header: "content-security-policy", issue: "missing" },
      { header: "x-content-type-options", issue: "expected nosniff" },
      { header: "referrer-policy", issue: "missing" },
      {
        header: "strict-transport-security",
        issue: "positive max-age missing",
      },
      { header: "permissions-policy", issue: "missing" },
    ],
  }));
test("behavior 2", async () =>
  assert.deepEqual(
    await run({
      headers: {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Permissions-Policy": "camera=()",
      },
    }),
    { checked: 5, findings: [] },
  ));
test("invalid input 1", async () =>
  assert.rejects(async () => run({ headers: null })));
test("invalid input 2", async () =>
  assert.rejects(async () => run({ headers: { x: 1 } })));
test("CLI uses stdin and returns JSON", () => {
  const r = spawnSync(process.execPath, ["cli.mjs"], {
    input: '{"headers":{}}',
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), {
    checked: 5,
    findings: [
      { header: "content-security-policy", issue: "missing" },
      { header: "x-content-type-options", issue: "expected nosniff" },
      { header: "referrer-policy", issue: "missing" },
      {
        header: "strict-transport-security",
        issue: "positive max-age missing",
      },
      { header: "permissions-policy", issue: "missing" },
    ],
  });
});
test("CLI rejects malformed JSON", () => {
  const r = spawnSync(process.execPath, ["cli.mjs"], {
    input: "{",
    encoding: "utf8",
  });
  assert.equal(r.status, 1);
  assert.ok(r.stderr.length > 0);
});

test("library preserves the caller input", async () => {
  const input = JSON.parse('{"headers":{}}');
  const copy = structuredClone(input);
  await run(input);
  assert.deepEqual(input, copy);
});
test("CLI accepts a JSON file path", () => {
  const r = spawnSync(process.execPath, ["cli.mjs", "example.json"], {
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
  assert.doesNotThrow(() => JSON.parse(r.stdout));
});
test("CLI reports unreadable input files", () => {
  const r = spawnSync(
    process.execPath,
    ["cli.mjs", "__missing_input_file__.json"],
    { encoding: "utf8" },
  );
  assert.equal(r.status, 1);
  assert.equal(r.stdout, "");
  assert.ok(r.stderr.length > 0);
});

test("CSP presence alone does not imply a default policy", () =>
  assert.ok(
    run({
      headers: { "content-security-policy": "script-src 'self'" },
    }).findings.some((f) => f.issue === "default-src missing"),
  ));
