"use strict";

const { spawn } = require("node:child_process");
const test = require('node:test');
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");

function runCLI(args, cwd) {
  return new Promise((resolve, reject) => {
    const cliPath = path.resolve(__dirname, "..", "bin", "cnsa2-pki-audit");
    const child = spawn(process.execPath, [cliPath, ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on('data', data => stdout += data);
    child.stderr.on('data', data => stderr += data);
    child.on('close', code => {
      resolve({ code, stdout, stderr });
    });
    child.on('error', reject);
  });
}

test("CLI exits 0 on valid arguments with --format json", async () => {
  const { code, stdout, stderr } = await runCLI(["scan", ".", "--deadline", "2026-11-14", "--format", "json"], __dirname);
  assert.strictEqual(code, 0, "should exit 0");
  assert.strictEqual(stderr, "", "no stderr on success");
  // stdout should be JSON (we can parse it to verify)
  const json = JSON.parse(stdout);
  assert.ok(json, "stdout should be valid JSON");
});

test("CLI exits 1 when deadline is missing", async () => {
  const { code, stdout, stderr } = await runCLI(["scan", "."], __dirname);
  assert.strictEqual(code, 1, "should exit 1");
  assert.ok(stderr.includes("E_TYPE"), "stderr should indicate E_TYPE");
});

test("CLI exits 1 on invalid profile", async () => {
  const { code, stdout, stderr } = await runCLI(["scan", ".", "--deadline", "2026-11-14", "--profile", "invalid"], __dirname);
  assert.strictEqual(code, 1, "should exit 1");
  assert.ok(stderr.includes("E_TYPE"), "stderr should indicate E_TYPE");
});

test("CLI exits 2 when no path is provided", async () => {
  const { code, stdout, stderr } = await runCLI(["scan"], __dirname);
  assert.strictEqual(code, 2, "should exit 2");
  assert.ok(stderr.includes("missing <path>"), "stderr should indicate missing path");
});

test("CLI exits 2 on nonexistent path", async () => {
  const { code, stdout, stderr } = await runCLI(["scan", "/nonexistent-path", "--deadline", "2026-11-14"], __dirname);
  assert.strictEqual(code, 2, "should exit 2");
  assert.ok(stderr.includes("not found"), "stderr should indicate path not found");
});

test("CLI exits 2 when max-files cap is exceeded", async () => {
  // Create a temporary directory with files to exceed max-files cap
  const tmpDir = fs.mkdtempSync(path.join(__dirname, "maxfiles-test"));
  try {
    for (let i = 0; i < 6; i++) {
      fs.writeFileSync(path.join(tmpDir, `file${i}.pem`), "-----BEGIN CERTIFICATE-----A-----END CERTIFICATE-----");
    }
    const { code, stdout, stderr } = await runCLI(["scan", tmpDir, "--deadline", "2026-11-14", "--max-files", "5"], __dirname);
    assert.strictEqual(code, 2, "should exit 2");
    assert.ok(stderr.includes("exceeds --max-files"), "stderr should indicate max-files cap exceeded");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI exits 2 when scan-date is invalid", async () => {
  const { code, stdout, stderr } = await runCLI(["scan", ".", "--deadline", "2026-11-14", "--scan-date", "invalid"], __dirname);
  assert.strictEqual(code, 2, "should exit 2");
  assert.ok(stderr.includes("invalid scan-date"), "stderr should indicate invalid scan-date");
});

test("CLI exits 2 when format is invalid", async () => {
  const { code, stdout, stderr } = await runCLI(["scan", ".", "--deadline", "2026-11-14", "--format", "invalid"], __dirname);
  assert.strictEqual(code, 2, "should exit 2");
  assert.ok(stderr.includes("Invalid format"), "stderr should indicate invalid format");
});