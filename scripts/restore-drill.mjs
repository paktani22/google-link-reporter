import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, join, relative } from "node:path";

const require = createRequire(import.meta.url);
const { Miniflare, convertV4MiniflareOptions } = require(process.env.GLR_MINIFLARE_MODULE || "miniflare");
const root = await mkdtemp(join(tmpdir(), "glr-fixture-restore-"));
const sha256 = value => createHash("sha256").update(value).digest("hex");
const fixtureSheetId = 1234;
const fields = "userEnteredValue,userEnteredFormat,note,dataValidation";

async function files(dir, base = dir) {
  const output = [];
  for (const name of (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
    const path = join(dir, name.name);
    if (name.isDirectory()) output.push(...await files(path, base));
    else if (name.isFile()) output.push([relative(base, path), sha256(await readFile(path))]);
    else throw new Error("Unexpected snapshot entry");
  }
  return output;
}

function sheetRestoreRequests(snapshot) {
  assert.equal(snapshot.fixture, true);
  return snapshot.sheets.flatMap(sheet => {
    assert.equal(sheet.properties.sheetId, fixtureSheetId);
    return sheet.data.map(grid => ({ updateCells: {
      start: { sheetId: sheet.properties.sheetId, rowIndex: grid.startRow ?? 0, columnIndex: grid.startColumn ?? 0 },
      rows: grid.rowData.map(row => ({ values: row.values.map(cell =>
        Object.fromEntries(fields.split(",").filter(key => key in cell).map(key => [key, cell[key]]))) })),
      fields
    } }));
  });
}

const script = `
import { DurableObject } from "cloudflare:workers";
export class FixtureStore extends DurableObject {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/fixture") {
      await this.ctx.storage.put("attempt:fixture", { state: "received", ref: "FIXTURE_ONLY" });
      await this.ctx.storage.put("draft:fixture", { status: "needs_new_approval" });
    }
    if (path === "/change") {
      await this.ctx.storage.delete("attempt:fixture");
      await this.ctx.storage.put("draft:fixture", { status: "corrupted_fixture" });
    }
    const attempt = await this.ctx.storage.get("attempt:fixture");
    const draft = await this.ctx.storage.get("draft:fixture");
    return Response.json({ attempt, draft });
  }
}
export default { fetch(request, env) { return env.FIXTURE.get(env.FIXTURE.idFromName("restore-fixture")).fetch(request); } };
`;

async function fixtureWorker(store, paths) {
  const options = { modules: true, script, compatibilityDate: "2026-11-20",
    durableObjects: { FIXTURE: { className: "FixtureStore", useSQLite: true } },
    durableObjectsPersist: store, host: "127.0.0.1", port: 0 };
  const worker = new Miniflare(convertV4MiniflareOptions ?
    { ...convertV4MiniflareOptions(options), resourcePersistencePath: store, isolatedResourcePersistencePath: store } : options);
  try {
    const results = [];
    for (const path of paths) {
      const response = await worker.dispatchFetch("http://localhost/" + path);
      if (response.status !== 200) throw new Error("Local fixture HTTP " + response.status + ": " +
        (await response.text()).slice(0, 600));
      results.push(await response.json());
    }
    return results;
  } finally {
    await worker.dispose();
  }
}

try {
  const simulated = { fixture: true, sheets: [{ properties: { sheetId: fixtureSheetId }, data: [{
    startRow: 1, startColumn: 1, rowData: [{ values: [
      { userEnteredValue: { formulaValue: "=SUM(2,3)" }, effectiveValue: { numberValue: 5 } },
      { userEnteredValue: { boolValue: true }, dataValidation: { condition: { type: "BOOLEAN" } } },
      { userEnteredValue: { stringValue: "TEST only" }, note: "fixture",
        userEnteredFormat: { wrapStrategy: "WRAP", textFormat: { fontFamily: "Lexend", fontSize: 11, bold: true, italic: true } } },
      {}
    ] }]
  }] }] };
  const sheetsFile = join(root, "sheets-fixture.json");
  await writeFile(sheetsFile, JSON.stringify(simulated), { flag: "wx" });
  const sheetsBytes = await readFile(sheetsFile);
  const [request] = sheetRestoreRequests(JSON.parse(sheetsBytes));
  const grid = new Map([["1:1", { userEnteredValue: { numberValue: -1 } }], ["1:4", { note: "stale" }]]);
  const { start, rows } = request.updateCells;
  for (const [r, row] of rows.entries()) {
    row.values.forEach((cell, c) => grid.set((start.rowIndex + r) + ":" + (start.columnIndex + c), cell));
  }
  assert.deepEqual([...grid.keys()].sort(), ["1:1", "1:2", "1:3", "1:4"]);
  assert.deepEqual(grid.get("1:1"), { userEnteredValue: { formulaValue: "=SUM(2,3)" } });
  assert.equal(grid.get("1:2").dataValidation.condition.type, "BOOLEAN");
  assert.equal(grid.get("1:3").userEnteredFormat.textFormat.fontFamily, "Lexend");
  assert.deepEqual(grid.get("1:4"), {});

  const liveFixture = join(root, "fixture-state");
  const backup = join(root, "fixture-backup");
  const isolated = join(root, "fixture-restored");
  await mkdir(liveFixture);
  const [expected] = await fixtureWorker(liveFixture, ["fixture"]);
  await cp(liveFixture, backup, { recursive: true });
  const inventory = await files(backup);
  assert.ok(inventory.some(([path]) => basename(path).includes(".sqlite")));
  const [changed] = await fixtureWorker(liveFixture, ["change"]);
  assert.equal(changed.attempt, undefined);
  await cp(backup, isolated, { recursive: true });
  assert.deepEqual(await files(isolated), inventory);
  const [actual] = await fixtureWorker(isolated, ["check"]);
  assert.deepEqual(actual, expected);
  assert.equal(actual.attempt.state, "received");
  assert.equal(actual.draft.status, "needs_new_approval");
  console.log(JSON.stringify({ data: "synthetic-only", sheets: "typed batchUpdate simulated",
    sheetsSha256: sha256(sheetsBytes), durableObject: "SQLite cold restore verified in Miniflare", filesVerified: inventory.length }));
} finally {
  await rm(root, { recursive: true, force: true });
}
