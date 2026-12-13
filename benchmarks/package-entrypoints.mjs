import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import console from "node:console";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const supplied = process.argv[2];
const destination = supplied
  ? resolve(supplied)
  : mkdtempSync(join(tmpdir(), "ai-shield-pack-"));
function targets(value) {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(targets);
  if (value && typeof value === "object")
    return Object.values(value).flatMap(targets);
  return [];
}
try {
  const workspaces = JSON.parse(
    readFileSync(join(root, "package.json"), "utf8"),
  ).workspaces;
  if (!supplied) {
    execFileSync(
      "npm",
      ["pack", "--workspaces", "--pack-destination", destination, "--silent"],
      {
        cwd: root,
      },
    );
  }
  assert.equal(
    readdirSync(destination).filter((name) => name.endsWith(".tgz")).length,
    workspaces.length,
    "Expected one archive per workspace",
  );
  const license = readFileSync(join(root, "LICENSE"), "utf8");
  const checks = workspaces.map((workspace) => {
    const manifest = JSON.parse(
      readFileSync(join(root, workspace, "package.json"), "utf8"),
    );
    const archive = join(
      destination,
      `${manifest.name}-${manifest.version}.tgz`,
    );
    const entry = (path) =>
      execFileSync("tar", ["-xOf", archive, `package/${path}`], {
        encoding: "utf8",
      });
    const packed = JSON.parse(entry("package.json"));
    assert.equal(packed.name, manifest.name);
    assert.equal(packed.version, manifest.version);
    assert.deepEqual(packed.exports, manifest.exports);
    assert.equal(packed.main, manifest.main);
    assert.equal(packed.types, manifest.types);
    assert.equal(entry("LICENSE"), license);
    if (manifest.name === "ai-shield-core") {
      assert.equal(
        entry("LICENSE-UNICODE.txt"),
        readFileSync(join(root, workspace, "LICENSE-UNICODE.txt"), "utf8"),
      );
    }
    const files = new Set(
      execFileSync("tar", ["-tf", archive], { encoding: "utf8" })
        .trimEnd()
        .split("\n"),
    );
    const entrypoints = [
      ...new Set(
        [
          ...targets(manifest.exports),
          ...targets(manifest.main),
          ...targets(manifest.types),
        ].map((path) => path.replace(/^\.\//, "")),
      ),
    ];
    for (const entrypoint of entrypoints)
      assert.ok(
        files.has(`package/${entrypoint}`),
        `${manifest.name} omits ${entrypoint}`,
      );
    return { package: manifest.name, entrypoints, status: "PASS" };
  });
  console.log(JSON.stringify(checks, null, 2));
} finally {
  if (!supplied) rmSync(destination, { recursive: true, force: true });
}
