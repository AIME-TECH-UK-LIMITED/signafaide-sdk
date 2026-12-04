#!/usr/bin/env node
// Writes an empty project that depends on one packed tarball, with a package-lock.json that names
// it (and its sha512), so the release smoke tests install it with `npm ci` from that lock instead
// of an unpinned `npm install`:
//
//   node scripts/smoke-lock.mjs <package.tgz> <directory>
//   (cd <directory> && npm ci --ignore-scripts --offline --cache <an empty directory>)
//
// The package must have no dependencies (signafaide-verify has none; this refuses one that has):
// the lock then names every package the install puts in node_modules. With --offline and an empty
// cache, npm fails rather than fetch anything from the registry. The tarball is the one the same
// job just packed; npm does not re-hash a local file: tarball, so the integrity line records it.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const [tgz, dir] = process.argv.slice(2);
if (!tgz || !dir) {
  console.error("usage: node scripts/smoke-lock.mjs <package.tgz> <directory>");
  process.exit(2);
}
const bytes = fs.readFileSync(tgz);
const integrity = "sha512-" + createHash("sha512").update(bytes).digest("base64");
const manifest = JSON.parse(execFileSync("tar", ["-xzOf", tgz, "package/package.json"], { encoding: "utf8" }));
for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
  if (manifest[field] && Object.keys(manifest[field]).length) {
    console.error(`${manifest.name} has ${field}: this lock would not pin them`);
    process.exit(1);
  }
}
fs.mkdirSync(dir, { recursive: true });
const file = path.basename(tgz);
fs.copyFileSync(tgz, path.join(dir, file));
const spec = `file:${file}`;
const entry = { version: manifest.version, resolved: spec, integrity, license: manifest.license };
if (manifest.bin) entry.bin = manifest.bin;
if (manifest.engines) entry.engines = manifest.engines;
const root = { name: "smoke", version: "0.0.0", dependencies: { [manifest.name]: spec } };
fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ ...root, private: true }, null, 2) + "\n");
fs.writeFileSync(
  path.join(dir, "package-lock.json"),
  JSON.stringify(
    {
      name: "smoke",
      version: "0.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: { "": root, [`node_modules/${manifest.name}`]: entry },
    },
    null,
    2,
  ) + "\n",
);
console.log(`${dir}: ${manifest.name}@${manifest.version} pinned by ${integrity.slice(0, 22)}...`);
