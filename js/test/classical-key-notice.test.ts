// Spec 1.2: a classical-only agent key (Ed25519, made before SDK 0.6.0) is never rotated by itself.
// When the SDK or the CLI loads one, it says so in one line, once per process, and how to make it
// hybrid; a quiet recorder says nothing, and the notice never stops recording.
import * as fs from "node:fs";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { main } from "../src/cli.js";
import { SigningKey } from "../src/crypto.js";
import { canonicalize } from "../src/jcs.js";
import { now } from "../src/records.js";
import { Recorder, resetClassicalKeyNotice } from "../src/runtime.js";
import { keyFile } from "../src/state.js";
import { useProject } from "./helpers.js";

const ctx = useProject();
const AGENT = "claims-bot";
let err: string[] = [];
const error = console.error;
const made: Recorder[] = [];

beforeEach(() => {
  resetClassicalKeyNotice(); // each test is a new process as far as the line goes
  err = [];
  console.error = (s: string) => err.push(String(s));
});
afterEach(() => {
  console.error = error;
  for (const r of made.splice(0)) r.close();
  delete process.env.SIGNAFAIDE_AGENT_KEY_LIVE_CLAIMS_BOT;
});

const recorder = (opts: { quiet?: boolean } = {}) => {
  const r = new Recorder({ flushIntervalMs: 3_600_000, ...opts });
  made.push(r);
  return r;
};
const lines = () => err.filter((x) => x.includes("is classical"));

/** An agent key file as an SDK before 0.6.0 wrote it: Ed25519 only. */
function classicalKeyFile(agent = AGENT): SigningKey {
  const key = SigningKey.generate(undefined, false);
  const p = path.join(ctx.root, ".signafaide", "agents", `${agent}.key`);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, canonicalize(keyFile(agent, key, now())) + "\n");
  return key;
}

describe("the classical-key notice (spec 1.2)", () => {
  it("is one line, once per process", () => {
    const key = classicalKeyFile();
    classicalKeyFile("other-bot");
    const rec = recorder();
    expect(rec.state.loadKey(AGENT, false)!.keyId).toBe(key.keyId);
    rec.state.loadKey(AGENT, false);
    rec.state.loadKey("other-bot", false);
    recorder().state.loadKey(AGENT, false); // another recorder, same process
    expect(lines()).toEqual([
      `signafaide: agent ${AGENT}'s key ${key.keyId} is classical (Ed25519 only); run \`signafaide keys rotate --agent ${AGENT} --env test\` to make it hybrid (Ed25519 + ML-DSA-65)`,
    ]);
  });

  it("is said when recording with the key, which still records and is never rotated by itself", () => {
    const key = classicalKeyFile();
    const rec = recorder();
    rec.write("note", "first", { a: 1 }, { agent: AGENT });
    rec.write("note", "second", { a: 2 }, { agent: AGENT });
    expect(lines()).toHaveLength(1);
    expect(rec.state.loadKey(AGENT, false)!.keyId).toBe(key.keyId);
  });

  it("is not said by a quiet recorder, nor for a hybrid key", () => {
    classicalKeyFile();
    recorder({ quiet: true }).state.loadKey(AGENT, false);
    recorder().state.loadKey("new-bot"); // made now: hybrid
    expect(lines()).toEqual([]);
  });

  it("names the variable of a key from a secret store", () => {
    const key = SigningKey.generate(undefined, false);
    process.env.SIGNAFAIDE_AGENT_KEY_LIVE_CLAIMS_BOT = JSON.stringify(keyFile(AGENT, key, now()));
    recorder().state.loadKey(AGENT, false, "live");
    const [line] = lines();
    expect(lines()).toHaveLength(1);
    expect(line).toContain("(SIGNAFAIDE_AGENT_KEY_LIVE_CLAIMS_BOT) is classical");
    expect(line).toContain("`signafaide keys rotate --agent claims-bot --env live` where its key file is");
  });

  it("is said by the CLI, and not while rotating", async () => {
    classicalKeyFile();
    const log = console.log;
    console.log = () => {};
    try {
      expect(await main(["keys", "export", "-o", path.join(ctx.root, "agent-keys.json")])).toBe(0);
      expect(lines()).toHaveLength(1);
      resetClassicalKeyNotice();
      err = [];
      expect(await main(["keys", "rotate", "--agent", AGENT])).toBe(0);
      expect(lines()).toEqual([]);
    } finally {
      console.log = log;
    }
    expect(recorder().state.loadKey(AGENT, false)!.hybrid).toBe(true); // the new key
  });

  it("never fails", () => {
    classicalKeyFile();
    console.error = () => {
      throw new Error("stderr is gone");
    };
    expect(recorder().state.loadKey(AGENT, false)).not.toBeNull();
  });
});
