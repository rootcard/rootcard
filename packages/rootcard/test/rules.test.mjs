// Rules that the shared vectors cannot express, checked on this package directly (the Rust side is in
// crates/rootcard/tests/flows.rs and crates/rootcard-host/tests/rules.rs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as rc from "../src/index.js";
import { register, newInstance, rotateRecovery, unlockVault, checkContents } from "../src/vault-index.js";
import { testRandom } from "../src/testing.js";

const vectors = (name) => JSON.parse(readFileSync(new URL(`../../../spec/vectors/${name}`, import.meta.url), "utf8"));
const enc = new TextEncoder();

/** A valid but non-canonical serialization: members in reverse order, whitespace, and `A` and `/` as escapes. */
function loose(v) {
  const str = (s) => '"' + [...s].map((c) => (c === "A" ? "\\u0041" : c === "/" ? "\\/" : JSON.stringify(c).slice(1, -1))).join("") + '"';
  if (Array.isArray(v)) return "[ " + v.map(loose).join(" , ") + " ]";
  if (typeof v === "object") return "{ " + Object.keys(v).reverse().map((k) => `${str(k)} : ${loose(v[k])}`).join(",\n  ") + " }";
  if (typeof v === "string") return str(v);
  return String(v);
}

test("[CJ-7] a log in another serialization verifies to the same state: hashes are over canonical bytes", async () => {
  const { input } = vectors("log.json").vectors.find((v) => v.name === "registered log");
  const text = "\n" + loose(input.events) + "\n";
  assert.notEqual(text, rc.canonicalString(input.events));
  const parsed = rc.parseJson(enc.encode(text));
  const expected = await rc.verifyLog(input.events, { realms: ["global"] });
  assert.deepEqual(await rc.verifyLog(parsed, { realms: ["global"] }), expected);
  for (let i = 0; i < parsed.length; i++) {
    assert.deepEqual(await rc.eventHash(parsed[i]), await rc.eventHash(input.events[i]));
  }
  assert.equal(rc.canonicalString(parsed), rc.canonicalString(input.events));
});

test("[VLT-9] the vault contents never hold the recovery key", async () => {
  const random = testRandom(enc.encode("rules-vlt9"), (m) => new Uint8Array(createHash("sha256").update(m).digest()));
  const password = "correct horse battery staple";
  const hostSeed = new Uint8Array(32).fill(0xa1);
  const rk = await rc.newRecoveryKey("global", "Astra", random);
  const home = { key: rc.formatKey("ed25519", await rc.ed25519Public(hostSeed)), url: "https://a.example" };
  const reg = await register(rk, "global", "Astra", password, "Laptop", home, 1_800_000_000, rc.KDF_MIN, random);
  const log = [reg.log[0], await rc.addReceipt(structuredClone(reg.log[1]), hostSeed)];
  const state = await rc.verifyLog(log, { realms: ["global"] });
  const keys = await rc.deriveRecoveryKeys(rk, "global", "Astra");
  const lock = (await rc.verifyVault(reg.vault, state)).slots[0].id;
  for (const secret of [{ lock, password }, { recovery: keys }]) {
    const { contents } = await unlockVault(reg.vault, state, secret);
    const text = rc.canonicalString({ seed: rc.base64urlEncode(contents.accountSeed), data: contents.data, known: contents.known ?? {} });
    for (const k of [rk, keys.signSeed, keys.boxSecret]) {
      assert.ok(!text.includes(rc.base64urlEncode(k)), "a recovery secret is in the contents");
      assert.ok(!text.includes(rc.hexEncode(k)), "a recovery secret is in the contents");
    }
    assert.ok(!text.includes(await rc.formatRecoveryKey(rk)), "the recovery key is in the contents");
  }
  // Contents with a member for it are refused ([VLT-7]).
  const contents = { v: 1, account_seed: rc.base64urlEncode(new Uint8Array(32).fill(1)), data: {} };
  checkContents(contents);
  assert.throws(() => checkContents({ ...contents, recovery_key: rc.base64urlEncode(rk) }), (e) => e.code === "bad_field");
});

test("[ID-4], [USR-4] the account id and the username stay the same through instances, rotation and retirement", async () => {
  const random = testRandom(enc.encode("rules-id4"), (m) => new Uint8Array(createHash("sha256").update(m).digest()));
  const t0 = 1_800_000_000;
  const options = { realms: ["global"], now: t0 + 10_000 };
  const seedA = new Uint8Array(32).fill(0xa1);
  const seedB = new Uint8Array(32).fill(0xb2);
  const homeOf = async (seed, url) => ({ key: rc.formatKey("ed25519", await rc.ed25519Public(seed)), url });
  const rk = await rc.newRecoveryKey("global", "Astra", random);
  const reg = await register(rk, "global", "Astra", "correct horse battery staple", "Laptop", await homeOf(seedA, "https://a.example"), t0, rc.KDF_MIN, random);
  const log1 = [reg.log[0], await rc.addReceipt(structuredClone(reg.log[1]), seedA)];
  const st1 = await rc.verifyLog(log1, options);
  const keys = await rc.deriveRecoveryKeys(rk, "global", "Astra");

  // A new instance on another host.
  const u1 = await unlockVault(reg.vault, st1, { recovery: keys });
  const ni = await newInstance(st1, keys, u1, {}, { restore: true }, await homeOf(seedB, "https://b.example"), t0 + 100, random);
  const log2 = [...log1, await rc.addReceipt(ni.event, seedB)];
  const st2 = await rc.verifyLog(log2, options);
  // A new recovery key.
  const u2 = await unlockVault(ni.vault, st2, { recovery: keys });
  const rk2 = await rc.newRecoveryKey("global", "Astra", random);
  const rot = await rotateRecovery(st2, log2, keys, rk2, ni.vault, u2, t0 + 200, random);
  const log3 = [...log2, rot.event];
  const st3 = await rc.verifyLog(log3, options);
  // Retirement with the new key.
  const keys2 = await rc.deriveRecoveryKeys(rk2, "global", "Astra");
  const log4 = [...log3, await rc.retireEvent(st3, keys2.signSeed, t0 + 300)];
  const st4 = await rc.verifyLog(log4, options);

  assert.notEqual(st2.version.hash, st1.version.hash);
  assert.ok(st4.retired);
  for (const [log, st] of [[log2, st2], [log3, st3], [log4, st4]]) {
    assert.equal(st.account, st1.account, "[ID-4] the account id changed");
    assert.equal(st.username, "Astra", "[USR-4] the username changed");
    assert.equal(st.realm, "global");
    assert.equal(await rc.accountId(log[0]), st1.account, "[ID-4] the id is the inception's");
  }
  // The handle follows from the id and the username, so it stays too ([HDL-1]).
  assert.equal(rc.handle(st4.username, st4.account), rc.handle("Astra", st1.account));
});

test("[LGN-2] the account key is imported non-extractable for signing", async () => {
  const random = testRandom(enc.encode("rules-lgn2"), (m) => new Uint8Array(createHash("sha256").update(m).digest()));
  const password = "correct horse battery staple";
  const hostSeed = new Uint8Array(32).fill(0xa1);
  const rk = await rc.newRecoveryKey("global", "Astra", random);
  const home = { key: rc.formatKey("ed25519", await rc.ed25519Public(hostSeed)), url: "https://a.example" };
  const reg = await register(rk, "global", "Astra", password, "Laptop", home, 1_800_000_000, rc.KDF_MIN, random);
  const log = [reg.log[0], await rc.addReceipt(structuredClone(reg.log[1]), hostSeed)];
  const state = await rc.verifyLog(log, { realms: ["global"] });
  const lock = (await rc.verifyVault(reg.vault, state)).slots[0].id;
  const { contents } = await unlockVault(reg.vault, state, { lock, password });
  const key = await rc.ed25519SigningKey(contents.accountSeed);
  assert.equal(key.extractable, false);
  assert.deepEqual(key.usages, ["sign"]);
  await assert.rejects(crypto.subtle.exportKey("pkcs8", key));
  await assert.rejects(crypto.subtle.exportKey("jwk", key));
  // It signs as the instance's account key.
  const m = enc.encode("rootcard/test");
  const sig = await rc.ed25519Sign(key, m);
  await rc.ed25519Verify(rc.parseKey(state.instance.account_key, "ed25519"), m, sig); // throws bad_signature otherwise
});
