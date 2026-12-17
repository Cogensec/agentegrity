import assert from "node:assert/strict";
import test from "node:test";
import { checkTrust } from "./check_npm_oidc.mjs";

const env = {
  ACTIONS_ID_TOKEN_REQUEST_URL: "https://issuer.example.invalid/request?api-version=2",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "synthetic-request",
};

test("seven distinct package exchanges, no package writes or redirects", async () => {
  const names = [];
  let count = 0;
  await checkTrust(env, async (url, opts) => {
    assert.equal(opts.redirect, "error");
    if (url instanceof URL) {
      assert.equal(url.searchParams.get("audience"), "npm:registry.npmjs.org");
      assert.equal(url.searchParams.get("api-version"), "2");
      assert.equal(opts.headers.authorization, "Bearer synthetic-request");
      count++;
      return Response.json({ value: "synthetic-id-" + count });
    }
    assert.equal(opts.headers.authorization, "Bearer synthetic-id-" + count);
    assert.equal(opts.method, "POST");
    const prefix = "https://registry.npmjs.org/-/npm/v1/oidc/token/exchange/package/@agentegrity%2f";
    assert.ok(url.startsWith(prefix));
    names.push(url.slice(prefix.length));
    return Response.json({ token: "synthetic-exchange" }, { status: 201 });
  });
  assert.equal(count, 7);
  assert.deepEqual(names, ["claude-sdk", "client", "crewai", "google-adk", "langchain", "openai-agents", "vercel-ai"]);
});

test("no local token fallback, including missing Actions permissions", async () => {
  await assert.rejects(checkTrust({ NPM_TOKEN: "unused" }), /id-token: write/);
  await assert.rejects(checkTrust(env, async () => Response.json({})), /GitHub identity/);
});

test("one denied, malformed or unreachable exchange blocks the whole release without leaking data", async () => {
  for (const invalid of [
    () => Response.json({ token: "synthetic-private" }, { status: 403 }),
    () => Response.json({}),
    () => { throw new Error("synthetic-sensitive"); },
  ]) {
    await assert.rejects(checkTrust(env, async url => {
      if (url instanceof URL) return Response.json({ value: "synthetic-id" });
      if (url.endsWith("%2fgoogle-adk")) return invalid();
      return Response.json({ token: "synthetic-exchange" });
    }), e => e.message.includes("@agentegrity/google-adk") &&
      !/synthetic|@agentegrity\/client/.test(e.message));
  }
});
