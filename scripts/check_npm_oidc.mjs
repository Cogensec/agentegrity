// Verify package-specific trust without publishing. npm whoami tests a static
// credential, and npm publish --dry-run can succeed without authentication.
import { readdirSync } from "node:fs";
import { pathToFileURL } from "node:url";

const packages = readdirSync(new URL("../clients/typescript/packages/", import.meta.url)).sort();
const registry = "https://registry.npmjs.org";

// Match npm CLI's OIDC exchange. Discard both tokens in memory. Do not log
// response bodies, request headers, exceptions or the Actions request URL.
export async function checkTrust(env, request = fetch) {
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    throw new Error("Missing GitHub Actions OIDC support (id-token: write)");
  }
  const url = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if (url.protocol !== "https:") throw new Error("Expected GitHub HTTPS issuer");
  url.searchParams.set("audience", "npm:registry.npmjs.org");
  if (packages.length !== 7 || packages.some(p => !/^[a-z0-9-]+$/.test(p))) {
    throw new Error("Unexpected npm workspace inventory");
  }

  const failed = [];
  for (const name of packages) {
    let stage = "GitHub identity";
    try {
      const identity = await request(url, {
        redirect: "error", signal: AbortSignal.timeout(15000),
        headers: { authorization: "Bearer " + env.ACTIONS_ID_TOKEN_REQUEST_TOKEN },
      });
      const jwt = identity.ok && (await identity.json()).value;
      if (typeof jwt !== "string" || !jwt) throw new Error();

      stage = "npm exchange";
      const result = await request(
        registry + "/-/npm/v1/oidc/token/exchange/package/@agentegrity%2f" + name,
        {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(15000),
          headers: { authorization: "Bearer " + jwt },
        },
      );
      stage += " HTTP " + result.status;
      const token = result.ok && (await result.json()).token;
      if (typeof token !== "string" || !token) throw new Error();
    } catch {
      failed.push("@agentegrity/" + name + " (" + stage + ")");
    }
  }
  if (failed.length) throw new Error("Trusted publishing check failed for " + failed.join(", "));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  await checkTrust(process.env);
  console.log("npm accepted all seven OIDC exchanges. Direct publish permission is checked at upload.");
}
