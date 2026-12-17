#!/usr/bin/env bash
# Run from the repository root. Keep both resolved graphs for release review.
set -euo pipefail
mkdir -p security-evidence
versions=(6.0.311 7.0.147)
node - "${versions[@]}" <<'NODE'
const {peerDependencies} = require("./clients/typescript/packages/vercel-ai/package.json");
const versions = process.argv.slice(2);
if (peerDependencies.ai !== versions.map(v => "^" + v).join(" || ")) {
  throw Error("Audit matrix differs from declared AI SDK peer range");
}
NODE
for version in "${versions[@]}"; do
  major="${version%%.*}"
  evidence="$PWD/security-evidence/ai-sdk-v$major"
  mkdir -p "$evidence"
  (
    cd "$evidence"
    printf '{"name":"agentegrity-audit","private":true,"version":"0.0.0","dependencies":{"ai":"%s"}}\n' "$version" > package.json
    npm install --ignore-scripts --package-lock-only --no-audit --omit=dev
    node -e 'if (require("./package-lock.json").packages["node_modules/ai"]?.version !== process.argv[1]) throw Error("AI SDK resolution mismatch")' "$version"
    # A findings exit is expected for a vulnerable graph. The release verifier
    # parses both reports and rejects scanner errors or missing evidence.
    npm audit --omit=dev --json > audit.json || test "$?" -eq 1
    node -e '
      const report = require("./audit.json");
      if (report.error || report.auditReportVersion !== 2 ||
          !(report.metadata?.dependencies?.prod > 1) ||
          !Number.isInteger(report.metadata?.vulnerabilities?.total)) {
        throw Error("incomplete npm audit report");
      }'
  )
done
