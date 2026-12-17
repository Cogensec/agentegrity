# npm trusted publishing

Configure GitHub Actions on each existing npm package under Settings → Trusted Publisher.
Use organization `Cogensec`, repository `agentegrity`, filename `release.yml` and
environment `npm`. Enable direct publishing. Separate dist-tag administration is
unnecessary. Keep account 2FA enabled. The packages are `@agentegrity/client`,
`@agentegrity/claude-sdk`, `@agentegrity/crewai`, `@agentegrity/google-adk`,
`@agentegrity/langchain`, `@agentegrity/openai-agents` and `@agentegrity/vercel-ai`.

Use [Actions → Release](https://github.com/Cogensec/agentegrity/actions/workflows/release.yml)
on main with `verify` to check all seven identity exchanges without uploading.
A push to main changing the release workflow or the OIDC checker also runs this check.
Approve the npm environment if prompted. Restrict environment approvals and eligible
branches/tags to trusted maintainers, main and release tags. A successful exchange
alone cannot prove the publisher has direct publish permission.

For a normal version tag, the release workflow checks trust, tests, dependencies
and version availability before uploading to TestPyPI, PyPI, npm client and npm adapters.
After successful migration, check remaining consumers before retiring old npm secrets.
Never put an OTP in GitHub secrets.

## One-time 0.14.0 recovery

1. Keep the existing tag. The original run uses the old token-based workflow.
2. Check that both Python registries have 0.14.0. Confirm the npm trust check,
   release approval, and availability of all seven 0.14.0 npm versions.
3. From Actions → Release → Run workflow, select main and `recover-npm-0.14.0`.
   This compares the TypeScript inputs and pyproject against the pinned tag,
   reruns build, test and audit jobs, and skips both Python registry uploads.
   npm provenance identifies the recovery workflow's main commit.
4. Check client publication before the adapter matrix. Verify version, latest tag
   and provenance on all seven packages. For a partial failure, investigate and
   rerun **only failed jobs** on that recovery run after correcting the cause.
   A fresh dispatch rejects already occupied versions.
