# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks
- **CI and local verification.** Run these commands from the repo root in a virtual environment. CI runs them on Python 3.9, 3.10, 3.11, and 3.12. The repo does not configure a separate lint or type-check command.

  ```sh
  python -m pip install -e '.[dev]' build
  ./scripts/fetch_rules.sh
  SENTINEL_TEST_WITH_SEMGREP=1 python -m pytest -q
  python -m build
  ```

  For fast iteration, `python -m pytest -q` skips the real Semgrep tests. Don't use it as a substitute for the CI run. The fetch script replaces the local `semgrep_rules/` directory.
- **Python packaging.** Keep Python 3.9 compatibility and build both the Hatchling sdist and wheel. Check that the wheel includes both package-trust JSON datasets under `spidercob_sentinel/data/`. Keep `sentinel` usable without the optional `scanner`, `github-app`, `openai`, or `anthropic` extras; `sentinel-github-app` requires the `github-app` extra.
- **Semgrep and reachability.** Keep rules scoped to the file's language, the subprocess bounded by a timeout, and temporary files cleaned up. Missing rules or binary should skip only static analysis. Check same-line deduplication and verify that decorated Python entry points aren't demoted merely because they have no in-file caller. `Unreachable` is an in-file heuristic, not a cross-file guarantee.
- **DLP and scan routing.** Use synthetic fixtures to check that DLP character offsets map to one-based lines and values stay masked in findings and output. Keep manifest routing and directory scan exclusions and limits intact.
- **OSV and package trust.** In `deps.py`, keep advisory deduplication per package and CVE (or advisory ID when no CVE is available), and check that recommended versions come from OSV scan results. In `trust.py`, test PyPI and npm aliases, version resolution, deterministic risk scoring, and missing or unsupported registry data; a failed lookup is not evidence that a package is safe. Mock registry and OSV calls in unit tests.
- **Triage and autofix.** Keep triage optional, with severity-ordered output when no provider is configured or a provider fails. LLM output is for explanations, never patches. Apply only rule-provided Semgrep fixes to the exact matched span (later offsets first when applying several fixes to one file) or known patched versions to `requirements.txt`-style entries. Check no-op cases and keep CLI `--autofix-diff` read-only.
- **GitHub App.** Verify the signature on the raw webhook body before processing it and keep unconfigured requests rejected. Test that only supported PR actions trigger scans, Check Runs complete even on scan errors, and file paths and line numbers in review output refer to the PR head. Autofix PRs must target the original PR's branch, not the default branch. Mock GitHub calls and review app permissions whenever API writes change.
