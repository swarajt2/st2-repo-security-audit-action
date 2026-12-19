# ST2 Repo & GitHub Actions Security Auditor

Zero-dependency, zero-signup GitHub Action that audits your checkout for the CI/CD and repo-hygiene issues that actually get repos compromised. Pure Node 20, no network calls, secrets are always redacted.

**Detects:** workflow script injection (`${{ github.event.* }}` in `run:`), risky `pull_request_target`, unpinned third-party actions, `permissions: write-all`, leaked API keys / private keys / committed `.env`, Dockerfile root user & `:latest`, risky `package.json` install hooks, missing `SECURITY.md` and lockfiles.

## Usage

```yaml
name: Security Audit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: swarajt2/st2-repo-security-audit-action@v1
        with:
          fail-on-severity: critical   # critical | high | medium | low | none
          max-files: 50
```

| Input | Default | Description |
|---|---|---|
| `fail-on-severity` | `critical` | Fail the job at/above this severity (`none` = never fail) |
| `max-files` | `50` | Max files scanned (workflows first) |

| Output | Description |
|---|---|
| `score` | 0-100 |
| `grade` | A-F |
| `critical-count` / `high-count` | Finding counts |
| `summary` | One-line summary |

## Sample output (Job Summary)

| Severity | Rule | File | Finding |
|---|---|---|---|
| CRITICAL | `GHA_PRT_CHECKOUT` | `.github/workflows/ci.yml` | `pull_request_target` checks out untrusted PR head |
| HIGH | `GHA_WRITE_ALL_PERMS` | `.github/workflows/ci.yml` | `permissions: write-all` |
| CRITICAL | `SECRET_AWS_ACCESS_KEY` | `config.js` | Potential AWS Access Key ID (AKIAAB***) |
| MEDIUM | `DOCKER_ROOT_USER` | `Dockerfile` | No non-root `USER` |

Findings also appear as inline `::error` / `::warning` annotations.

## More ST2 Developer Tools

| Tool | What it does | Link |
|---|---|---|
| PromptDock | Local-first vault for ChatGPT/Claude/Gemini chats & prompts | https://swarajt2.github.io/promptdock/ |
| TableSnap | Export any web table to Excel/CSV/Sheets/JSON | https://swarajt2.github.io/tablesnap/ |
| ExtShip | MV3 browser-extension starter kit | https://swarajt2.github.io/extship/ |
| GSTSnap | WooCommerce India GST & GSTR-1 exports | https://swarajt2.github.io/gstsnap/ |
| st2-mcp-server | MCP server for AI agents | https://github.com/swarajt2/st2-mcp-server |
| st2-dev-cli | Zero-dep developer & AI CLI/SDK | https://github.com/swarajt2/st2-dev-cli |
| 5 Apify Actors | Repo security auditor, SEO auditor, domain/SSL auditor, site → LLM Markdown, email enricher | https://apify.com/swarajt2 |

Studio hub: https://swarajt2.github.io/

MIT License.
