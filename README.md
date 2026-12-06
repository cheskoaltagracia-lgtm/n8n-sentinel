# n8n-sentinel

**Follows untrusted input through your n8n workflows** and tells you where a stranger's text can end up: a shell command, a SQL query, the host of an HTTP request, or an AI agent that can send, write or delete things.

Zero dependencies. Runs offline on exported JSON, in CI (SARIF for GitHub code scanning), or against a live instance.

[Léeme en español](README.es.md)

```bash
npx n8n-sentinel workflows/
```

```
Support bot (deliberately vulnerable demo)  [active]  examples/vulnerable-bot.json
  CRITICAL command-injection  "Render invoice"  :109
           Outside text reaches a shell command. The command is built with data that comes from "Order webhook".
           Path: Order webhook → Normalize → Render invoice
           Fix: Never build commands from input. Use a fixed command and only pass values that match an allowlist.

  HIGH     ai-agent-untrusted-tools  "AI Agent"  :27
           AI agent steered by outsiders can take actions. Takes its input from "When chat message received"
           and can use: "Send email" (gmailTool: send), "Look up order" (postgresTool: executeQuery).
           Path: When chat message received → AI Agent
           Fix: Let code decide sensitive actions: fixed parameters instead of $fromAI, an IF or a human
           approval before sending, paying or deleting, and only the tools this conversation needs.
```

Try it on the bundled demo: `npx n8n-sentinel node_modules/n8n-sentinel/examples/vulnerable-bot.json` (or clone the repo and run `node bin/n8n-sentinel.js examples/`).

## Why another checker?

Linters that look at one node at a time can tell you that a webhook has no authentication or that a Code node calls `eval`. They cannot tell you whether the **public** webhook's text actually **reaches** that `eval`, or whether the WhatsApp message a customer sends ends up inside a SQL query four nodes later.

n8n-sentinel builds the workflow graph and walks it from every entry point that receives outsider content, so each finding comes with the **path** that makes it exploitable, and nodes that only run on a schedule are not reported.

It also knows a few things that cut noise in real workflows:

- A webhook with no authentication that **verifies the provider's signature** in the next nodes (Meta `x-hub-signature-256`, `Stripe-Signature`, an HMAC check, a header token compared in an IF) is not reported as open.
- A **Config node** (a Set node with fixed values, or a Code node that returns `cfg: CFG` from a `const CFG = {...}`) does not taint the fields it holds as constants.
- **Public keys** (Supabase `sb_publishable_` and anon JWTs, Stripe `pk_`) are not reported as leaked secrets.
- Taint follows **Execute Workflow** calls into the sub-workflows you scan together.
- AI tool parameters filled with **`$fromAI()`** are treated as attacker-controlled when the agent's input is.

## What it reports

| rule | severity | what it catches |
|---|---|---|
| `command-injection` | critical | outside text inside an Execute Command or SSH command |
| `hardcoded-secret` | critical | API keys, tokens and private keys with a known shape (OpenAI, Anthropic, OpenRouter, Stripe live, GitHub, Slack, AWS, Google, Meta, Supabase secret and service_role, Telegram...) in parameters, `staticData` or pinned data |
| `sql-injection` | high | `{{ }}` with outside data inside a raw SQL query (Postgres, MySQL, MSSQL, Oracle, Snowflake...) |
| `ssrf` | high / medium | the caller decides the **host** of an HTTP Request (high when anyone can call the entry) |
| `code-eval` | high | `eval`, `new Function`, `child_process`, `exec` in a Code node reachable from outside |
| `ai-agent-untrusted-tools` | high | an AI agent fed by outsiders that has tools able to send, write, delete, run code or call workflows |
| `unauthenticated-entry` | high / low | a webhook or MCP Server Trigger with no authentication and no check of who calls (low when only a long random URL protects it; that URL is never printed) |
| `secret-in-parameter` | high | a literal value in a field named like `Authorization`, `apikey`, `token`, `password`... |
| `ai-agent-untrusted-data` | medium | the same agent, with tools that can only read (it can still be asked to reveal what they return) |
| `tls-verification-off` | medium | "Ignore SSL Issues" turned on |
| `pinned-data` | low | pinned data that will travel with every export |

`npx n8n-sentinel --rules` prints the list. Secrets are never printed whole: only their type and first 4 characters.

### What counts as outside content

Webhooks, public Form and Chat triggers, MCP Server Triggers, email (IMAP) and every app trigger (WhatsApp, Telegram, Slack, Gmail, GitHub...) start a path. Schedule, manual, error, n8n and sub-workflow triggers do not, unless a scanned workflow calls that sub-workflow from a tainted path.

## Usage

```
n8n-sentinel <file.json|folder> [...]     exported workflows (single, array or API page)
n8n-sentinel -                            read one export from stdin
n8n-sentinel --url https://n8n.example    read every workflow from a live instance

  --format text|json|sarif   output format (default: text)
  --lang en|es               language of the text report (default: from your system)
  --fail-on <severity>       exit 1 at or above: critical | high | medium | low | none (default: high)
  --min-severity <severity>  hide findings below this severity (default: low)
  --ignore <ids>             comma-separated rule ids to skip
  --verbose                  explain why each finding matters
  --rules                    list the rules and exit
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage or input error.

Get the JSON from the editor (`⋯` → Download), from `n8n export:workflow --all --output=workflows.json`, or let the tool read the API.

### Live instance

```bash
N8N_API_KEY=... npx n8n-sentinel --url https://n8n.example.com
```

The key is read from the environment only (never from arguments, which end up in shell history), is only sent over HTTPS (plain HTTP is allowed for `localhost`), and redirects are refused so it cannot be forwarded to another host. A read-only API key is enough.

### Silencing a finding

Write in the node's **Notes**, with your reason:

- `sentinel-ignore: command-injection` skips that rule on that node (`sentinel-ignore` alone skips all rules on it).
- `sentinel-trusted` marks a node whose output is constants only, so data read from it is not treated as outside data.

## In CI with GitHub code scanning

```yaml
# .github/workflows/n8n-sentinel.yml
name: n8n-sentinel
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx --yes n8n-sentinel@0.1 workflows/ --format sarif > n8n-sentinel.sarif || true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: n8n-sentinel.sarif
      - run: npx --yes n8n-sentinel@0.1 workflows/ --fail-on high
```

Findings show up in the Security tab and as annotations on the pull request, pointing at the line of the node.

## From code

```js
const { scanWorkflows } = require('n8n-sentinel');
const findings = scanWorkflows(require('./workflow.json'));
```

## Limits, honestly

- The analysis follows **nodes**, not individual fields. If a node receives outside data, everything it outputs is treated as outside data, except the constant fields described above. When a finding is a false alarm, the path tells you why it was raised; use `sentinel-trusted` or `sentinel-ignore` with a reason.
- An HTTP response or a database row is treated like the data that flowed in. Second-order cases (text a customer stored yesterday) are reported only when they share a path with an entry point.
- Verification detection is a heuristic. A check it does not recognise can be documented with `sentinel-ignore: unauthenticated-entry`.
- It reads workflows; it does not check your instance settings, credentials or community nodes. n8n's own `n8n audit` command covers part of that.

## Development

```bash
npm test
```

No dependencies. Tests generate their fake secrets at run time, so no secret-shaped string lives in this repository and secret scanners stay quiet.

Issues and pull requests are welcome, especially real-world workflows (with secrets removed) where the tool gets it wrong.

## License

MIT
