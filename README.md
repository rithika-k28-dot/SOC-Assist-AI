# SOCAssist AI

AI-powered context correlation and investigation assistant for SOC teams. It retrieves authentication alerts from **Wazuh**, detects failed-login attacks, maps evidence to **MITRE ATT&CK**, enriches indicators with **threat intelligence**, retrieves playbooks with **RAG (ChromaDB)**, and uses a local **LLM (Ollama)** orchestrated by **LangGraph** to write an evidence-based investigation report. Analysts review the report, then escalate, request more information, or close the case. Every action is audited.

```
Wazuh / log upload / demo data
        │
        ▼
Alert Ingestion → Authentication Analysis → IOC Extraction → Threat Intel Enrichment → MITRE Mapping
   → RAG Retrieval → Context Correlation → LLM Analysis → Risk Scoring → Report Generation → Analyst Review.
        │                                                                              │
        ▼                                                                              ▼
 PostgreSQL (cases, alerts, auth events, reports, audit)              React SOC console (dashboard, workspace,
 ChromaDB (knowledge vectors) · Redis (cache)                            assistant, reports, knowledge, settings)
```

## Feature summary

| Area | What is implemented |
| --- | --- |
| SIEM | Wazuh server API (JWT) health check and agent count. Wazuh indexer (`wazuh-alerts-*`) alert sync with pagination and auth-group filtering. Manual upload of Wazuh JSON, NDJSON `alerts.json`, indexer search results, or raw `auth.log` lines. Status reads "connected" only after a live request succeeds. |
| Failed-login detection | Sliding-window engine grouping by source IP, account, system and time. Detects brute force, password spraying, invalid-user enumeration, and failures followed by success. Thresholds are configurable in Settings. Output is graded as *observed*, *suspected* or analyst-confirmed. The engine never claims a confirmed compromise. |
| MITRE ATT&CK | Official Enterprise STIX bundle from `mitre-attack/attack-stix-data`, loaded into PostgreSQL. Mappings use only dataset names, tactics and descriptions, and list their supporting evidence and confidence. |
| Threat intel | VirusTotal, AbuseIPDB, Shodan and AlienVault OTX with real API calls when keys are set. Results are cached in Redis. Private IPs are never sent out. Without keys, demo-mode results are labelled **SIMULATED** and other lookups show *not configured*. |
| RAG | Upload PDF, TXT or Markdown. Pipeline: text extraction, heading-aware chunking, Ollama `nomic-embed-text` embeddings, ChromaDB, semantic search with document, section, page and score references. Ships with playbooks, guides, a threat summary and ATT&CK techniques. |
| LLM | Ollama `llama3.1` with JSON-schema output, validated by Pydantic with one retry. Evidence citations are checked and uncited findings are flagged. Wording that overclaims a compromise is neutralised. A clearly labelled rule-based fallback runs when the LLM is unavailable. |
| Risk | Deterministic, explainable 0–100 score built from listed factors. The LLM cannot change it. |
| Cases | Create, assign, edit, filter and search cases. Notes, status workflow, tiered escalation, request-info with optional re-investigation (the "more information needed" loop), closure with disposition, reopen, investigation history, and per-case audit log. |
| Reports | Versioned reports with analyst review (approve or request changes). PDF export uses ReportLab and DOCX uses python-docx. |
| Security | JWT auth with bcrypt passwords and role-based permissions. Secrets are Fernet-encrypted at rest and never returned to the browser. A global audit log is kept. |

## Prerequisites

| Tool | Version used | Notes |
| --- | --- | --- |
| Docker Desktop | 29.x | Runs PostgreSQL 16 and Redis 7, and optionally the whole app. |
| Python | 3.11 | Backend. ChromaDB wheels are not yet available for 3.14. |
| Node.js | 22 LTS or newer | Frontend. |
| Ollama | 0.4+ | Local LLM and embeddings. |

```powershell
# Windows (winget). Use your package manager on macOS/Linux.
winget install -e --id Docker.DockerDesktop
winget install -e --id Python.Python.3.11
winget install -e --id OpenJS.NodeJS.LTS
winget install -e --id Ollama.Ollama

ollama pull llama3.1
ollama pull nomic-embed-text
```

## Live operations

SOCAssist runs in live mode by default. Simulated data is hidden and simulated threat intel is off. To evaluate with sample data, set `DEMO_MODE=true`.

```
Wazuh indexer ── polling (15 s) ──┐
Wazuh manager ── push webhook ────┼─▶ ingestion ─▶ detection ─▶ auto-triage ─▶ LangGraph investigation
Servers, firewalls ── syslog 5514 ┘        │                                        │
                                           └──── real-time stream (SSE) to analysts ┘
```

| Capability | How it works |
| --- | --- |
| Continuous Wazuh sync | A background worker polls the indexer from a saved checkpoint, so nothing is missed across restarts. Failures show on screen and recovery is automatic. |
| Real-time push | Wazuh's integrator posts alerts to `/api/ingest/wazuh`, authenticated with an ingest key. See [integrations/wazuh](integrations/wazuh/README.md). |
| Syslog receiver | UDP and TCP port 5514 accept RFC 3164 and RFC 5424 from any device. Lines repeating one SSH attempt are counted once. |
| Auto-triage | Each suspicious source IP gets one case, and the investigation runs automatically. A worsening attack re-investigates at once. Closed cases stay closed unless newer activity appears. An hourly cap protects the GPU. |
| Live console | **Live Operations** shows source health, incoming alerts, the pipeline and the event stream. Every page refreshes by itself when events arrive. |
| Notifications | High-risk results go to a Slack, Mattermost, Discord or JSON webhook. |
| Metrics | The dashboard shows mean time to triage, mean time to close, case backlog and auto-triaged cases. |

Automation never closes a case or confirms a compromise. Every automatic case stops at **Pending review** for an analyst.

### Threat intelligence and login context

Each investigation checks the attacking IP against every enabled source. Only public IPs are ever sent. Private and lab addresses stay on your network.

| Source | What it answers | Key |
| --- | --- | --- |
| Tor exit list (Tor Project) | Is the attacker hiding behind Tor? | None |
| Spamhaus DROP | Is the IP in a network run by or hijacked for cybercrime? | None |
| blocklist.de SSH | Was this IP caught attacking SSH logins in the last 48 hours? | None |
| CINS Army | Does the IP have a poor reputation across many sensors? | None |
| Emerging Threats | Is it a known compromised host? | None |
| Feodo Tracker (abuse.ch) | Is it a botnet command-and-control server? | None |
| IPinfo | Where is the IP, and who owns the network? | Optional free token for higher limits |
| GreyNoise Community | Is this random internet scanning or targeted at you? | Free key |
| AbuseIPDB | How often has it been reported for abuse? | Free key |
| VirusTotal | How many security vendors flag it? | Free key |
| Shodan, AlienVault OTX | What does the IP run, and is it in threat reports? | Free key |

Add keys in **Settings → Threat intelligence**. Results are cached for 6 hours to stay within free limits.

The **Login Context Analysis** stage compares each successful login with the account's previous 30 days of real logins:

- **Impossible travel:** two logins more than 500 km apart, faster than 900 km/h.
- **Unfamiliar source:** a successful login from an IP the account hasn't used before.

**How scoring works:**

| Signal | Risk points | MITRE technique |
| --- | --- | --- |
| Impossible travel | +20 | T1078 |
| Tor exit node | +8 | T1090.003 |
| Unfamiliar successful source | +6 | none |
| Malicious reputation from any listed source (counted once) | +12 | none |
| Suspicious reputation from the same sources | +6 | none |

Real cases are only ever compared with real data, never with demo data.

Not covered yet: MFA results and device or user-agent checks. Those need identity-provider logs, such as Microsoft Entra ID or Okta.

### Connect your SIEM

1. Run `.\SOCAssist.ps1 wazuh` to deploy the official Wazuh 4.9 manager and indexer in Docker and connect SOCAssist. It needs about 4 GB of RAM and binds to localhost. To use an existing Wazuh instead, follow [integrations/wazuh](integrations/wazuh/README.md).
2. Install the Wazuh agent on machines you want to monitor. On this laptop, that collects real Windows logon events.
3. Open **Live Operations**. Wazuh polling turns green after the first successful poll.

### Try it with real logs

`.\SOCAssist.ps1 lab` starts a real OpenSSH server on `localhost:2222` that forwards its real auth logs. Type a wrong password a few times and watch **Live Operations**:

```powershell
ssh deploy@localhost -p 2222
```

To verify the full path automatically, run `.venv/Scripts/python scripts/live_check.py` from `backend` after `pip install -r requirements-dev.txt`. It performs real failed and successful logins and checks the stream, the case and the report.

## Quick start on a Windows laptop (one click)

Double-click **`Start SOCAssist.bat`**, or the **SOCAssist AI** desktop shortcut created by `.\SOCAssist.ps1 shortcut`. The launcher does the following:

1. Creates `.env` with a random secret and picks AI models that fit your GPU.
2. Starts Docker Desktop and Ollama if they are not running.
3. Downloads any missing models (one-time).
4. Starts the containers, waits until they are healthy, and opens http://localhost:8080.

| Command | What it does |
| --- | --- |
| `.\SOCAssist.ps1 start` | Start everything and open the browser (`-NoBrowser` to skip). |
| `.\SOCAssist.ps1 stop` / `Stop SOCAssist.bat` | Stop the containers. Data is kept. |
| `.\SOCAssist.ps1 status` | Show container, model and health status. |
| `.\SOCAssist.ps1 logs` | Follow backend logs. |
| `.\SOCAssist.ps1 reset` | Delete all data, after asking you to type DELETE. |

### Laptop profile

The defaults were benchmarked on the target laptop: i5-14450HX, 24 GB RAM, RTX 3050 6 GB. Each model analysed the same real case three times with `backend/scripts/benchmark_models.py`.

| Model | Time per analysis | GPU placement | Findings with fully valid evidence citations |
| --- | --- | --- | --- |
| **qwen2.5:3b** (default) | 22–41 s | 100% GPU | 16 of 17 |
| llama3.2:3b | 16–20 s | 100% GPU | 10 of 16 (often invents evidence IDs) |
| llama3.1 8B (fallback) | 41–49 s | 25% CPU / 75% GPU | 9 of 9 |

- **Primary model `qwen2.5:3b`.** It fits entirely in 6 GB of VRAM together with the embedding model, using about 2.5 GB in total.
- **Fallback model `llama3.1`.** It is used automatically when the small model's output fails validation or the evidence-citation check. The rule-based fallback is the last resort.
- **Citation quality gate.** Most findings must cite real evidence IDs, and none may cite invented ones. Otherwise the model is asked to correct its output, and then the fallback model is tried.
- **Context and memory.** The context window is 4096 tokens, and models are released from GPU memory after 10 idle minutes (`OLLAMA_KEEP_ALIVE`).
- **Container limits.** Memory is capped at about 2.8 GB for all four containers; actual use is about 250 MB. Ports are bound to `127.0.0.1` only, so nothing is exposed on public Wi-Fi.

The launcher chooses models by GPU memory:

| GPU memory | Primary model | Fallback model |
| --- | --- | --- |
| 10 GB or more | `llama3.1` | none |
| 4–10 GB | `qwen2.5:3b` | `llama3.1` (when RAM is 16 GB or more) |
| No NVIDIA GPU | `qwen2.5:3b` on CPU | none |

You can change the models at any time in **Settings → Ollama / LLM**.

## Option A: run locally (recommended for development)

```bash
# 1. configuration
cp .env.example .env
# edit .env and set SECRET_KEY (python -c "import secrets; print(secrets.token_urlsafe(48))")

# 2. databases
docker compose up -d postgres redis

# 3. backend
cd backend
python -m venv .venv
.venv/Scripts/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1   macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --timeout-keep-alive 30
```

On first start the backend creates the schema and seeds the demo users. It also loads MITRE ATT&CK, downloading the official STIX bundle if `data/mitre/enterprise-attack.json` is missing, and indexes `knowledge_base/` into ChromaDB. Watch for `Knowledge base: {...}` in the log. The API docs are at http://127.0.0.1:8000/docs.

```bash
# 4. frontend (new terminal)
cd frontend
npm install
npm run dev                       # http://localhost:5173 (proxies /api to :8000)
```

## Option B: run everything in Docker

```bash
cp .env.example .env              # set SECRET_KEY
docker compose --profile app up -d --build
# UI:  http://localhost:8080      API: http://localhost:8000/docs
```

The backend container reaches Ollama on the host via `host.docker.internal:11434`. Ollama must listen on an interface Docker can reach. On Windows and macOS, Docker Desktop handles this. On Linux, set `OLLAMA_HOST=0.0.0.0` for the Ollama service.

## Demo credentials

| Role | Email | Password |
| --- | --- | --- |
| SOC Analyst (Tier 1) | `tier1@socassist.local` | `Analyst@12345` |
| SOC Analyst (Tier 2) | `tier2@socassist.local` | `Analyst@12345` |
| SOC Manager | `manager@socassist.local` | `Manager@12345` |
| Security Engineer | `engineer@socassist.local` | `Engineer@12345` |
| Administrator | `admin@socassist.local` | `Admin@12345` |

Only administrators and security engineers can change settings. Only administrators manage users. Change these passwords, or set `SEED_DEMO_DATA=false`, before any shared deployment.

## Walkthrough of the complete scenario

1. Set `DEMO_MODE=true` for this sample walkthrough. Sign in as Tier 1, and on **SIEM Alerts** click **Load demo data**.
2. Search `followed by a success` and open the rule 40112 alert. Review the summary, the extracted auth event and the raw JSON.
3. Click **Start investigation**. A case is created, related alerts from the same source are linked, and the LangGraph pipeline runs. Progress for all 11 stages appears live in the workspace.
4. Review the workspace tabs:
   - **Overview** shows the risk score with factors, AI findings with evidence IDs, and recommended steps.
   - **Authentication** shows the timeline, detections and grouping by IP, account and system.
   - **MITRE ATT&CK**, **Threat intel** and **Knowledge** show the mappings, enrichment and retrieved KB references.
   - **Evidence** shows the evidence graph, the correlated evidence and related past cases.
5. Ask questions in **AI Assistant**. Answers cite `E#` evidence and `KB#` knowledge.
6. Open the report and download it as PDF or DOCX. Approve it or request changes.
7. **Escalate**, **Request info** (optionally re-running the investigation), or **Close** with a disposition. Everything is recorded in **Notes & history** and the **Audit Log**.

### Demo data

`sample_data/demo_wazuh_alerts.json` contains 93 simulated Wazuh-format alerts covering four scenarios:

- **Normal user error.** Two typos then success, plus a Windows 4625 burst below threshold.
- **SSH brute force.** 42 failures against `root` from `203.0.113.45`.
- **Password spraying.** 15 accounts targeted from `198.51.100.77`, with some invalid users.
- **Brute force followed by success.** 12 failures then an accepted login for `deploy` from `192.0.2.150`, followed by sudo and an `authorized_keys` change.

All attacker IPs use RFC 5737 documentation ranges, so no real host is implicated. Every simulated alert and simulated intel result is labelled in the UI, the reports and the API. Regenerate the data with `python sample_data/generate_demo_data.py`. `sample_data/sample_auth.log` is a raw syslog file for testing **Upload logs**.

## Connecting a real Wazuh

In **Settings → Wazuh** (admin or engineer):

- **Server API URL** `https://<manager>:55000` with an API user that has read access.
- **Indexer URL** `https://<indexer>:9200` with a user that can read `wazuh-alerts-*`.
- **Verify TLS** should be enabled when using a trusted CA.

Click **Test connection**. Status changes to *connected* only when the indexer responds. Then use **Sync from Wazuh** on the SIEM Alerts page.

## Testing

```bash
# backend unit + API workflow tests (SQLite, no external services needed)
cd backend && .venv/Scripts/python -m pytest -q

# demo-data workflow check (needs DEMO_MODE=true); use scripts/live_check.py for live mode
cd backend && .venv/Scripts/python scripts/e2e_check.py

# frontend unit tests, type check and production build
cd frontend && npm test && npm run typecheck && npm run build

# browser smoke test of every page (requires the stack running)
cd tools/ui-check && npm install && BROWSER_CHANNEL=msedge node ui-check.mjs http://localhost:8080
```

## Project structure

```
backend/app
  api/           FastAPI routers (auth, alerts/SIEM, cases/chat, reports, knowledge, system/settings)
  core/          config, database, security (JWT, bcrypt, Fernet), Redis cache
  models/        SQLAlchemy models (UUID PKs, timestamps, indexes, check constraints)
  schemas/       Pydantic report / LLM output schemas
  integrations/  Wazuh client, threat-intel connectors
  services/      ingestion, auth detection, IOC extraction, MITRE, RAG, correlation, risk, LLM, cases, chat, export
  agents/        LangGraph investigation graph + worker pool
backend/tests    pytest suite;  backend/scripts/e2e_check.py live end-to-end check
frontend/src     React + TypeScript + Tailwind (shadcn-style UI), TanStack Query, Recharts
knowledge_base/  built-in playbooks, guides and threat summary indexed into ChromaDB
sample_data/     simulated demo alerts, simulated intel, raw auth.log, generator script
data/            runtime data (ChromaDB, uploads, MITRE STIX) – git-ignored
```

## Configuration reference

Environment variables are listed in `.env.example`. Runtime settings are stored in PostgreSQL and editable in the UI. They cover Wazuh, the Ollama model and context window, threat-intel keys, detection thresholds and demo mode, and they override the environment defaults.

**Performance note.** See "Laptop profile" above. On a 6 GB GPU the default `qwen2.5:3b` model completes an analysis in about 20–40 seconds, fully on the GPU.
