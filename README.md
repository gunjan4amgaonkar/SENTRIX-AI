# SENTINEL AI — Suspicious Evidence & Scam Threat Analyzer

**Vibe-A-Thon 2026 · Problem Statement PS 02**

Paste a suspicious SMS / WhatsApp / e-mail / transaction alert. SENTINEL extracts and normalises every identifier, explains *why* it is risky with a Low / Medium / High score, tells you which **previous reports share the same identifiers**, and fingerprints the scam's **campaign DNA** so related incidents can be linked even when every phone number and UPI ID has changed.

> All incident data shipped with the app is **synthetic and clearly labelled as demo data**. SENTINEL never asserts that a real-world identifier is fraudulent — it reports patterns and matches against the case database only.

## 1. Problem statement (PS 02)

Scam messages hide a handful of reusable identifiers (UPI IDs, phones, domains) inside persuasive text. Victims cannot tell what is dangerous, and investigators cannot see that "different" scams are one operation. PS 02 asks for: evidence ingestion by pasting text; multi-class entity extraction (≥ 4 classes); Low/Medium/High threat assessment; cross-incident matching against 8–12 pre-seeded reports; link sandboxing; an *Analyze Evidence* trigger; a Level-1 in-browser engine; a Level-2 (bonus) LLM structured-JSON extraction; and one invented **signature feature**.

Requirement-by-requirement traceability: [`docs/REQUIREMENTS_CHECKLIST.md`](docs/REQUIREMENTS_CHECKLIST.md).

## 2. Solution overview

| PS 02 item | How SENTINEL delivers it |
|---|---|
| Evidence ingestion | Paste box with 10 one-click synthetic samples, input limits and validation |
| Entity extraction | 4 classes / 10 types: **contact** (phone, email) · **financial** (UPI, bank account, IFSC) · **web** (domain, URL, shortened URL, IP) · **impersonated** (bank, government, courier + utilities/telecom/e-commerce, 56 organisations) |
| Threat assessment | 20 weighted indicator rules + entity heuristics → explainable 0-100 score → **LOW / MEDIUM / HIGH** |
| Cross-incident match | 12 seeded synthetic reports → warnings such as *"UPI handle appeared in 3 previous electricity scam reports"* generated from real counts |
| Sandboxing | Links rendered only as defanged, non-clickable text (see §10) |
| AI Action Trigger | **Analyze Evidence** button |
| Level 1 (eligible) | The whole engine runs **in the browser**, offline, zero network calls |
| Level 2 (bonus) | Optional Python backend calls an LLM for structured JSON, strictly validated (see §8) |
| Signature feature | **Scam DNA Network** (§3) |

Extras: Dashboard, Incident Intelligence, Evidence History (persisted), Reports with **PDF export**, Settings, multilingual (English / Hindi / Marathi) patterns, obfuscation handling (`hxxp`, `[.]`, `[at]`, zero-width and full-width characters).

## 3. ⭐ Signature feature — Scam DNA Network

**What it is.** Every analysis produces an *identifier-free genome* of five genes — **Lure · Pressure · Payment · Delivery · Impersonation** — hashed (FNV-1a) into a short code such as `SDNA-4CD3-FB9A`. Two scams with different phone numbers, UPI IDs and domains but the same modus operandi get the same DNA. On top of the genome SENTINEL:

1. **Clusters campaigns** (union-find over strong shared identifiers such as UPI, bank account, URL, phone) across the case database plus the current evidence.
2. Surfaces **pivot-identifier investigator leads** — the identifier that links the most incidents, i.e. the one worth reporting or blocking first.
3. Draws an **interactive force-directed graph** (incidents, identifiers, campaigns) with the new evidence overlaid, so the link is visible rather than described.
4. Lets the analyst **add the analysed evidence to the case database**, so it influences all future matches (the database learns during the session).

**Who it is for.** Victims (understand "this is part of a known campaign"), bank / cyber-cell / SOC analysts (spot campaign-level patterns), and platform trust-and-safety teams (prioritise by pivot identifier).

**Why it matters.** Matching on identifiers alone fails the moment a fraudster rotates a number. Matching on *behavioural DNA* plus *identifier graphs* catches both rotating and reused infrastructure, and turns a one-off message check into campaign intelligence. Nothing in PS 02's required list does this.

**How it works.** `src/engine/intel.ts` (`buildDna`, `computeClusters`, `investigatorLeads`, `buildGraph`), UI in `src/ui/Network.tsx` and `NetworkGraph.tsx`.

## 4. Architecture

```
 Browser (React + TypeScript)                      Optional Python backend
┌───────────────────────────────────────┐        ┌─────────────────────────────────┐
│ Level-1 engine (src/engine)           │        │ Starlette API   (server/app.py) │
│ normalize → extract → indicators →    │  /api  │ SQLite store    (server/store.py)│
│ score → classify → DNA → DB matching  │◄──────►│ Python engine mirror (engine.py)│
│ UI, graph (d3-force), PDF (pdf-lib)   │        │ Level-2 LLM     (server/llm.py) │
│ localStorage persistence              │        └─────────────────────────────────┘
└───────────────▲───────────────────────┘                        ▲
                └───────── shared/knowledge.json (single rule base) ┘
```

The app is fully usable without the backend. The rule base (`shared/knowledge.json`, generated by `scripts/build_knowledge.py`) is shared by the TypeScript and Python engines, and `shared/golden.json` forces both to produce identical results.

## 5. Tech stack (and honest deviations)

React 19 + TypeScript, esbuild bundler, d3-force, pdf-lib, react-icons · Python 3, Starlette, Pydantic, stdlib `sqlite3`, uvicorn.

Deviations from the master prompt's suggested stack: **esbuild instead of Vite/Tailwind** and **Starlette + sqlite3 instead of FastAPI + SQLAlchemy**. These were chosen because they were the combination that could be installed and built reliably in the build environment; behaviour and API are unchanged.

## 6. Install & run

```bash
npm install
npm run build          # bundles to dist/
npm run dev            # dev server on http://localhost:5173 (proxies /api to :8000)
```
Level 1 needs nothing else. Optional backend (persistence + Level 2):

```bash
pip install starlette pydantic uvicorn
npm run server         # http://127.0.0.1:8000  (also serves dist/ after a build)
```

Tests: `npm test` (engine golden + semantic) · `npm run test:py` (Python parity + API + mock-LLM) · `npm run test:ui` (Playwright UI + security suite; needs `playwright` and Chromium).

### Environment variables (all optional)

| Variable | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` | Enables Level 2 (Anthropic is preferred if both are set) |
| `LLM_PROVIDER` | `anthropic` or `openai` to force a provider |
| `LLM_MODEL` | Model name (defaults: `claude-sonnet-5-5` / `gpt-4o-mini`) |
| `LLM_BASE_URL` | Override API base (proxies, OpenAI-compatible servers) |
| `SENTINEL_DB` | SQLite file path (default `server/sentinel.db`) |

Keys are read only by the backend and never sent to the browser.

## 7. API

| Method & path | Description |
|---|---|
| `GET /api/health` | `ok`, `engine_version`, `llm{configured, provider, model}`, `stored_analyses`, `incidents` |
| `POST /api/analyze` | `{text, save?}` → full analysis (entities, indicators, score, category, DNA, matches, warnings) |
| `POST /api/llm/enrich` | `{text}` → validated Level-2 JSON; `503` if not configured, `502` on provider/format failure |
| `GET /api/incidents` · `POST /api/incidents` | List / add an analyst incident (feeds future matches) |
| `GET /api/history` · `POST /api/history` · `DELETE /api/history[/{id}]` | Evidence history |

Inputs are validated with Pydantic (422 on schema errors, 400 on bad JSON).

## 8. AI architecture — Level 1 vs Level 2

**Level 1 (deterministic, in-browser).** Normalisation (NFKC, zero-width removal, re-fanging) → ordered *mask-and-scan* extraction so one span is never claimed twice (email → URL → UPI → bare domain → IFSC → phone → context-gated bank account → IP → organisations) with validation (Luhn / PSP-handle / IFSC bank-code / private-IP checks) → indicator rules → score → classification → DNA → matching.

**Level 2 (optional LLM).** The backend sends the evidence (as untrusted data) plus the already-found entities and asks for strict JSON: contextual entities, ambiguity resolutions, suggested category, contextual risks, rationale. The response is schema-validated and **grounded**:
- every claimed identifier must be a **verbatim substring** of the evidence, otherwise it is *rejected and listed*;
- entities already found by Level 1 are **never overridden**;
- unknown category ids are rejected; the score and matches are never changed by the model;
- if no key is configured the UI shows a clear "not configured" state — **nothing is fabricated**.

Level 2 was tested against a local mock LLM server (grounding, duplicate and hallucination rejection, bad-JSON handling). It has **not** been exercised against a live provider in the build environment.

## 9. Scoring methodology

Additive weighted factors, each shown to the user with its evidence: indicator rules (e.g. electricity disconnection +24, UPI payment request +22), entity heuristics (look-alike domain, suspicious TLD, raw-IP link, URL userinfo trick), **synergies** (urgency + payment, lure + fee, impersonation + link, credential request + urgency), **bounded legitimate signals** (OTP "do not share" warnings, passive transaction notices, official domains), and **severity floors** for unambiguous patterns (OTP + impersonation, remote-access requests, APK install + urgency, legal threat + payment).

Raw score above 70 is compressed: `70 + 30·(1 − e^(−(x−70)/40))`. Bands: **LOW < 30 · MEDIUM < 60 · HIGH ≥ 60**. Case-database corroboration is added only when content evidence already scores ≥ 15, and is labelled as demo data. Match confidence is a noisy-OR over shared-identifier weights (bank account .90, UPI/URL/short URL .85, phone .80, e-mail .70, domain .55, IP .50, IFSC .25) plus template similarity (3-word shingles with entities masked), identical DNA and indicator overlap.

## 10. Security measures

- Evidence is rendered **only as React text nodes**, defanged (`hxxp`, `[.]`, `[@]`); no `<a>`, `iframe`, `dangerouslySetInnerHTML` or `eval`.
- Strict CSP: `default-src 'none'; script-src 'self'; connect-src 'self'; frame-src 'none'; object-src 'none'; form-action 'none'`.
- Input length capped; hostile HTML/JS input verified inert with **zero external requests** (Playwright test).
- Backend: Pydantic validation, parameterised SQL only, LLM output never rendered as HTML and never trusted for identifiers without grounding.
- The app never visits, resolves or fetches any URL found in evidence.

## 11. Database structure (SQLite)

`evidence(id, text, created_at)` · `entities(evidence_id, type, cls, value, confidence)` · `incidents(id, category, date, severity, message, entities_json, indicators_json, dna_json, origin['synthetic'|'analyst'], score)` · `matches(evidence_id, incident_id, kind, confidence)` · `analysis_results(evidence_id, score, severity, category, dna, result_json, created_at)`.

## 12. Demo workflow (≈ 2 minutes)

1. **Analyze Evidence** → load the *Electricity disconnection* sample → click **Analyze Evidence**.
2. See the score gauge (HIGH), classification, extracted entities by class, and the warning *"This UPI handle appeared in 2 previous electricity scam reports"* with the 3-incident connection banner.
3. Open the explainable factor list, then **Scam DNA Network** to see the campaign cluster and the evidence overlay; read the pivot-identifier lead.
4. Load the *legitimate OTP* sample to show a benign message stays LOW.
5. **Reports** → export the PDF. Optionally **Add to case database** and re-run a variant to see the new match.

## 13. Screenshots

| | |
|---|---|
| ![Results](docs/screenshots/results.png) | ![Scam DNA Network](docs/screenshots/scam-dna-network.png) |
| ![Report](docs/screenshots/report.png) | ![Dashboard](docs/screenshots/dashboard.png) |

## 14. Team contribution

Team **AKATSUKI X**. Add per-member contributions here before submission.

## 15. Limitations

- Rules target English, Hindi and Marathi (Latin and Devanagari); other languages degrade to entity extraction only.
- Heuristic engine: it can miss novel scam styles and can flag unusual legitimate messages; scores are advisory.
- The 12 seeded incidents are synthetic; real deployments need a real case database.
- Level 2 untested against a live LLM provider here; the local-only history is per-browser.

## 16. Future scope

Image/QR/screenshot ingestion (OCR), voice-call transcript analysis, federated sharing of DNA codes between banks/cyber cells, live threat-feed enrichment, takedown/report-to-1930 workflow, and more regional languages.
## Setup Instructions
Clone the repository and follow the steps to run the project.
## Android Auto-Guard (optional companion app)

The web app protects people who open it. **Auto-Guard** protects people who never would: an Android app that watches new SMS / WhatsApp notifications, checks them **on the phone** with the same scam rules as the web engine (`shared/knowledge.json`), and raises a warning notification — *"Likely scam: Electricity disconnection threat. Tap to verify with Sentinel"*. Tapping it opens the full analysis (risk report, Scam DNA Network, "I already paid" help) with the message already filled in.

- Source: `android/` (plain Android, no external libraries). `scripts/gen-android-rules.py` regenerates `Rules.java` from the shared rules.
- Build: push to `main` (or run the **Build Android Auto-Guard APK** workflow). The APK is published under **Releases → android-latest** and as a workflow artifact.
- Install: download `SentinelGuard.apk` on an Android phone, allow "install unknown apps", open **Sentinel Guard**, tap **Turn on Auto-Guard** and enable it in the Notification access list.
- Privacy: checked on-device; safe messages are never stored; flagged ones stay in the app's private storage; nothing is uploaded unless the user taps a warning. Android only (iOS does not allow reading other apps' notifications).
