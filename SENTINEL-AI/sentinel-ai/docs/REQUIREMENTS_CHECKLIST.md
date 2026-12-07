# PS 02 — Requirement Traceability Checklist

Source of truth: the official **PS 02: Suspicious Evidence & Scam Threat Analyzer** problem statement (image).
Where the master build prompt and the official statement differ, the official statement wins.

| # | Official requirement (verbatim intent) | Type | Where implemented | Verified by |
|---|---|---|---|---|
| 1 | **Evidence Ingestion** – user pastes suspicious text (SMS, WhatsApp, phishing email, transaction alert) | Mandatory | `src/ui/Analyze.tsx` (textarea, paste, samples, counter, validation) | UI test, sample buttons |
| 2 | **Multi-Class Entity Extraction** – extract AND normalize ≥ 4 classes | Mandatory | `src/engine/extract.ts` | `tests/engine.test.ts` golden vectors |
| 2a | Contact handles: phone numbers, email addresses | Mandatory | extract.ts (`phone`, `email`) | golden |
| 2b | Financial handles: UPI IDs, bank account numbers, IFSC codes | Mandatory | extract.ts (`upi`, `bank_account`, `ifsc`) | golden |
| 2c | Web targets: domain names, shortened URLs, IP addresses | Mandatory | extract.ts (`domain`, `url`, `short_url`, `ip`) | golden |
| 2d | Impersonated entities: bank names, government departments, courier agencies | Mandatory | extract.ts (`org`, categories bank/government/courier/utility/…) | golden |
| 3 | **Threat Indicator Assessment** – highlight fraud patterns (electricity disconnection, APK download, lottery prize …) and compute **Low / Medium / High** | Mandatory | `src/engine/score.ts` + `shared/knowledge.json` rules | golden + score tests |
| 4 | **Cross-Incident Identifier Match** – compare against pre-seeded **8–12** past reports; flag repeat entities (e.g. "UPI handle appeared in 3 previous electricity scam reports") | Mandatory | `src/engine/intel.ts`, `shared/incidents.json` (12 synthetic reports) | tests (exact-warning string) |
| 5 | **Security Sandboxing** – links shown strictly as neutral text; cannot be clicked/executed | Mandatory | defanged text nodes, no `<a>`/`dangerouslySetInnerHTML`, strict CSP, no iframe | `tests/ui.spec.mjs` (Playwright) |
| 6 | **AI Action Trigger** – interactive *Analyze Evidence* trigger returning parsed entities + risk breakdown | Mandatory | Analyze page button → `analyze()` | UI test |
| 6a | **Level 1 (Eligible)** – *in-browser* extraction engine (regex + heuristics) computing dynamic threat indicators | Mandatory | whole `src/engine/` runs in the browser, zero network | works offline |
| 6b | **Level 2 (Bonus)** – LLM-driven structured JSON entity extraction with contextual reasoning | Bonus | `server/llm.py` + "Level 2" panel; optional, validated, never overrides L1 | mock-LLM backend test |
| 7 | **Signature feature (mandatory)** – one invented feature *not listed above*; documented in README (what / who / why); scored separately | Mandatory | **Scam DNA Network** – campaign fingerprinting, clustering, pivot-identifier leads | README §Signature, tests |

## Master prompt vs official statement — reconciliation

| Topic | Master prompt | Official PS | Decision |
|---|---|---|---|
| Where Level 1 runs | "in-browser **or** backend" | **In-browser** | Engine is in-browser (TypeScript). Backend (Python) is an optional mirror verified against the same golden vectors. |
| Impersonated entities | bank, govt, courier, electricity, financial inst. | bank, govt, courier | Superset implemented. |
| Web targets | domains, URLs, short URLs, IPs | domain, shortened URLs, IPs | Superset. |
| Seeded reports | 8–12 | 8–12 | 12 synthetic reports (clearly labelled). |
| Signature feature | Scam DNA Network (graph) | "not listed above", scored separately | Graph is a *view*; the *feature* is campaign DNA fingerprinting + clustering + pivot-identifier attribution — none of which is in the PS list. |
| Match warning text | free-form | e.g. "UPI handle appeared in 3 previous electricity scam reports" | Generated exactly in that form from real DB counts. |
| Stack | React/Vite/Tailwind/FastAPI/SQLAlchemy | – | Adapted to verified-installable stack (React+TS+esbuild, Starlette+Pydantic+SQLite) because installs were blocked and unbuildable code is a demo risk. |
