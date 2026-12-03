<div align="center">

<img src="frontend/public/mark.png" width="72" alt="aegoria" />

# aegoria-monitoring-dashboard

**storage, api and console for [aegoria](https://github.com/aegoria)**

every pipeline report lands here, gets stored in postgres and becomes browsable as risk, alerts, logs, devices and reports.

![react](https://img.shields.io/badge/console-react%2019%20%2F%20vite-141412?style=flat-square&labelColor=0b0b0a)
![typescript](https://img.shields.io/badge/typescript-strict-141412?style=flat-square&labelColor=0b0b0a)
![express](https://img.shields.io/badge/api-express%20%2F%20node%2020-141412?style=flat-square&labelColor=0b0b0a)
![postgres](https://img.shields.io/badge/store-postgresql-141412?style=flat-square&labelColor=0b0b0a)
![ports](https://img.shields.io/badge/ports-3001%20%C2%B7%205173-e0623a?style=flat-square&labelColor=0b0b0a)

<br />

<img src="docs/overview.png" alt="overview page" width="100%" />

</div>

---

## how it connects

```mermaid
flowchart LR
    orch[ai-model<br/>orchestrator] -- "post /reports<br/>x-aegoria-token" --> api
    subgraph this repo
        api[api :3001<br/>express] <--> db[(postgres)]
        web[console :5173<br/>react] -- "/api proxy<br/>bearer session" --> api
    end
    you((analyst)) --> web
```

one report becomes three kinds of rows, in a single transaction:

| from the report | stored as | shown on |
| :-- | :-- | :-- |
| the merged report itself | `reports` row with the full json payload | reports, overview |
| each `attack_timeline` event | `audit_logs` row, linked to the report | logs, devices |
| each ai alert | `alerts` row, linked to its source event and the report | alerts, overview |

---

## quick start

needs node 20+ and a running postgres. the database is created on first start if it does not exist.

```bash
npm run setup                          # installs backend and frontend
cp backend/.env.example backend/.env   # fill in the three secrets below
npm run db:seed                        # optional demo data (resets every table)
npm run dev:api                        # api on http://127.0.0.1:3001
npm run dev:web                        # console on http://localhost:5173
```

then run the pipeline from `ai-model` to store a real report:

```bash
python run_aegoria_demo.py --demo
```

---

## configuration

`backend/.env`, every key is listed in [`backend/.env.example`](backend/.env.example).

| variable | default | notes |
| :-- | :-- | :-- |
| `PORT` / `HOST` | `3001` / `127.0.0.1` | where the api listens |
| `CORS_ORIGINS` | `http://localhost:5173,...` | comma separated allowlist |
| `DB_HOST` `DB_PORT` `DB_USER` `DB_PASSWORD` `DB_NAME` | `localhost` `5432` `postgres` `postgres` `monitoring_db` | postgres connection |
| `ADMIN_USERNAME` | `admin` | operator login |
| `ADMIN_PASSWORD` | **required** | 8+ characters, sign in stays disabled without it |
| `AUTH_SECRET` | **required in production** | 32+ characters; a random one is used per start in development, which signs everyone out on restart |
| `AUTH_TTL_HOURS` | `8` | session length |
| `AEGORIA_INGEST_TOKEN` | **required for ingest** | 16+ characters, same value in `ai-model/.env` |

the console needs no config. in development vite proxies `/api` to `AEGORIA_API_TARGET` (default `http://127.0.0.1:3001`); for a separate deployment set `VITE_API_URL` at build time.

---

## the console

| page | for |
| :-- | :-- |
| **overview** | latest risk score and ai verdict, headline counts, 14 day activity, unresolved alerts by severity, next steps |
| **alerts** | open, acknowledged, resolved; filter, search, csv export, a side panel to acknowledge, resolve or reopen |
| **logs** | every event, searchable, filterable by device, type and severity, rows expand to the structured details |
| **devices** | one row per machine with activity and open alerts, linking into its logs and alerts |
| **reports** | every pipeline run, and a full page per report: risk, ai analysis, threats, correlations, event mix, timeline, json download |
| **system** | api and database health, session, the pipeline's services |

<table>
<tr>
<td width="50%"><img src="docs/alerts.png" alt="alerts with the detail panel open" /></td>
<td width="50%"><img src="docs/report.png" alt="report detail page" /></td>
</tr>
<tr>
<td align="center"><sub>alerts, detail panel open</sub></td>
<td align="center"><sub>one pipeline report</sub></td>
</tr>
</table>

### design

the interface follows three ideas at once:

| principle | in practice |
| :-- | :-- |
| **swiss grid** | a 12 column grid, flush left type, one hairline between sections, numbered navigation |
| **less, but better** | monochrome everywhere; color is spent on one thing only, severity |
| **instrument panel** | ibm plex mono for every number, square corners, crop marks around the main readout, tick marks for levels |

severity is one warm ramp, ordered by lightness, checked for colorblind separation on the dark surface, and always paired with tick marks and a text label so color is never the only cue:

![info](https://img.shields.io/badge/-info-3d3b37?style=flat-square)
![low](https://img.shields.io/badge/-low-6e4a3c?style=flat-square)
![medium](https://img.shields.io/badge/-medium-a8553a?style=flat-square)
![high](https://img.shields.io/badge/-high-e0623a?style=flat-square)
![critical](https://img.shields.io/badge/-critical-ff9a6b?style=flat-square)

keyboard friendly throughout (rows open with enter, the panel closes with escape), honors reduced motion, and collapses to one column on small screens.

---

## api

full description in [`backend/swagger-help.yaml`](backend/swagger-help.yaml).

| method | path | auth |
| :-: | :-- | :-- |
| `get` | `/health` | none |
| `post` | `/auth/login` | none, 10 tries per 15 minutes |
| `get` | `/auth/me` | session |
| `post` | `/reports` | ingest token |
| `get` | `/reports`, `/reports/:id` | session |
| `get` | `/logs`, `/logs/facets`, `/logs/:id` | session |
| `get` | `/alerts`, `/alerts/:id` | session |
| `patch` | `/alerts/:id/status` | session |
| `get` | `/devices`, `/devices/:id` | session |
| `get` | `/dashboard/summary`, `/dashboard/activity` | session |

### hardening

- sessions are hmac signed tokens, compared in constant time; the ingest token too
- every query is parameterized, every input validated with a clear 400
- server errors are logged and returned as a generic message, never a stack trace
- strict security headers, a cors allowlist and a body size limit
- binds to loopback by default; a dead database answers 503 instead of crashing
- csv exports neutralize spreadsheet formulas

---

## layout

```
backend/
  src/
    server.js        app, headers, cors, routes, shutdown
    config.js        env parsing and checks
    auth.js          login, sessions, ingest token
    db/db.js         pool, database bootstrap, transactions
    lib/http.js      validation helpers and errors
    routes/          one file per resource
    services/        sql per resource
  scripts/seed.js    loads the demo data
  swagger-help.yaml  openapi description
database/
  schema.sql         idempotent schema and migrations, applied on start
  seed_data.sql      demo data
  generate_seed.py   regenerates the demo data
frontend/
  src/
    lib/             api client, auth, data hooks, formatting, types
    components/      shell, charts, shared ui
    pages/           one file per page
    styles.css       the whole design system
```

---

## team

jean-michel and linfeng, with database work by ansh. built during silicon days 2026, hosted by garageisep, for education and research.
