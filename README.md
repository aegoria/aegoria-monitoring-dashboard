# aegoria-monitoring-dashboard

the storage and web console for [aegoria](https://github.com/aegoria). the pipeline posts its reports here, they're stored in postgres, and the console lets you go through the results: risk score, alerts, raw events, devices and past reports.

![overview page](docs/overview.png)

## how it works

there are two parts. `backend/` is an express api on port 3001 that owns the database. `frontend/` is a react console on port 5173; in development vite forwards its `/api` requests to the backend.

when the [ai-model](https://github.com/aegoria/ai-model) pipeline finishes a run, it sends the merged report to `POST /reports` with a shared token. the api saves it in one transaction:

- the report itself goes into `reports`, with the full json kept for the detail page
- each event in the report's timeline becomes a row in `audit_logs`
- each alert from the ai service goes into `alerts`, linked back to the event that caused it

everything else in the api is read only, apart from changing an alert's status, and requires signing in.

## setup

you'll need node 20 or newer and a postgres server. the api creates the database on first start if it doesn't exist yet.

```bash
npm run setup
cp backend/.env.example backend/.env
```

open `backend/.env` and set at least `ADMIN_PASSWORD`, `AUTH_SECRET` and `AEGORIA_INGEST_TOKEN` (details below). then start both parts:

```bash
npm run dev:api
npm run dev:web
```

the console is at http://localhost:5173. to get data in, run the pipeline from the ai-model repo (`python run_aegoria_demo.py --demo`), or load the sample data with `npm run db:seed`. note that seeding empties every table first, including any reports you've stored.

## configuration

all settings live in `backend/.env`. the example file lists every one of them.

| variable | default | notes |
| :-- | :-- | :-- |
| `PORT`, `HOST` | `3001`, `127.0.0.1` | where the api listens |
| `CORS_ORIGINS` | the vite dev server | comma separated |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` | `localhost`, `5432`, `postgres`, `postgres`, `monitoring_db` | |
| `ADMIN_USERNAME` | `admin` | |
| `ADMIN_PASSWORD` | none | at least 8 characters. sign in is disabled until it's set |
| `AUTH_SECRET` | random | at least 32 characters. if you leave it empty in development, a new one is generated on each start and everyone gets signed out on restart. required in production |
| `AUTH_TTL_HOURS` | `8` | how long a session lasts |
| `AEGORIA_INGEST_TOKEN` | none | at least 16 characters. must match the value in `ai-model/.env` |

the frontend needs no configuration for local use. if the api runs somewhere else, set `AEGORIA_API_TARGET` for the dev proxy, or `VITE_API_URL` when building.

## the console

- **overview** shows the latest risk score and ai verdict, totals, activity over the last two weeks, and the open alerts.
- **alerts** can be filtered by status, severity and text, exported as csv, and opened in a side panel to acknowledge, resolve or reopen them.
- **logs** lists every stored event, with filters for device, type and severity. click a row to see its details.
- **devices** lists each machine seen in the data, with links to its logs and alerts.
- **reports** lists every pipeline run. each report has its own page with the full analysis, timeline and a json download.
- **system** shows whether the api and database are up, plus session details.

filters are kept in the url, so a filtered view can be bookmarked or sent to someone.

| | |
| :-: | :-: |
| ![alerts](docs/alerts.png) | ![report](docs/report.png) |

the interface is deliberately plain: dark, monochrome, on a fixed grid, with numbers set in a monospace font. the only colour is severity: a single red that gets brighter as severity rises, from a dim oxblood for low to a full signal red for critical. info stays grey. it's always shown next to tick marks and a text label, so it still reads for colour blind users and in print.

## api

`backend/swagger-help.yaml` describes every endpoint in openapi format. in short:

| method | path | access |
| :-- | :-- | :-- |
| get | `/health` | public |
| post | `/auth/login` | public, 10 attempts per 15 minutes |
| get | `/auth/me` | signed in |
| post | `/reports` | ingest token |
| get | `/reports`, `/reports/:id` | signed in |
| get | `/logs`, `/logs/facets`, `/logs/:id` | signed in |
| get | `/alerts`, `/alerts/:id` | signed in |
| patch | `/alerts/:id/status` | signed in |
| get | `/devices`, `/devices/:id` | signed in |
| get | `/dashboard/summary`, `/dashboard/activity` | signed in |

## security notes

sessions are signed tokens checked with constant time comparison, and the ingest token is checked the same way. queries are parameterized and inputs are validated, so bad input gets a clear 400 rather than a database error. unexpected errors are logged on the server and the client only sees a generic message. the api sends standard security headers, only accepts requests from the configured origins, and listens on localhost unless told otherwise. if postgres goes away the api answers with 503 instead of crashing.

there is a single operator account configured through the environment. if you need several users with different roles, that would have to be added.

## layout

```
backend/
  src/
    server.js      app setup and routes
    config.js      reads and checks the environment
    auth.js        login, sessions, ingest token
    db/            connection pool, database creation, transactions
    lib/           input validation and errors
    routes/        one file per resource
    services/      the sql behind each resource
  scripts/seed.js
  swagger-help.yaml
database/
  schema.sql       applied automatically on start
  seed_data.sql    sample data
  generate_seed.py
frontend/
  src/
    lib/           api client, auth, data loading, formatting, types
    components/    layout, charts, shared pieces
    pages/         one file per page
    styles.css     all styling
docs/              screenshots
```

## credits

built by jean-michel and linfeng, with database work by ansh, during silicon days 2026 at garageisep.
