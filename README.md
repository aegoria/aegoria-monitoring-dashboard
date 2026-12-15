## aegoria-monitoring-dashboard

the storage and web console for [aegoria](https://github.com/aegoria). the pipeline posts its reports here, they're stored in postgres, and the console lets you work through the results: incidents with their evidence, alerts, raw events, devices and past reports. it updates by itself while an attack is going on.

new here? [WALKTHROUGH.md](WALKTHROUGH.md) explains it step by step, starting with how to run it. [list-of-features.md](list-of-features.md) lists everything it can do.

![overview page](docs/overview.png)

## how it works

there are two parts. `backend/` is an express api on port 3001 that owns the database. `frontend/` is a react console on port 5173; in development vite forwards its `/api` requests to the backend.

when the [ai-model](https://github.com/aegoria/ai-model) pipeline finishes a run, it sends the merged report to `POST /reports` with a shared token. the api saves it in one transaction:

- the report itself goes into `reports`, with the full json kept for the detail page
- each event in the report's timeline becomes a row in `audit_logs`
- each incident goes into `incidents`, with its findings
- each alert from the ai service goes into `alerts`, linked to the event that caused it and to its incident

the engine gives events, findings and incidents ids that stay the same however often a log is analyzed. they are used as keys, so a second scan of the same file adds nothing, and a live report is one row that keeps being updated. what you do with an incident is yours: new data never changes its status, with one exception. if an incident you resolved gets new findings, it opens again.

after each change the api tells every open console over `GET /live`, and the console reloads what it is showing. the message only says that something changed, so no data goes that way.

everything else requires signing in, and can only be read, apart from changing a status and adding a note.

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
| `AEGORIA_RUST_URL`, `AEGORIA_AI_URL` | ports 3000 and 5001 on localhost | where the system page looks for the other services |
| `BODY_LIMIT` | `32mb` | largest report accepted |

the frontend needs no configuration for local use. if the api runs somewhere else, set `AEGORIA_API_TARGET` for the dev proxy, or `VITE_API_URL` when building.

## the console

- **overview** shows the latest risk score and how it developed, the ai verdict, activity over the last two weeks, and the active incidents.
- **incidents** is where the work happens. each one is a whole attack: how far it got, what happened when, the log lines that prove it, what to do, and what the ai model thinks. resolving or dismissing it closes its alerts too. the **report** button downloads the whole incident as a markdown file.
- **investigate** takes an incident and does the first hour of work. it answers, from the stored logs: did anyone get in, had that account used that address before, did it keep using it later, what happened in the next 24 hours, and which other incidents share an address, an account or a host. from that it gives a first opinion (real attack, false alarm or expected activity) with its reasons. it lists what real attackers who did the same went on to do, and whether this system would see it. the advice becomes a checklist, every step is recorded with who did it, and the incident is closed with a verdict.
- **alerts** are the single findings, plus events only the ai model objected to, with its reasons. filter them, export them as csv, or open one in a side panel.
- **techniques** sorts everything found into the stages of the mitre att&ck matrix. each technique has its own page: what it is, how to defend against it, and which real attacks used it.
- **cases** are 54 real attacks that were investigated and published, from the solarwinds compromise to the attacks on ukraine's power grid, told step by step. it shows which steps this system would recognize, and every incident lists the cases that used the same techniques, because what came next in them is worth checking for.
- **groups** are 174 groups behind real attacks, with the techniques each is known to use, their tools, and how many of those techniques were seen here. malware and tools have pages too.
- **library** holds the 1,699 published reports all of that is based on, by security companies, governments and researchers, searchable and linked to the original.
- **addresses** lists every address that logged in or tried to, those that got in first: which accounts it tried, when, and which incidents it is part of. **blocklist** downloads the addresses that kept failing and never got in, plus those of incidents judged real attacks.
- **logs** lists every stored event, with filters for device, type and severity. click a row to see its details.
- **devices** lists each machine seen in the data, with links to its logs and alerts.
- **reports** lists every pipeline run. each report has its own page with the full analysis, timeline and a json download.
- **system** shows whether the engine, the ai service and the database are up, and the health of the ai model: what it learned from, and whether it still recognizes known attacks. it also lists imported logs, with a button to take them out again, and where outside data comes from.

an internet facing server is guessed at all day by strangers. when three or more of them only guessed on the same host and day, the engine puts them together in one **background** incident that never scores above 30. the incident list leaves them out unless you ask for them.

press `/` or ctrl k anywhere to search incidents, alerts, devices and addresses. filters are kept in the url, so a filtered view can be bookmarked or sent to someone.

investigating an incident: the checks, the first opinion and what to look for next.

![an investigation](docs/investigation.png)

| | |
| :-: | :-: |
| ![overview](docs/overview.png) | ![incident](docs/incident.png) |
| ![a threat group](docs/group.png) | ![the report library](docs/library.png) |
| ![a real attack, step by step](docs/case.png) | ![techniques](docs/techniques.png) |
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
| get | `/incidents`, `/incidents/:id` | signed in |
| patch | `/incidents/:id/status` | signed in |
| post | `/incidents/:id/notes` | signed in |
| get | `/dashboard/summary`, `/dashboard/activity` | signed in |
| get | `/attack`, `/search?q=`, `/system` | signed in |
| get | `/cases`, `/cases/:id`, `/techniques/:id` | signed in |
| get | `/groups`, `/groups/:id`, `/software/:id`, `/library` | signed in |
| get | `/addresses`, `/addresses/:ip`, `/addresses/blocklist` | signed in |
| get, post | `/incidents/:id/investigation` | signed in |
| post, patch | `/incidents/:id/steps`, `/incidents/:id/steps/:step` | signed in |
| post | `/incidents/:id/verdict` | signed in |
| get | `/incidents/:id/report` | signed in, markdown |
| get, delete | `/imports`, `/imports/:source` | signed in |
| get | `/live` | signed in, server sent events |

## security notes

sessions are signed tokens checked with constant time comparison, and the ingest token is checked the same way, before anything of the report is read. queries are parameterized and inputs are validated, so bad input gets a clear 400 rather than a database error. unexpected errors are logged on the server and the client only sees a generic message. the api sends standard security headers, only accepts requests from the configured origins, and listens on localhost unless told otherwise. if postgres goes away the api answers with 503 instead of crashing.

there is a single operator account configured through the environment. if you need several users with different roles, that would have to be added.

## tests

```bash
npm test          # the api, against a real postgres
npm run lint
npm run build
```

the api tests create a database called `aegoria_test` on the server from your `DB_` settings, and drop it again on the next run. they never touch the database named in `DB_NAME`.

## docker

`docker build --target api .` and `docker build --target web .` build the two halves. to run them together with everything else, use the compose file in the [organization repo](https://github.com/aegoria/.github).

## layout

```
backend/
  src/
    app.js         middleware and routes
    server.js      starts and stops the app
    config.js      reads and checks the environment
    auth.js        login, sessions, ingest token
    db/            connection pool, database creation, transactions
    lib/           input validation, errors, live updates
    routes/        one file per resource
    services/      the sql behind each resource
  scripts/
    seed.js
    build-attack.mjs   rebuilds data/attack.json from a pinned att&ck release
  data/            att&ck techniques and cases, see data/NOTICE.md
  swagger-help.yaml
  test/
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

## outside data

`backend/data/attack.json` holds the techniques, defenses, campaigns, groups, software and the published reports behind them, from [mitre att&ck](https://attack.mitre.org) 20.1. it is built by `backend/scripts/build-attack.mjs` from one pinned release, checked against its sha256. att&ck may be used and shared with mitre's notice, which is in `backend/data/NOTICE.md` and on every page that shows it. two kinds of entries are left out on purpose: campaigns and groups without any technique, and entries naming vendors of tools used to build this project.

## credits

built by jean-michel and linfeng, with database work by ansh, during silicon days 2026 at garageisep.
