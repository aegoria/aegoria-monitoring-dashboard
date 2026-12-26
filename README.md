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

everything else requires signing in, and what somebody can change depends on their [role](#people-and-roles).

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

the console is at http://localhost:5173. sign in as `admin` with your `ADMIN_PASSWORD`. to get data in, run the pipeline from the ai-model repo (`python run_aegoria_demo.py --demo`), or load the sample data with `npm run db:seed`. note that seeding empties every table first, including any reports you've stored.

## people and roles

the account from `backend/.env` is an admin and always works, also after an update from a version that had no others. an admin adds everybody else on the **team** page, with a name, a username and a role. that gives a link to send them. it works once within three days, and behind it they choose their own password, so nobody else ever knows it.

| role | can |
| :-- | :-- |
| reader | see everything, change nothing |
| analyst | also investigate, change statuses, add notes and close incidents |
| admin | also manage accounts, read the record and take out imported logs |

on **your account** everybody can change their password, end sessions they left open somewhere, and turn on a second factor: codes from an authenticator app, plus eight recovery codes for the day the phone is gone. a changed role, a disabled account and an ended session count at once.

guessing passwords is slowed down without letting a stranger lock somebody out. wrong passwords are counted for the place they come from, 5 for one account and 20 in all within a quarter of an hour, never for the account alone. a browser that signed in before is a place of its own, so its owner still gets in when somebody at the same address used up the tries.

somebody who found out a password still needs the code. ten wrong ones are allowed within six hours, which leaves them a chance of about 4% in a whole year of trying. and they are noticed: when a right password is not followed by a right code, the console asks the owner whether that was them, and tells every admin on the overview and the team page. it stays until the owner says yes or the password is changed.

the **record** on the team page says who did what: sign ins and failed tries, and every change to accounts, incidents, alerts, webhooks and imports. the api can only add to it, the database refuses to change or delete an entry, and every entry is sealed together with the one before it, so a change made by going around that shows. somebody with the password of the database could still cut off the end. that is why the page shows the newest seal: keep it somewhere else and look for it later.

if somebody lost their phone and the recovery codes, an admin takes their second factor off on the team page. if it happened to the only admin, it takes the database: `UPDATE accounts SET totp_on = FALSE, totp_secret = NULL WHERE username = 'admin';`

## webhooks

an admin can have incidents announced somewhere else, in a chat or to a program of your own, on the **webhooks** page. it is quiet on purpose. an incident is told when it is new, when it got worse, when it goes on after somebody resolved it, and when it comes back after a week, each of those once. background guessing, imported logs, old logs and what somebody dismissed are left out. the first message leaves after ten seconds and holds everything that came up by then. after that there is one every ten minutes at most, or every minute while something is critical.

a chat gets `{"text": "..."}`, a line and a link for each incident. that is the format of slack's incoming webhooks, which mattermost and rocket.chat read as well, and discord if `/slack` is added to the address. a program gets everything about each incident:

```json
{
  "type": "incidents",
  "timestamp": "2026-12-01T10:32:11.000Z",
  "data": {
    "incidents": [
      {
        "change": "new",
        "id": 7,
        "title": "host takeover on web-prod-01 from 203.0.113.66",
        "severity": "critical",
        "score": 92,
        "url": "https://console.example.com/incidents/7"
      }
    ],
    "more": 0
  }
}
```

`change` is `new`, `worse`, `reopened` or `back`. each incident also has its `key`, `summary`, `status`, `hosts`, `users`, `source_ips`, `techniques`, `events`, `first_seen`, `last_seen` and the first `advice`. a message holds the ten worst, `more` says how many were left out.

anything but a 2xx answer within ten seconds means that it did not arrive. then it is sent again, with the same id and longer and longer pauses, for two days. an answer can get lost too, so the same message may arrive twice.

messages are signed as described on [standardwebhooks.com](https://www.standardwebhooks.com), where there are libraries to check that. by hand: `webhook-signature` is `v1,` and the base64 of an hmac-sha256 over `<webhook-id>.<webhook-timestamp>.<body>`. its key is the part of your signing key behind `whsec_`, which is base64 too. refuse a message whose timestamp is more than five minutes off. the signing key is shown once, when a webhook for a program is added.

## configuration

all settings live in `backend/.env`. the example file lists every one of them.

| variable | default | notes |
| :-- | :-- | :-- |
| `PORT`, `HOST` | `3001`, `127.0.0.1` | where the api listens |
| `CORS_ORIGINS` | the vite dev server | comma separated |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` | `localhost`, `5432`, `postgres`, `postgres`, `monitoring_db` | |
| `ADMIN_USERNAME`, `ADMIN_DISPLAY_NAME` | `admin`, `security lead` | the account that always works. if you change the username, the former account is disabled |
| `ADMIN_PASSWORD` | none | at least 8 characters. that account cannot sign in until it's set, and changing it ends its sessions |
| `AUTH_SECRET` | random | at least 32 characters. second factors and webhooks are encrypted with it, so without it there are none. after a change, a second factor can only be passed with a recovery code, and webhooks have to be added again. required in production |
| `AUTH_TTL_HOURS` | `8` | how long a session lasts |
| `TRUST_PROXY` | none | proxies in front of the api, comma separated: addresses, networks or `loopback` and `uniquelocal`. without it everybody behind a proxy counts as one place when signing in |
| `CONSOLE_URL` | the first of `CORS_ORIGINS` | where people open the console, for the links in webhook messages |
| `AEGORIA_WEBHOOK_ALLOW` | none | addresses or networks of your own that webhooks may be sent to, comma separated |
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
- **system** shows whether the engine, the ai service and the database are up, how many events a day each log brings, and the health of the ai model: what it learned from, and whether it still recognizes known attacks. it also lists imported logs, with a button for admins to take them out again, and where outside data comes from.
- **team**, for admins, has the accounts and the record. **your account** is behind your name.
- **webhooks**, for admins, says who else hears about incidents, tries out whether an address works, and shows what was sent and what did not arrive. a number next to it in the menu means that something does not arrive.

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
| post | `/auth/login` | public, limited, see above |
| post | `/auth/link` | whoever has a link from an admin |
| get | `/auth/me` | reader |
| post | `/auth/logout`, `/auth/password` | reader |
| get, delete | `/auth/sessions`, `/auth/sessions/:id` | reader, their own |
| post | `/auth/second-factor`, `/auth/second-factor/confirm`, `/auth/second-factor/remove` | reader, their own |
| post | `/reports` | ingest token |
| get | `/reports`, `/reports/:id` | reader |
| get | `/logs`, `/logs/facets`, `/logs/:id` | reader |
| get | `/alerts`, `/alerts/:id` | reader |
| patch | `/alerts/:id/status` | analyst |
| get | `/devices`, `/devices/:id` | reader |
| get | `/incidents`, `/incidents/:id` | reader |
| patch | `/incidents/:id/status` | analyst |
| post | `/incidents/:id/notes` | analyst |
| get | `/dashboard/summary`, `/dashboard/activity` | reader |
| get | `/attack`, `/search?q=`, `/system` | reader |
| get | `/cases`, `/cases/:id`, `/techniques/:id` | reader |
| get | `/groups`, `/groups/:id`, `/software/:id`, `/library` | reader |
| get | `/addresses`, `/addresses/:ip`, `/addresses/blocklist` | reader |
| get | `/incidents/:id/investigation` | reader |
| post | `/incidents/:id/investigation`, `/incidents/:id/verdict` | analyst |
| post, patch | `/incidents/:id/steps`, `/incidents/:id/steps/:step` | analyst |
| get | `/incidents/:id/report` | reader, markdown |
| get | `/imports` | reader |
| delete | `/imports/:source` | admin |
| get | `/live` | reader, server sent events |
| get, post, patch | `/accounts`, `/accounts/:id` | admin |
| post | `/accounts/:id/link` | admin |
| delete | `/accounts/:id/second-factor` | admin |
| get, delete | `/accounts/:id/sessions`, `/accounts/:id/sessions/:session` | admin |
| get | `/record`, `/record/check` | admin |
| get, post | `/webhooks` | admin |
| patch, delete | `/webhooks/:id` | admin |
| post | `/webhooks/:id/test` | admin |
| get | `/webhooks/:id/messages` | admin |

## security notes

passwords are kept as scrypt hashes, and session tokens, links and recovery codes only as sha256, so a copy of the database signs nobody in. a session is looked up on every request and ends after `AUTH_TTL_HOURS`. what an account may do is checked by the api, the console only leaves out buttons that would fail. the ingest token is compared in constant time, before anything of the report is read.

queries are parameterized and inputs are validated, so bad input gets a clear 400 rather than a database error. unexpected errors are logged on the server and the client only sees a generic message. the api sends standard security headers, only accepts requests from the configured origins, and listens on localhost unless told otherwise. if postgres goes away the api answers with 503 instead of crashing.

what is in a log was written by strangers too, so it stays text wherever it goes: in the console, in the csv file, where no cell starts a formula, and in the markdown file, where a user name cannot bring its own link or picture.

a webhook makes the api send something to an address that somebody typed in, from a place where the inside of the network can be reached. so only https is allowed, a redirect is not followed, and nothing goes to an address inside a network, whatever name leads there. this is checked for the very connection the message is sent over, so a name cannot lead somewhere else a moment later. of the answer only the status is shown. for a chat server of your own, `AEGORIA_WEBHOOK_ALLOW` opens its address, also for plain http. addresses and signing keys are encrypted in the database.

for people on other machines put https in front of the console. it is served over plain http, and passwords would travel readable.

## tests

```bash
npm test          # in backend: the api, against a real postgres
npm test          # in frontend: what ends up in files. needs node 22.18 or newer
npm run lint
npm run build
```

the api tests create databases of their own on the server from your `DB_` settings, with names that start with `aegoria_test`, and drop them again on the next run. they never touch the database named in `DB_NAME`.

## docker

`docker build --target api .` and `docker build --target web .` build the two halves. to run them together with everything else, use the compose file in the [organization repo](https://github.com/aegoria/.github).

## layout

```
backend/
  src/
    app.js         middleware and routes
    server.js      starts and stops the app
    config.js      reads and checks the environment
    auth.js        signing in, roles, ingest token
    db/            connection pool, database creation, transactions, the record
    lib/           passwords, codes, attempts, input validation, errors, live updates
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

`backend/data/attack.json` holds the techniques, defenses, campaigns, groups, software and the published reports behind them, from [mitre att&ck](https://attack.mitre.org) 20.1. it is built by `backend/scripts/build-attack.mjs` from one pinned release, checked against its sha256. att&ck may be used and shared with mitre's notice, which is in `backend/data/NOTICE.md` and on every page that shows it. left out are campaigns and groups without any technique, and C0062, C0064 and S9045.

## credits

built by jean-michel and linfeng, with database work by ansh, during silicon days 2026 at garageisep.
