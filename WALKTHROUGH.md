created, written and tested by **Anshuman Krishna YADAV** and **Orlando KODJO**.

## aegoria-monitoring-dashboard walkthrough

where aegoria's results live and get worked on: an api that stores every report in postgres, and a console in the browser to read and act on them.

## 1. run it

```bash
cd backend && npm install && cp .env.example .env   # set the DB_ values, ADMIN_PASSWORD and the token
npm start                                           # the api on http://localhost:3001
cd ../frontend && npm install && npm run dev        # the console on http://localhost:5173
npm test                                            # in backend: the api tests, on a real postgres
```

the simplest way is `./aegoria up` from the [organization repo](https://github.com/aegoria/.github), which starts this together with the engine and the ai model. sign in as `admin` with `ADMIN_PASSWORD` from `.env`, and add the others on the **team** page.

![an investigation](docs/investigation.png)

## 2. the two halves

```mermaid
flowchart LR
    pipeline[pipeline<br/>ai-model] -- report, with a token --> api[api<br/>node, express]
    api --> db[(postgres)]
    console[console<br/>react] -- "sign in, read, act" --> api
    api -- "live: something changed" --> console
    attack[(att&ck data<br/>backend/data)] --> api
```

| half | folder | built with | job |
| :-- | :-- | :-- | :-- |
| api | `backend/` | node, express, postgres | stores reports, answers the console, runs the investigation checks |
| console | `frontend/` | react, typescript, vite | every page you see |

## 3. how a report is stored

the pipeline sends one json report. the api checks the token first, then splits the report into tables:

| table | holds | one row is |
| :-- | :-- | :-- |
| `reports` | every pipeline run | one run |
| `audit_logs` | events | one log line, with its address, account and outcome |
| `alerts` | findings and the model's objections | one alert |
| `incidents` | whole attacks | one incident, with its findings inside |
| `incident_notes` | the history of an incident | a note, a status change, a tick, a verdict |
| `investigation_steps` | the checklist | one step, and who did it when |

four more are about the people who work with it: `accounts`, `sessions`, `recovery_codes` and `record_entries`, which says who did what. and three are about webhooks: `webhooks`, the `webhook_messages` that were sent, and `webhook_news`, what each of them was told already.

every item comes with an id the engine computed from its content. the api uses those ids to **skip what it already has**, so the same log sent twice, or followed live, never shows up twice. when an attack grows, its incident is updated, not duplicated.

when something is stored, the api tells every open console through a live connection, and the page reloads only what changed.

## 4. the pages

| page | shows | good for |
| :-- | :-- | :-- |
| overview | risk score, two weeks of activity, open incidents | the first look of the day |
| incidents | every attack, worst first, background kept apart | knowing what needs work |
| incident | how far it got, timeline, log lines, advice, ai view, similar real attacks | understanding one attack |
| alerts | single findings, also those only the model raised | the details |
| techniques | everything found, by att&ck stage | seeing the big picture |
| cases | 54 real attacks, step by step | learning what comes next |
| groups | 174 groups behind real attacks | reading about who does this |
| library | 1,699 published reports | going to the original source |
| addresses | everyone who logged in or tried | following one attacker |
| logs, devices, reports | raw events, machines, runs | digging deeper |
| system | services, model health, how much each log brings, imports, data sources | checking that everything runs |
| team | accounts, roles, sessions, and the record of who did what. for admins | knowing who can do what, and who did |
| webhooks | which chats and programs are told about incidents, and what arrived. for admins | hearing of an attack without the console open |
| your account | your password, second factor and sessions. behind your name | looking after your own access |

press `/` anywhere to search. filters live in the address bar, so a filtered view can be bookmarked or sent.

## 5. investigate, in detail

the button on an incident page calls `POST /incidents/:id/investigation`. that:

1. assigns the incident to you and sets it to investigating
2. turns the incident's advice into a checklist
3. runs the checks below, every time the page loads, so new logs are included

| check | the question in sql, roughly |
| :-- | :-- |
| did anyone get in? | logins that worked from the incident's addresses |
| known before? | for each of those, earlier logins of the same account from the same address |
| known after? | later logins of the same account from the same address |
| usual places | the addresses each account used most before the incident |
| afterwards | what those accounts and addresses did in the next 24 hours, and on which other hosts |
| connected | other incidents with the same address, the same account on the same host, or the same host that week |
| what comes next | techniques that similar real attacks and groups used in later stages, and whether this system could see them |

then a **first opinion**, with plain rules:

| what the checks found | opinion |
| :-- | :-- |
| nobody got in, and nothing ran on the host | expected activity: block them if they keep coming |
| nobody got in, but something ran on the host | real attack: find out who did it |
| a new address got in and went further, or spread to other hosts | real attack: contain first |
| the account uses that address, before or after, and nothing else happened | false alarm: probably the owner mistyped |
| anything else | not clear: ask the owner of the account |

you close it with a verdict: real attack, false alarm or expected activity. every tick, verdict and status change goes into the history, with who and when. `GET /incidents/:id/report` writes the whole story as a markdown file.

code: `backend/src/services/investigationService.js` and `frontend/src/components/investigation.tsx`.

## 6. the real attack data

`backend/data/attack.json` (about 2.4 mb) holds mitre att&ck 20.1: 706 techniques, 44 defenses, 54 cases, 174 groups, 841 tools and malware, and 1,699 published reports.

- it is built by `backend/scripts/build-attack.mjs` from one fixed release, checked against its sha256
- att&ck may be used and shared with mitre's notice, which is on every page that shows it and in `backend/data/NOTICE.md`
- the api reads it once and keeps it in memory: `backend/src/services/caseService.js`

## 7. safety

| what | how |
| :-- | :-- |
| accounts | everybody has their own, as reader, analyst or admin. the api checks the role on every request, the console only leaves out buttons that would fail |
| passwords | chosen by their owner behind a link that works once, and kept as scrypt hashes. an admin never sees one |
| guessing | 5 wrong passwords for one account and 20 in all from one place, then it waits up to 15 minutes. never counted for the account alone, so a stranger cannot lock a colleague out |
| second factor | codes from an authenticator app, and eight recovery codes for when the phone is gone. ten wrong codes within six hours, then it waits |
| a stolen password | a right password without a right code is shown to the owner, who can say "that was me", and to every admin |
| sessions | looked up on every request, so ending one or disabling somebody counts at once |
| the record | who did what. the database refuses to change or delete an entry, and each is sealed together with the one before it |
| webhooks | signed, with the time. never to an address inside the network, unless the server's settings open it |
| reports in | a separate token, checked before anything is read |
| queries | always with parameters, never glued together from input |
| input | checked, bad input gets a clear 400, not a crash |
| errors | details stay on the server, the browser sees a short message |
| network | only the configured origins, localhost unless told otherwise |
| database down | the api answers 503 and keeps running |

## 8. explaining it in one minute

1. the pipeline sends a report. the api stores it in postgres and skips anything it already has.
2. the console shows it live: one incident per attack, with the proof.
3. investigate answers the first questions from the logs and suggests a verdict with reasons.
4. real attack data from mitre shows what similar attackers did next, and who they were.
5. everything a person does is recorded under their name, and an incident with its whole history can be downloaded as a report.

## 9. files worth knowing

```
backend/
  src/app.js                  middleware and routes
  src/auth.js                 signing in and roles
  src/routes/                 one file per part of the api
  src/services/               the sql behind each part
    reportService.js          storing a report
    incidentService.js        incidents, status, notes
    investigationService.js   the checks, opinion, checklist, verdict, report file
    caseService.js            att&ck: cases, groups, software, library
    addressService.js         addresses and the blocklist
    accountService.js         accounts, passwords, links
    sessionService.js         who is signed in where
    recordService.js          who did what, and the check that nobody changed it
    webhookService.js         what is news, and sending it until it arrives
  data/attack.json            the att&ck data
  test/                       run against a real postgres
database/schema.sql           every table, applied on start
frontend/src/
  pages/                      one file per page
  components/                 layout, charts, investigation panel
  lib/                        api client, types, formatting
  styles.css                  all the styling
docs/                         the screenshots
```
