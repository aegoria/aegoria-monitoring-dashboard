## list of features

everything the dashboard does, grouped by topic. for how it works step by step, see [WALKTHROUGH.md](WALKTHROUGH.md).

## storing reports

- the pipeline sends each report to `POST /reports` with a shared token
- one transaction saves the report, its events, its incidents and its alerts, or nothing at all
- the full report is kept, so every past run can be opened again exactly as it was
- the engine's ids are used as keys, so analyzing the same log twice adds nothing
- a live report is one row that keeps being updated, not a new report every second
- your decisions are yours: new data never changes an incident's status, except that a resolved incident opens again if it gets new findings
- the database and its tables are created on first start, and older databases are upgraded in place

## the console, page by page

### overview

- the latest risk score, its trend over recent reports, and the ai verdict
- activity over the last two weeks, with serious events marked
- open alerts by severity, and the active incidents
- when it is empty, it tells you the command that brings data in

### incidents

- each incident is a whole attack: how far it got, a timeline, the log lines that prove it, what to do, and what the ai model thinks
- filter by status, severity, source, technique or device, and search by title, address or user
- resolve, dismiss or reopen, and resolving or dismissing closes the incident's alerts too
- notes, with a history of who did what and when
- download the whole incident as a markdown report
- background guessing is left out of the list unless you ask for it

### investigate

- one click starts an investigation and does the first hour of work from the stored logs
- did anyone get in, and from which address
- had that account used that address before, and did it keep using it afterwards
- where each account usually logs in from
- what happened in the 24 hours after
- which other incidents share an address, an account or a host
- a first opinion (real attack, false alarm or expected activity) with its reasons
- what real attackers who did the same went on to do, and whether this system would notice
- a checklist built from the advice, where you can add steps and every tick is recorded with who did it
- a verdict at the end, which closes the incident

### alerts

- every single finding, plus events only the ai model objected to, with its reasons
- filter by status and severity, and search
- acknowledge or resolve them, or open one in a side panel
- export the whole list as csv, with nothing in it that a spreadsheet would run

### techniques, cases, groups and library

- everything found, sorted into the stages of the mitre att&ck matrix
- a page for each technique: what it is, how to defend against it, which real attacks and groups used it
- 54 real attacks told step by step, showing which steps this system would recognize
- 174 groups with their techniques, their tools, and how many of those techniques were seen here
- pages for 841 pieces of malware and tools
- 1,699 published reports by security companies, governments and researchers, searchable and linked to the original

### addresses

- every address that logged in or tried to, the ones that got in first
- which accounts each one tried, when, and which incidents it belongs to
- a blocklist to download: addresses that kept failing and never got in, plus those of confirmed attacks

### logs, devices and reports

- every stored event, filtered by device, type and severity, with a detail view
- every machine seen, with links to its logs and alerts
- every pipeline run, with its full analysis, its timeline and a json download

### system

- how many events a day each log brings, so one that floods the others can be found
- whether the engine, the ai service and the database are up
- the health of the ai model: what it learned from, and whether it still recognizes known attacks
- the list of imported logs, with a button to take each one out again
- where the outside data comes from, and its licence

### team and your account

- everybody has an account of their own: readers see everything, analysts work on incidents and alerts, admins also look after accounts and imports
- an admin adds somebody and gets a link to send them. it works once, and behind it they choose their own password
- a second factor for whoever wants one: codes from an authenticator app, and eight recovery codes for when the phone is gone
- when a right password was not followed by a right code, its owner is asked whether that was them, and admins see it without looking for it
- see where you are signed in, and end what you left open somewhere. admins can do that for everybody
- a changed role, a disabled account or an ended session counts at once
- the record lists who did what: sign ins and failed tries, and every change to accounts, incidents, alerts, webhooks and imports, searchable
- the record can only grow. a check shows whether somebody changed it in the database, and a seal to keep elsewhere shows whether its end was cut off
- the account from the server's settings is an admin and always works, so nobody can be locked out for good

### webhooks

- incidents can be announced in a chat or to a program of your own, from the severity you choose on
- told once each: an incident that is new, got worse, goes on after it was resolved, or comes back after a week
- several at once are one message, and there is a pause before the next one
- what does not arrive is sent again for two days, always with the same id
- every message is signed together with the time, so the other side can tell it is real and not an old one
- a test says at once whether an address works, and what is wrong with it
- a page for admins has all of them with what was sent, and the menu shows when something does not arrive

## getting around

- press `/` or ctrl k anywhere to search incidents, alerts, devices, addresses, cases and groups
- filters live in the address bar, so a filtered view can be bookmarked or sent to someone
- the console updates by itself while an attack is going on
- each browser tab is named after its page
- a missing record or a wrong link shows a clear "not found" page with a way back
- if a page ever crashes, the rest of the console keeps working
- it works on a phone as well as on a big screen

## design and accessibility

- dark, monochrome and on a fixed grid, with numbers in a monospace font
- the only colour is severity: one red that gets brighter as things get worse
- severity always comes with tick marks and a word, so it reads for colour blind users and in print
- every row can be opened with the keyboard, and a "skip to content" link jumps past the menu

## security

- everything except the health check needs a sign in. sessions end when the tab closes, and on the server when you sign out
- the api checks what each role may do on every request. a test calls every endpoint as a stranger, a reader and an analyst
- passwords are kept as scrypt hashes, session tokens and links as sha256, and second factors encrypted
- wrong passwords are counted for the place they come from and never for the account alone, so a stranger cannot lock a colleague out
- somebody with a stolen password can guess at ten codes in six hours, which is about a 4% chance in a year
- the report token is compared in constant time, before any of the report is read
- every query is parameterized and every input is checked, so bad input gets a clear message
- standard security headers, a fixed list of allowed origins, and localhost only unless told otherwise
- if postgres goes away, the api answers that it is unavailable instead of crashing
- webhooks cannot be used to look around inside the network, not with a redirect or a name that changes its address either
- the live update channel only says that something changed, no data goes through it

## for developers

- every endpoint is described in `backend/swagger-help.yaml`, and a test notices when one is missing there
- the api tests run against a real postgres, in databases of their own
- type checks, lint and a build run on every pull request
- `npm run db:seed` loads sample data
- docker targets for the api and the console
- `backend/scripts/build-attack.mjs` rebuilds the att&ck data from one pinned release, checked against its checksum
