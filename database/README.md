## database

the postgres schema and sample data for the dashboard.

- `schema.sql` is the schema. the api runs it every time it starts. it only creates what's missing and upgrades tables made by older versions, so running it repeatedly is safe.
- `seed_data.sql` is sample data: users, events, alerts and reports. it empties the tables it fills before loading, and with them all stored pipeline reports. accounts and the record stay.
- `generate_seed.py` writes a fresh `seed_data.sql` with new random data.

## tables

```mermaid
erDiagram
    reports ||--o{ audit_logs : report_id
    reports ||--o{ alerts : report_id
    reports |o--o{ incidents : report_id
    incidents |o--o{ alerts : incident_id
    incidents ||--o{ incident_notes : incident_id
    audit_logs ||--o{ alerts : audit_id
    users |o--o{ audit_logs : user_id
    accounts ||--o{ sessions : account_id
    accounts ||--o{ recovery_codes : account_id
```

`reports` holds one row per pipeline run or live session, with the risk score and level as columns and the whole report as jsonb.

`audit_logs` holds individual events. `event_message` is json stored as text, because some older rows are plain text. queries read it through `try_jsonb()`, which returns null for anything that isn't valid json instead of failing the query.

`alerts` holds alerts with a severity and a status, which is one of `open`, `acknowledged` or `resolved`. each alert points to the event it came from and, for pipeline alerts, to its report.

`incidents` holds groups of related findings, with a status that is one of `open`, `investigating`, `resolved` or `dismissed`. `report_id` is the last report it appeared in. the findings themselves are in `payload`.

`incident_notes` is the history of an incident: notes and status changes, by whom and when. rows are only ever added.

`event_key`, `alert_key`, `incident_key` and `report_key` hold the ids the engine and the ai service assigned. they are unique, which is what keeps data from being stored twice. rows from older versions have none.

`accounts` holds the people who can sign in, with a role that is one of `reader`, `analyst` or `admin`. the one with `from_environment` set follows `ADMIN_USERNAME` and `ADMIN_PASSWORD` in the api's settings, on every start. passwords are scrypt hashes, and `totp_secret` is encrypted with a key made from `AUTH_SECRET`.

`sessions` holds who is signed in where. there and in `recovery_codes` and `accounts.link_hash` only the sha256 of a token is kept, so a copy of the database signs nobody in.

`stopped_sign_ins` holds sign ins that had the right password and then a wrong code or none, until their owner says it was them or the password is another one.

`record_entries` says who did what. triggers number the entries and seal each one together with the one before it, and refuse to change or delete any. so entries go in through `record_add()` and nothing else.

`users` comes from the original schema and is only used by the sample data. it has nothing to do with signing in.

deleting a report also deletes its events and alerts, but not its incidents. timestamps are stored and returned in utc, and the database is created with utf8 encoding.

## commands

```bash
npm run db:seed                    # from the repo root
python database/generate_seed.py   # regenerate the sample data
```
