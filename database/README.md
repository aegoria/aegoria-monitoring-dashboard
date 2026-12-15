## database

the postgres schema and sample data for the dashboard.

- `schema.sql` is the schema. the api runs it every time it starts. it only creates what's missing and upgrades tables made by older versions, so running it repeatedly is safe.
- `seed_data.sql` is sample data: users, events, alerts and reports. it empties every table before loading, including stored pipeline reports.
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
```

`reports` holds one row per pipeline run or live session, with the risk score and level as columns and the whole report as jsonb.

`audit_logs` holds individual events. `event_message` is json stored as text, because some older rows are plain text. queries read it through `try_jsonb()`, which returns null for anything that isn't valid json instead of failing the query.

`alerts` holds alerts with a severity and a status, which is one of `open`, `acknowledged` or `resolved`. each alert points to the event it came from and, for pipeline alerts, to its report.

`incidents` holds groups of related findings, with a status that is one of `open`, `investigating`, `resolved` or `dismissed`. `report_id` is the last report it appeared in. the findings themselves are in `payload`.

`incident_notes` is the history of an incident: notes and status changes, by whom and when. rows are only ever added.

`event_key`, `alert_key`, `incident_key` and `report_key` hold the ids the engine and the ai service assigned. they are unique, which is what keeps data from being stored twice. rows from older versions have none.

`users` comes from the original schema and is only used by the sample data. sign in is configured through the api's environment, not this table.

deleting a report also deletes its events and alerts, but not its incidents. timestamps are stored and returned in utc, and the database is created with utf8 encoding.

## commands

```bash
npm run db:seed                    # from the repo root
python database/generate_seed.py   # regenerate the sample data
```
