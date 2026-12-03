# database

postgres schema and demo data for the aegoria dashboard.

## files

| file | what it is |
| :-- | :-- |
| `schema.sql` | the schema. idempotent, the api applies it on every start, and it migrates databases made by older versions in place |
| `seed_data.sql` | demo users, logs, alerts and reports. **truncates every table first**, stored pipeline reports included |
| `generate_seed.py` | regenerates `seed_data.sql` with fresh random data |

## tables

```mermaid
erDiagram
    reports ||--o{ audit_logs : "report_id"
    reports ||--o{ alerts : "report_id"
    audit_logs ||--o{ alerts : "audit_id"
    users |o--o{ audit_logs : "user_id"

    reports {
        int id
        text report_name
        timestamp generated_at
        int risk_score
        text risk_level
        jsonb payload
    }
    audit_logs {
        int id
        text machine_id
        text event_type
        text event_message
        timestamp event_time
        text severity
    }
    alerts {
        int id
        float anomaly_score
        text alert_type
        text severity
        text status
        timestamp created_at
        timestamp updated_at
    }
    users {
        int id
        text username
        text email
        text role
    }
```

| detail | why |
| :-- | :-- |
| `event_message` holds json as text | older rows may be plain text, so queries read it through `try_jsonb()`, which returns null instead of failing |
| `alerts.status` is `open`, `acknowledged` or `resolved` | enforced by a check constraint |
| deleting a report deletes its logs and alerts | `on delete cascade` on both `report_id` columns |
| all timestamps are utc | the api pins every session to utc |
| the database is utf8 | the api creates it from `template0` so arrows and accents survive |

## use

```bash
npm run db:seed                       # from the repo root: load demo data, then re-apply the schema
python database/generate_seed.py      # write a new seed_data.sql
```
