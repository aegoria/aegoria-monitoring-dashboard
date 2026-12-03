# frontend

the aegoria console: react 19, typescript, vite. no ui framework, the whole design system is `src/styles.css`.

## run

```bash
npm install
npm run dev       # http://localhost:5173, /api is proxied to the backend
npm run build     # typecheck and build to dist/
npm run lint
npm run preview   # serve dist/, same proxy
```

| variable | when | default |
| :-- | :-- | :-- |
| `AEGORIA_API_TARGET` | dev and preview, where `/api` is proxied | `http://127.0.0.1:3001` |
| `VITE_API_URL` | build time, to call an api on another origin | `/api` |

## structure

| path | holds |
| :-- | :-- |
| `src/lib/api.ts` | fetch client, session storage, error type, sign out on 401 |
| `src/lib/auth.tsx` | auth context, checks a stored session with the api before rendering |
| `src/lib/useQuery.ts` | data hook with abort on change and reload, plus a debounce hook |
| `src/lib/format.ts` | utc dates, numbers, labels, safe csv |
| `src/lib/types.ts` | every api shape |
| `src/components/` | shell and navigation, charts, shared ui (severity, drawer, pager, states) |
| `src/pages/` | overview, alerts, logs, devices, reports, report detail, system, login |

filters live in the url, so a filtered view can be bookmarked or shared, and the devices page links straight into a machine's logs and alerts.
