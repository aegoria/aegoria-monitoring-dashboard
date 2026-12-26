## frontend

the aegoria console, written in react and typescript and built with vite. there's no component library; all the styling is in `src/styles.css`.

```bash
npm install
npm run dev       # http://localhost:5173
npm run build
npm run lint
npm test          # needs node 22.18 or newer
npm run preview
```

the dev and preview servers forward `/api` to the backend at `http://127.0.0.1:3001`. set `AEGORIA_API_TARGET` to forward somewhere else, or set `VITE_API_URL` at build time if the built app should call an api on another address directly.

## where things are

- `src/lib/` has the api client, sign in handling, a small data loading hook, date and number formatting, and the types for every api response
- `src/components/` has the page shell, the charts and shared pieces such as the severity label, side panel and pager
- `src/pages/` has one file per page

the session token is kept in session storage, so closing the tab signs you out. any 401 from the api sends you back to the sign in page.
