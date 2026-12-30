# Vue / Nuxt checklist

- `v-html`, `innerHTML` or a runtime template built from user data (XSS).
- `:href` / `:src` from user data without blocking `javascript:` URLs.
- Route guards and hidden buttons are not authorization: the server must check.
- Tokens in `localStorage`; secrets in `VITE_*`, `VUE_APP_*` or Nuxt `runtimeConfig.public` ship to every visitor.
- Nuxt server routes (`server/api`, `server/routes`, server middleware): authentication, ownership, input validation,
  SSRF from `$fetch` with a user URL.
- State shared between users in server rendering: module-level variables, a shared `useState` key or cached payload.
- `useFetch` / `asyncData` returning whole records to the client.
- Production source maps and Vue devtools left on.
