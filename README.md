# DeHashed (private Claude Code plugin)

Skills for the [DeHashed](https://dehashed.com) v2 API.

- `breach-search`: exact-match breach search by email, username, phone, name, address
  or password. 1 credit per request and needs a search subscription.
- `password-check`: is this password in breach data? Free; only the SHA-256 hash is sent.

Both use [`scripts/dehashed.py`](scripts/dehashed.py) (standard library only), which also has
`info` (subscription and credit status, free). The key is `DEHASHED_API_KEY`: export it, or prefix the commands below with your
secrets wrapper (e.g. `op run --`, `infisical run --`).

```sh
python3 -I scripts/dehashed.py info
python3 -I scripts/dehashed.py search --dry-run --selectors selectors.local.env
printf '%s\n' "$PW" | python3 -I scripts/dehashed.py password
```

The API facts (endpoints, limits, the missing breach dates) are in the script's docstring,
verified 2026-11-10. Live-tested 2026-11-10: `info` and `password` OK. `search` is not yet
tested live because the account had no search subscription (428 credits, `search_access: false`).

Install: `claude plugins install dehashed@danielrosehill`
