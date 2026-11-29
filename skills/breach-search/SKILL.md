---
name: breach-search
description: Search DeHashed breach data for an email, username, phone, name or address (exact match, credit-aware). Was X in a data breach/leak?
---

# DeHashed breach search

Exact-match search of DeHashed's breach corpus via `scripts/dehashed.py search`.
Costs 1 search credit per request; needs an active DeHashed **search subscription**
(credits alone return HTTP 401).

> The script needs `DEHASHED_API_KEY` in the environment; if the user injects secrets with a wrapper, prefix `python3` with it.

## Inputs

- Selectors: `field:value` queries (`email:`, `username:`, `phone:`, `name:`,
  `address:`, `password:`), or a selectors file of `<SUBJECT>_<KIND>[_label]=value`
  lines (KIND = EMAIL, USERNAME, PHONE, NAME, ADDRESS, PASSWORD). A bare email works too.
- Output directory for raw results (default `./findings` in the current project).

## Steps

1. Locate the script. In an installed plugin it is `${PLUGIN_ROOT}/scripts/dehashed.py`.
   Otherwise fetch it once:
   `mkdir -p ${WORKSPACE:dehashed}/bin && gh api repos/danielrosehill/DeHashed-Plugin/contents/scripts/dehashed.py -H "Accept: application/vnd.github.raw" > ${WORKSPACE:dehashed}/bin/dehashed.py`
2. Check access and plan, spending nothing:
   `python3 -I <script> search --dry-run --selectors <file>` (or queries).
   If it reports no search subscription, stop and tell the user to renew; don't retry.
3. Tell the user the number of queries (= minimum credits) before a run of more than ~10.
4. Run: `python3 -I <script> search --selectors <file> [--only SUBJECT] --out <dir>`.
   Prefer a selectors file to putting someone's identifiers on the command line.
5. Report from `<slug>_summary.md`: records, sources, plaintext-password counts.
   Read `_readable.txt` for detail. Never paste plaintext passwords into chat unless asked.

## Data storage

Raw results (other people's PII) go only to `--out`, which must be gitignored in the
calling project. The skill writes nothing else, except the fetched script under
`${WORKSPACE:dehashed}/bin/`.

## Notes

- Values are auto-quoted: unquoted `email:a@b.com` is tokenised and once matched
  679k unrelated records. Wildcard/regex are off.
- Several selectors are OR-ed, never AND-ed: one query per selector, correlate afterwards.
- Page size is 10,000 (the max), so an exact query normally costs 1 credit. Ceiling: 50,000 results.
- **No dates.** Entries have `database_name` but no breach or index date. To find recent
  compromises, map each source to its breach date (e.g. haveibeenpwned.com) and compare.
- Never search SSN or DOB. The script skips those selector kinds on purpose.
- Rate limit is 20 req/s; 429 means slow down.
- `python3 -I <script> info` shows `search_access` and credit balance for free.
