---
name: password-check
description: Check if a password appears in DeHashed breach data (free; only its SHA-256 hash is sent). Is this password leaked/compromised?
---

# DeHashed password exposure check

Uses `POST /v2/search-password`, which is **free and needs no subscription**. The
password is hashed locally (SHA-256); only the hash is sent. The answer is a count of
breach records containing that password, not who used it.

> The script needs `DEHASHED_API_KEY` in the environment; if the user injects secrets with a wrapper, prefix `python3` with it.

## Inputs

- One or more passwords, from a file or a selectors file (`<SUBJECT>_PASSWORD_<label>=...`).

## Steps

1. Locate the script as in the `breach-search` skill (`${PLUGIN_ROOT}/scripts/dehashed.py`,
   or fetched to `${WORKSPACE:dehashed}/bin/dehashed.py`).
2. Never put a password on the command line (shell history, `ps`). Use one of:
   - `python3 -I <script> password --selectors <file> [--only SUBJECT]`
   - `python3 -I <script> password < <file-with-one-password-per-line>`
   - For a password the user types in chat: write it to a temp file with mode 600, pipe
     it in, then delete the file.
3. Report each label with `results_found`. Any count above 0 means the password is in
   circulation: it must not be used anywhere, and every account that shares it needs a
   new unique password and 2FA.

## Notes

- The output never contains the password, only the label and count.
- A count of 0 means "not in DeHashed's corpus", not "safe".
- To find which accounts used it, a credit-costing `breach-search` with
  `password:<value>` is needed. That sends the plaintext, so ask the user first.
