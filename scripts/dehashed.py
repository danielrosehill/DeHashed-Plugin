#!/usr/bin/env python3
"""DeHashed v2 API client: breach search, free password-hash check, account info.

Standard library only. Run with `python3 -I`. The API key comes from the environment
(DEHASHED_API_KEY), normally injected by `with-secrets` from Infisical.

Subcommands
  info                         credits and search-subscription status (free)
  search QUERY [QUERY ...]     exact-match breach search; 1 credit per request (page)
  search --selectors FILE [--only SUBJECT]
                               build queries from a selectors file (see below)
  password [--selectors FILE [--only SUBJECT]]
                               free check: is this password in DeHashed's corpus?
                               Reads passwords one per line from stdin, or *_PASSWORD_*
                               lines from the selectors file. Only the SHA-256 hash
                               leaves the machine; the password is never printed.

Selectors file (keep it out of git): KEY=value lines, KEY = <SUBJECT>_<KIND>[_<label>].
  KIND is one of EMAIL, USERNAME, PHONE, NAME, ADDRESS, PASSWORD (anything else, e.g.
  DOB or SSN, is skipped on purpose: never send those to a breach API).
  e.g.  ALICE_EMAIL_WORK=alice@example.edu   BOB_ADDRESS_HOME=12 Main Street

Search output (raw PII) goes to --out (default ./findings), one set per query:
  <slug>_FULL.json  <slug>_readable.txt  <slug>_distinct_passwords.txt  <slug>_summary.md
The summary has counts and breach names only, but still names the query: review before
committing anything.

API facts verified against app.dehashed.com/documentation/api on 2026-11-10:
  POST https://api.dehashed.com/v2/search            header Dehashed-Api-Key
       body {query, page, size<=10000, wildcard, regex, de_dupe}; page*size <= 50000
       401 = no search subscription; 403 = insufficient credits; 429 = >20 req/s
  POST https://api.dehashed.com/v2/search-password   body {sha256_hashed_password}
       -> {"results_found": N}; free, no subscription needed
  GET  https://api.dehashed.com/v2/info/user         -> search_access, search_credits, whois_credits
  Entries carry database_name but NO breach or date-added date.
Learned in earlier audits (2026-08):
  * Unquoted field:value is tokenised: one email query matched 679k unrelated records.
    exactify() quotes the value.
  * Several fields in one query are OR-ed, not AND-ed. Correlate client-side.
"""
import argparse, hashlib, json, os, re, sys, time, urllib.error, urllib.request
from collections import Counter

API = "https://api.dehashed.com/v2"
FIELDS = {"EMAIL": "email", "USERNAME": "username", "PHONE": "phone",
          "NAME": "name", "ADDRESS": "address", "PASSWORD": "password"}
PAGE_SIZE = 10000   # max allowed; one request usually covers a whole exact-match query
MAX_PAGES = 5       # 5 x 10,000 = API ceiling of 50,000 results per query


def key():
    k = os.environ.get("DEHASHED_API_KEY") or os.environ.get("DEHASHED_KEY")
    if not k:
        sys.exit("DEHASHED_API_KEY is not set. Run under `with-secrets` (Infisical).")
    return k


def call(path, body=None):
    req = urllib.request.Request(
        f"{API}/{path}", method="POST" if body is not None else "GET",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Dehashed-Api-Key": key()})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        msg = e.read().decode(errors="replace")[:300]
        hint = {401: "no search subscription (credits alone are not enough)",
                403: "insufficient credits", 429: "rate limited (>20 req/s)"}.get(e.code, "")
        sys.exit(f"HTTP {e.code} from /{path}: {msg} {('-> ' + hint) if hint else ''}")


def val(e, k):
    v = e.get(k)
    if isinstance(v, list):
        return " / ".join(str(x) for x in v if x)
    return str(v) if v else ""


def exactify(q):
    """Quote the value so DeHashed matches it exactly instead of tokenising it.
    Values already quoted, parenthesised or containing * are left alone."""
    if ":" not in q:
        return f'email:"{q}"' if "@" in q else f'"{q}"'
    field, _, value = q.partition(":")
    value = value.strip()
    if value and value[0] not in '"(' and "*" not in value:
        value = f'"{value}"'
    return f"{field.strip()}:{value}"


def load_selectors(path, only=None):
    """Return [(var, kind, value)] from a KEY=value selectors file."""
    out = []
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        var, _, value = line.partition("=")
        var, value = var.strip(), value.strip().strip('"')
        parts = var.split("_")
        if len(parts) < 2 or not value:
            continue
        subject, kind = parts[0], parts[1]
        if only and subject != only.upper():
            continue
        if kind not in FIELDS:
            print(f"  skipping {var}: {kind} is not a breach-query selector (by design)",
                  file=sys.stderr)
            continue
        out.append((var, kind, value))
    return out


def pull(query):
    entries, total, balance = [], None, None
    for page in range(1, MAX_PAGES + 1):
        data = call("search", {"query": query, "page": page, "size": PAGE_SIZE,
                               "wildcard": False, "regex": False, "de_dupe": True})
        total, balance = data.get("total"), data.get("balance")
        ents = data.get("entries") or []
        entries.extend(ents)
        print(f"  page {page}: +{len(ents)} ({len(entries)}/{total})  credits left={balance}")
        if not ents or len(entries) >= (total or 0):
            break
        time.sleep(0.5)
    return entries, total, balance


def write(out, query, entries, total, balance):
    os.makedirs(out, exist_ok=True)
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", query).strip("_")
    base = os.path.join(out, slug)
    json.dump({"query": query, "total": total, "collected": len(entries),
               "entries": entries}, open(f"{base}_FULL.json", "w"), indent=2)

    lines = [f"# {query}", f"# records: {len(entries)} (total reported: {total})", ""]
    for e in sorted(entries, key=lambda e: val(e, "database_name").lower()):
        row = f"[{val(e, 'database_name') or '?'}]  user={val(e, 'username')}  pass={val(e, 'password')}"
        if val(e, "hashed_password") and not val(e, "password"):
            row += f"  hash={val(e, 'hashed_password')}"
        extra = "  ".join(f"{k}={val(e, k)}" for k in
                          ("email", "name", "address", "phone", "ip_address", "dob") if val(e, k))
        lines.append(row + (f"  | {extra}" if extra else ""))
    open(f"{base}_readable.txt", "w").write("\n".join(lines) + "\n")

    pws = sorted({x for e in entries for x in (e.get("password") or []) if x})
    open(f"{base}_distinct_passwords.txt", "w").write("\n".join(pws) + "\n")

    dbs = Counter(val(e, "database_name") or "?" for e in entries)
    s = [f"# DeHashed exposure summary: `{query}`", "",
         f"- Records: **{len(entries)}** (total reported: {total})",
         f"- Distinct sources (database_name): **{len(dbs)}**",
         f"- Distinct plaintext passwords: **{len(pws)}**",
         f"- Records with plaintext password: {sum(1 for e in entries if val(e, 'password'))}; "
         f"hashed only: {sum(1 for e in entries if val(e, 'hashed_password') and not val(e, 'password'))}",
         f"- Credits left after this query: {balance}", "",
         "DeHashed gives no breach dates. To find recent breaches, look up each source "
         "below (e.g. on haveibeenpwned.com) and compare its date.", "",
         "## Sources by record count", ""]
    s += [f"- {db}: {n}" for db, n in dbs.most_common()]
    open(f"{base}_summary.md", "w").write("\n".join(s) + "\n")
    print(f"  wrote {base}_{{FULL.json,readable.txt,distinct_passwords.txt,summary.md}}")
    if total and len(entries) < total:
        print(f"  WARNING: collected {len(entries)} of {total}; the query is too broad, narrow it")
    return len(entries), len(dbs)


def cmd_info(_):
    print(json.dumps(call("info/user"), indent=2))


def cmd_search(a):
    raws = list(a.queries)
    if a.selectors:
        raws += [f"{FIELDS[k]}:{v}" for _, k, v in load_selectors(a.selectors, a.only)]
    if not raws:
        sys.exit("Nothing to search: pass queries or --selectors FILE.")
    info = call("info/user")
    print(f"search_access={info.get('search_access')} search_credits={info.get('search_credits')}"
          f" queries={len(raws)} (>= {len(raws)} credits)")
    if not info.get("search_access"):
        sys.exit("No search subscription: /v2/search will return 401. Renew at dehashed.com first.")
    if a.dry_run:
        for r in raws:
            print("  would run:", exactify(r))
        return
    rows = []
    for raw in raws:
        q = exactify(raw)
        print(f"\n===== {q} =====")
        entries, total, balance = pull(q)
        rows.append((q, *write(a.out, q, entries, total, balance)))
    print("\nquery\trecords\tsources")
    for q, n, d in rows:
        print(f"{q}\t{n}\t{d}")


def cmd_password(a):
    if a.selectors:
        items = [(var, v) for var, k, v in load_selectors(a.selectors, a.only) if k == "PASSWORD"]
    else:
        items = [(f"stdin#{i}", l.rstrip("\n")) for i, l in enumerate(sys.stdin, 1) if l.strip()]
    if not items:
        sys.exit("No passwords given (pipe them on stdin, one per line, or use --selectors).")
    results = []
    for label, pw in items:
        h = hashlib.sha256(pw.encode("utf-8")).hexdigest()
        n = call("search-password", {"sha256_hashed_password": h}).get("results_found")
        results.append({"label": label, "results_found": n, "exposed": bool(n)})
        time.sleep(0.2)
    print(json.dumps(results, indent=2))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info").set_defaults(fn=cmd_info)
    s = sub.add_parser("search")
    s.add_argument("queries", nargs="*")
    s.add_argument("--selectors"); s.add_argument("--only")
    s.add_argument("--out", default="findings")
    s.add_argument("--dry-run", action="store_true", help="check access and list queries; spend nothing")
    s.set_defaults(fn=cmd_search)
    w = sub.add_parser("password")
    w.add_argument("--selectors"); w.add_argument("--only")
    w.set_defaults(fn=cmd_password)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
