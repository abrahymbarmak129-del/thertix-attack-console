# Thertix attack console

A single-page console for firing inert, representative attack payloads at the Thertix /
Sentinel WAF, with a dashboard that shows each decision as it arrives.

Open `index.html`. There is no build step and no dependency. Two modes are read from the
target field.

## What is here

- `index.html` - the page and its styles.
- `engine.js` - the Sentinel rule engine and the mock gateway, ported rule-for-rule from
  `gateway/defense/waf.js` and the request order in `gateway/defense/server.js` in
  [sentinel](https://github.com/abrahymbarmak129-del/sentinel).
- `app.js` - the console: the 14 attacks, the two modes, the dashboard.

## The two modes

**mock** (default) - the target field holds `mock://sentinel-in-page` (or is empty). The
page fires at the mock gateway that runs inside it. No request leaves the tab, no traffic
reaches any host, and the counters are this session in your browser.

**live** - the target field holds the http(s) address of a gateway you run yourself, for
example `http://127.0.0.1:8600`. Each step becomes a real `fetch` to that gateway, and the
event is built from the real answer: the status code and the rule the gateway named in its
response body. The gateway's own policy decides, not the mode switch on this page.

Two honest limits in live mode:

- A browser cannot set `User-Agent`, so the scanner attack is reported as **Skipped**
  instead of being sent as an ordinary browser request.
- The gateway sees your real address, so a ban or a rate window carries over to the next
  attack. Fire the attacks one at a time if you want each decision on its own.

Any target that is neither the mock nor an http(s) address is refused before a request is
built.

## What the dashboard shows

Requests, blocks, monitored requests, requests let through, bans and block rate for this
session, the rules that fired, and the last twelve decisions with their HTTP status.

Counts live in the browser tab and reset on reload. They are not the Supabase data. The
Supabase dashboard reads its own tables; those fill up when the gateway is running with
`INGEST_URL` and `INGEST_TOKEN` set, which is documented in the sentinel repo.

## Scope

Every payload is an inert string: no exploit runs and no data is read. Live mode is for a
gateway on your own machine or a host you control.
