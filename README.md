# Thertix attack console

A single-page console for firing inert, representative attack payloads at a mock of the
Thertix / Sentinel WAF, with a dashboard that shows each decision as it arrives.

Open `index.html`. There is no build step, no dependency and no network request: the page
fires at a mock gateway that runs inside it.

## What is here

- `index.html` - the page and its styles.
- `engine.js` - the Sentinel rule engine and the mock gateway, ported rule-for-rule from
  `gateway/defense/waf.js` and the request order in `gateway/defense/server.js` in
  [sentinel](https://github.com/abrahymbarmak129-del/sentinel).
- `app.js` - the console: the 14 attacks, the dashboard, the mode switch.

## Scope

The page fires at itself. The target field accepts `mock://sentinel-in-page` and refuses
anything else before anything happens, so no request reaches the deployed gateway or any
other host. Every payload is an inert string: no exploit runs and no data is read.

## What the dashboard shows

Requests, blocks, monitored requests, requests let through, bans and block rate for this
session, the rules that fired, and the last twelve decisions with their HTTP status. The
mode switch moves the mock between Normal, Max protection and Emergency using the real
thresholds (block score 70 / 30 / 0, 120 / 30 requests a minute, ban after 5 / 3 failed
logins).

Counts live in the browser tab and reset on reload. They are not the Supabase data.
