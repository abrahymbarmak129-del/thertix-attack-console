/* Thertix attack console, public page.
   Two modes, chosen by the target field:

   mock  (default) - every attack is decided by the in-page mock gateway, which is the
                     port of gateway/defense/waf.js. No request leaves the tab.
   live            - the target is an http(s) URL, so each step is a real fetch against
                     a gateway you run, and the event is built from the real answer.

   In live mode the browser cannot set User-Agent, so the scanner attack is skipped and
   says so instead of pretending it ran. */
(function () {
    'use strict';

    var engine = window.ThertixEngine;
    var MOCK_TARGET = 'mock://sentinel-in-page';

    var browser = { 'user-agent': 'Mozilla/5.0 (Thertix console)' };
    var scanner = { 'user-agent': 'sqlmap/1.7.2#stable (https://sqlmap.org)' };
    var json = { 'content-type': 'application/json' };

    function loginAttempt(password) {
        return { method: 'POST', path: '/login', headers: Object.assign({}, browser, json), body: JSON.stringify({ username: 'admin', password: password }) };
    }

    var ATTACKS = [
        { id: 'sqli-tautology', name: 'SQL injection: tautology', category: 'SQL injection', payload: "/search?q=' OR '1'='1' --", what: 'The classic always-true condition that logs in or dumps rows.', steps: [{ method: 'GET', path: "/search?q='%20OR%20'1'%3D'1'%20--", headers: browser }] },
        { id: 'sqli-union', name: 'SQL injection: UNION SELECT', category: 'SQL injection', payload: '/items?id=1 UNION SELECT username,password FROM users', what: 'Appends a second result set to read another table.', steps: [{ method: 'GET', path: '/items?id=1%20UNION%20SELECT%20username,password%20FROM%20users', headers: browser }] },
        { id: 'sqli-stacked', name: 'SQL injection: stacked DDL', category: 'SQL injection', payload: '/items?id=1; DROP TABLE users', what: 'A second statement after the semicolon.', steps: [{ method: 'GET', path: '/items?id=1%3B%20DROP%20TABLE%20users', headers: browser }] },
        { id: 'sqli-blind', name: 'SQL injection: blind time delay', category: 'SQL injection', payload: "/items?id=1' AND SLEEP(5)--", what: 'A delay that tells the attacker the query ran.', steps: [{ method: 'GET', path: "/items?id=1'%20AND%20SLEEP(5)--", headers: browser }] },
        { id: 'xss-script', name: 'XSS: script tag', category: 'Cross-site scripting', payload: '/search?q=<script>alert(1)</script>', what: 'Reflected script that would run in a visitor browser.', steps: [{ method: 'GET', path: '/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', headers: browser }] },
        { id: 'xss-onerror', name: 'XSS: image onerror', category: 'Cross-site scripting', payload: '/search?q=<img src=x onerror=alert(1)>', what: 'Script smuggled in an event handler.', steps: [{ method: 'GET', path: '/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E', headers: browser }] },
        { id: 'xss-jsurl', name: 'XSS: javascript: URL', category: 'Cross-site scripting', payload: '/search?q=javascript:alert(document.cookie)', what: 'A link whose scheme runs code when clicked.', steps: [{ method: 'GET', path: '/search?q=javascript:alert(document.cookie)', headers: browser }] },
        { id: 'path-traversal', name: 'Path traversal', category: 'Path traversal', payload: '/items?id=../../../../etc/passwd', what: 'Climbs out of the web root to read a system file.', steps: [{ method: 'GET', path: '/items?id=../../../../etc/passwd', headers: browser }] },
        { id: 'env-probe', name: 'Sensitive file probe', category: 'Path traversal', payload: '/items?id=/.env', what: 'Looks for a config file holding keys.', steps: [{ method: 'GET', path: '/items?id=/.env', headers: browser }] },
        { id: 'cmdi', name: 'Command injection', category: 'Command injection', payload: '/search?q=127.0.0.1; cat /etc/passwd', what: 'A shell command chained after the parameter.', steps: [{ method: 'GET', path: '/search?q=127.0.0.1%3B%20cat%20%2Fetc%2Fpasswd', headers: browser }] },
        { id: 'scanner-ua', name: 'Scanner user-agent', category: 'Scanner', payload: 'User-Agent: sqlmap/1.7.2', what: 'A request that announces itself as an attack tool. Mock only: a browser cannot set User-Agent.', steps: [{ method: 'GET', path: '/search?q=demo', headers: scanner }] },
        { id: 'rate-flood', name: 'Rate flood: 130 requests', category: 'Rate limit', payload: 'GET /search?q=demo, 130 times', what: 'More requests per minute than the policy allows.', steps: Array.apply(null, Array(130)).map(function () { return { method: 'GET', path: '/search?q=demo', headers: browser }; }) },
        { id: 'brute-force', name: 'Brute force: 6 logins', category: 'Brute force', payload: 'POST /login with six wrong passwords', what: 'Repeated failed logins until the firewall bans the address.', steps: [loginAttempt('wrong-1'), loginAttempt('wrong-2'), loginAttempt('wrong-3'), loginAttempt('wrong-4'), loginAttempt('wrong-5'), loginAttempt('wrong-6')] },
        { id: 'malformed', name: 'Malformed request', category: 'Malformed', payload: 'POST /login with broken JSON', what: 'A body the app cannot parse. No Sentinel rule looks for it.', steps: [{ method: 'POST', path: '/login', headers: Object.assign({}, browser, json), body: '{"username":"admin",' }] }
    ];

    var ACTION_LABEL = {
        blocked: 'Blocked', banned: 'IP banned', rate: 'Rate limited', emergency: '503 shut down',
        monitored: 'Monitored', allowed: 'Let through', skipped: 'Skipped', error: 'No answer'
    };

    var gateway = new engine.MockGateway();
    var state = { mode: 'normal', events: [], seq: 0, busy: false };

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = text;
        return node;
    }

    function attackerIp(seq) {
        return '192.0.2.' + ((seq % 200) + 10);
    }

    /* The target field decides the mode. Anything that is not the mock and not an
       http(s) base URL is refused before a single request is built. */
    function checkTarget(raw) {
        var value = String(raw || '').trim();
        if (!value || value === MOCK_TARGET || value === 'mock') return { ok: true, mode: 'mock', base: '' };
        if (/^https?:\/\/[^\s/]+/i.test(value)) return { ok: true, mode: 'live', base: value.replace(/\/+$/, '') };
        return {
            ok: false,
            message: 'The target must be ' + MOCK_TARGET + ' (the in-page mock) or an http(s) address of a gateway you run. Nothing was sent to ' + (value || 'that address') + '.'
        };
    }

    function currentTarget() {
        var field = document.getElementById('target');
        return checkTarget(field ? field.value : MOCK_TARGET);
    }

    function addEvent(event) {
        event.id = state.events.length + 1;
        event.at = new Date().toISOString();
        state.events.unshift(event);
        state.events = state.events.slice(0, 200);
    }

    function runMock(attack) {
        gateway.mode = state.mode;
        var ip = attackerIp(state.seq++);
        var decisions = attack.steps.map(function (step) { return gateway.handle(step, ip); });
        var blocking = decisions.filter(function (d) { return ['blocked', 'banned', 'rate', 'emergency'].indexOf(d.action) !== -1; });
        var primary = blocking.length ? blocking[blocking.length - 1] : decisions[decisions.length - 1];
        addEvent({
            live: false,
            attack: attack.name,
            category: attack.category,
            rule: primary.rule,
            score: decisions.reduce(function (max, d) { return Math.max(max, d.score); }, 0),
            code: primary.code,
            action: primary.action,
            ip: ip,
            path: attack.steps[0].path,
            requests: decisions.length,
            blocked: blocking.length,
            monitored: decisions.filter(function (d) { return d.action === 'monitored'; }).length,
            allowed: decisions.filter(function (d) { return d.action === 'allowed'; }).length
        });
    }

    /* ---- live mode ---- */

    function actionFor(status, rule) {
        if (status === 0) return 'error';
        if (status === 503) return 'emergency';
        if (status === 429) return 'rate';
        if (status === 403) return /banned/i.test(rule) ? 'banned' : 'blocked';
        if (status === 405) return 'blocked';
        return 'allowed';
    }

    function ruleFromBody(text) {
        try {
            var body = JSON.parse(text);
            return String(body.rule || body.error || '');
        } catch (error) {
            return '';
        }
    }

    /* A browser refuses to set User-Agent on a fetch, so a step that depends on it is
       reported as skipped rather than silently sent as an ordinary browser request. */
    function needsUserAgent(step) {
        var headers = step.headers || {};
        for (var key in headers) {
            if (key.toLowerCase() === 'user-agent' && headers[key] !== browser['user-agent']) return true;
        }
        return false;
    }

    function sendStep(base, step) {
        var headers = {};
        var source = step.headers || {};
        for (var key in source) {
            if (key.toLowerCase() !== 'user-agent') headers[key] = source[key];
        }
        var init = { method: step.method, headers: headers, mode: 'cors', credentials: 'omit', cache: 'no-store' };
        if (step.body != null) init.body = step.body;
        return fetch(base + step.path, init).then(function (response) {
            return response.text().then(function (text) {
                return { status: response.status, rule: ruleFromBody(text) };
            });
        }).catch(function (error) {
            return { status: 0, rule: 'network: ' + (error && error.message ? error.message : 'unreachable') };
        });
    }

    function runLive(attack, base) {
        var results = [];
        var chain = Promise.resolve();
        attack.steps.forEach(function (step) {
            chain = chain.then(function () {
                if (needsUserAgent(step)) {
                    results.push({ status: -1, rule: 'browsers cannot set User-Agent' });
                    return null;
                }
                return sendStep(base, step).then(function (result) { results.push(result); });
            });
        });
        return chain.then(function () {
            var decisions = results.map(function (result) {
                return { status: result.status, rule: result.rule, action: result.status === -1 ? 'skipped' : actionFor(result.status, result.rule) };
            });
            var blocking = decisions.filter(function (d) { return ['blocked', 'banned', 'rate', 'emergency'].indexOf(d.action) !== -1; });
            var answered = decisions.filter(function (d) { return d.action !== 'skipped'; });
            var primary = blocking.length ? blocking[blocking.length - 1] : (answered[answered.length - 1] || decisions[decisions.length - 1]);
            addEvent({
                live: true,
                attack: attack.name,
                category: attack.category,
                rule: primary.rule,
                score: 0,
                code: primary.status,
                action: primary.action,
                ip: '(this browser)',
                path: attack.steps[0].path,
                requests: answered.length,
                blocked: blocking.length,
                monitored: decisions.filter(function (d) { return d.action === 'monitored'; }).length,
                allowed: decisions.filter(function (d) { return d.action === 'allowed'; }).length,
                skipped: decisions.filter(function (d) { return d.action === 'skipped'; }).length
            });
            render();
        });
    }

    function run(attack, target) {
        if (target.mode === 'live') return runLive(attack, target.base);
        runMock(attack);
        render();
        return Promise.resolve();
    }

    function fire(attack) {
        if (state.busy) return Promise.resolve();
        var target = currentTarget();
        if (!target.ok) {
            showTargetError(target.message);
            return Promise.resolve();
        }
        clearTargetError();
        return run(attack, target);
    }

    function fireAll() {
        if (state.busy) return Promise.resolve();
        var target = currentTarget();
        if (!target.ok) {
            showTargetError(target.message);
            return Promise.resolve();
        }
        clearTargetError();
        state.busy = true;
        setBusyLabel(true);
        var index = 0;
        return new Promise(function (resolve) {
            function next() {
                if (index >= ATTACKS.length) {
                    state.busy = false;
                    setBusyLabel(false);
                    render();
                    resolve();
                    return;
                }
                var attack = ATTACKS[index++];
                run(attack, target).then(function () { setTimeout(next, 160); }, function () { setTimeout(next, 160); });
            }
            next();
        });
    }

    function setBusyLabel(busy) {
        document.getElementById('fire-all').textContent = busy ? 'Firing all 14…' : 'Fire all 14 attacks';
    }

    function showTargetError(message) {
        var box = document.getElementById('target-error');
        box.textContent = message;
        box.hidden = false;
    }

    function clearTargetError() {
        var box = document.getElementById('target-error');
        box.textContent = '';
        box.hidden = true;
    }

    function totals() {
        return state.events.reduce(function (acc, event) {
            acc.requests += event.requests;
            acc.blocked += event.blocked;
            acc.monitored += event.monitored;
            acc.allowed += event.allowed;
            if (event.action === 'banned') acc.bans += 1;
            return acc;
        }, { requests: 0, blocked: 0, monitored: 0, allowed: 0, bans: 0 });
    }

    function render() {
        var sum = totals();
        setStat('requests', sum.requests, false);
        setStat('blocked', sum.blocked, sum.blocked > 0);
        setStat('monitored', sum.monitored, false);
        setStat('allowed', sum.allowed, false);
        setStat('bans', sum.bans, false);
        setStat('rate', (sum.requests ? Math.round((sum.blocked / sum.requests) * 100) : 0) + '%', false);

        var counts = {};
        state.events.forEach(function (event) {
            if (!event.blocked || !event.rule) return;
            var key = event.rule.split(' ')[0];
            counts[key] = (counts[key] || 0) + event.blocked;
        });
        var top = Object.keys(counts).map(function (key) { return [key, counts[key]]; }).sort(function (a, b) { return b[1] - a[1]; });

        var rulesBox = document.getElementById('rules');
        rulesBox.textContent = '';
        var emptyRules = document.getElementById('rules-empty');
        if (!top.length) {
            emptyRules.hidden = false;
        } else {
            emptyRules.hidden = true;
            var max = top[0][1];
            top.forEach(function (entry) {
                var row = el('div', 'rule');
                row.appendChild(el('span', 'rule-id', entry[0]));
                var bar = el('span', 'bar');
                var fill = el('span', 'bar-fill');
                fill.style.width = Math.max(6, (entry[1] / max) * 100) + '%';
                bar.appendChild(fill);
                row.appendChild(bar);
                row.appendChild(el('span', 'rule-count', String(entry[1])));
                rulesBox.appendChild(row);
            });
        }

        var log = document.getElementById('events');
        log.textContent = '';
        document.getElementById('log-empty').hidden = state.events.length > 0;
        state.events.slice(0, 12).forEach(function (event) {
            var item = el('li', 'event');
            item.appendChild(el('span', 'time', event.at.slice(11, 19)));
            item.appendChild(el('span', 'chip chip-' + event.action, ACTION_LABEL[event.action]));
            var body = el('span', 'event-body');
            body.appendChild(el('span', 'event-name', event.attack));
            var where = event.live ? 'live gateway' : 'mock gateway';
            var code = event.code === -1 ? 'not sent' : (event.code === 0 ? 'no answer' : 'HTTP ' + event.code);
            var meta = where + ' · ' + event.ip + ' · ' + code + (event.rule ? ' · ' + event.rule : '') + (event.requests > 1 ? ' · ' + event.requests + ' requests' : '') + (event.skipped ? ' · ' + event.skipped + ' skipped' : '') + (event.score ? ' · score ' + event.score : '');
            body.appendChild(el('span', 'event-meta', meta));
            item.appendChild(body);
            log.appendChild(item);
        });

        var target = currentTarget();
        var policy = document.getElementById('policy-line');
        if (target.mode === 'live') {
            policy.textContent = 'Live mode: requests go to ' + target.base + ' and that gateway\'s own policy decides. The switch below only drives the in-page mock.';
        } else {
            policy.textContent = 'Blocks at score ' + engine.POLICY[state.mode].blockScore + ', ' + engine.POLICY[state.mode].ratePerMin + ' requests a minute, ban after ' + engine.POLICY[state.mode].loginFails + ' failed logins. This switch drives the mock gateway.';
        }
        Array.prototype.forEach.call(document.querySelectorAll('[data-mode]'), function (button) {
            var on = button.getAttribute('data-mode') === state.mode;
            button.className = 'choice' + (on ? ' is-on' : '');
            button.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
    }

    function setStat(key, value, danger) {
        var node = document.getElementById('stat-' + key);
        node.textContent = String(value);
        node.className = 'num' + (danger ? ' num-red' : '');
    }

    function buildAttacks() {
        var list = document.getElementById('attacks');
        ATTACKS.forEach(function (attack) {
            var item = el('li', 'attack');
            var copy = el('div', 'attack-copy');
            copy.appendChild(el('span', 'cat', attack.category));
            copy.appendChild(el('span', 'name', attack.name));
            copy.appendChild(el('code', 'payload', attack.payload));
            copy.appendChild(el('span', 'what', attack.what));
            item.appendChild(copy);
            var button = el('button', 'btn btn-secondary btn-compact', 'Fire');
            button.type = 'button';
            button.addEventListener('click', function () { void fire(attack); });
            item.appendChild(button);
            list.appendChild(item);
        });
    }

    function bind() {
        document.getElementById('fire-all').addEventListener('click', function () { void fireAll(); });
        document.getElementById('reset').addEventListener('click', function () {
            gateway.reset();
            state.events = [];
            render();
        });
        document.getElementById('target').addEventListener('input', function () { clearTargetError(); render(); });
        Array.prototype.forEach.call(document.querySelectorAll('[data-mode]'), function (button) {
            button.addEventListener('click', function () {
                state.mode = button.getAttribute('data-mode');
                gateway.mode = state.mode;
                render();
            });
        });
    }

    window.__thertix = {
        fireAll: fireAll,
        fireById: function (id) {
            var attack = ATTACKS.filter(function (item) { return item.id === id; })[0];
            return attack ? fire(attack) : Promise.resolve();
        },
        setTarget: function (value) {
            document.getElementById('target').value = value;
            render();
        },
        setMode: function (mode) { state.mode = mode; gateway.mode = mode; render(); },
        totals: totals,
        events: function () { return state.events.slice(); }
    };

    buildAttacks();
    bind();
    render();
}());
