/* Sentinel rule engine and an in-page mock gateway.
   Ported rule-for-rule from gateway/defense/waf.js and the request order in
   gateway/defense/server.js of github.com/abrahymbarmak129-del/sentinel.
   This file makes no network requests. */
(function () {
    'use strict';

    var RULES = [
        { id: 'SQLI-001', category: 'sql_injection', score: 90, name: 'SQL tautology', re: /(\bor\b|\band\b|\|\||&&)\s*['"]?\s*\w*\s*['"]?\s*(=|like)\s*['"]?\s*\w*['"]?\s*(--|#|\/\*|$|\b)/i, needs: /('|")\s*(or|and)\s*['"]?\w+['"]?\s*=\s*['"]?\w+|\b(or|and)\s+\d+\s*=\s*\d+/i },
        { id: 'SQLI-002', category: 'sql_injection', score: 95, name: 'UNION SELECT', re: /\bunion\b[\s\/*()+]*(all\b[\s\/*()+]*)?\bselect\b/i },
        { id: 'SQLI-003', category: 'sql_injection', score: 90, name: 'Stacked query / DDL', re: /;\s*(drop|alter|truncate|insert|update|delete|create|exec|shutdown)\b/i },
        { id: 'SQLI-004', category: 'sql_injection', score: 85, name: 'Comment terminator after quote', re: /['"]\s*(--|#|\/\*)/ },
        { id: 'SQLI-005', category: 'sql_injection', score: 80, name: 'Time/boolean blind functions', re: /\b(sleep|benchmark|pg_sleep|waitfor\s+delay|extractvalue|updatexml|load_file|information_schema)\b/i },
        { id: 'XSS-001', category: 'other', tag: 'xss', score: 95, name: 'Script tag', re: /<\s*script\b/i },
        { id: 'XSS-002', category: 'other', tag: 'xss', score: 90, name: 'Inline event handler', re: /\bon(error|load|click|mouseover|focus|toggle|animationstart)\s*=/i },
        { id: 'XSS-003', category: 'other', tag: 'xss', score: 90, name: 'javascript: URL', re: /javascript\s*:/i },
        { id: 'XSS-004', category: 'other', tag: 'xss', score: 80, name: 'Dangerous HTML element', re: /<\s*(iframe|object|embed|svg|img|body|math|details)\b[^>]*>/i },
        { id: 'PATH-001', category: 'unauthorized_access', score: 90, name: 'Path traversal', re: /(\.\.\/|\.\.\\|%2e%2e)/i },
        { id: 'PATH-002', category: 'unauthorized_access', score: 85, name: 'Sensitive file probe', re: /(\/etc\/passwd|\/proc\/self|\.env\b|\.git\/|wp-config|boot\.ini)/i },
        { id: 'CMD-001', category: 'other', tag: 'command_injection', score: 90, name: 'Shell metacharacters with command', re: /(;|\||\`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b/i },
        { id: 'MAX-001', category: 'other', score: 35, name: 'Single quote in input', re: /'/, maxOnly: true },
        { id: 'MAX-002', category: 'other', score: 35, name: 'Angle brackets in input', re: /[<>]/, maxOnly: true },
        { id: 'MAX-003', category: 'other', score: 40, name: 'Encoded special characters', re: /%(27|22|3c|3e|00|0a|0d)/i, maxOnly: true },
        { id: 'MAX-004', category: 'port_scanning', score: 60, name: 'Scanner user-agent', re: /(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|hydra|wpscan)/i, headerOnly: true }
    ];

    var POLICY = {
        normal: { blockScore: 70, ratePerMin: 120, loginFails: 5, banMinutes: 15, allowedMethods: null },
        maximum: { blockScore: 30, ratePerMin: 30, loginFails: 3, banMinutes: 60, allowedMethods: ['GET', 'POST', 'HEAD', 'OPTIONS'] },
        emergency: { blockScore: 0, ratePerMin: 0, loginFails: 0, banMinutes: 0, allowedMethods: null }
    };

    function normalize(value) {
        var out = String(value == null ? '' : value);
        for (var i = 0; i < 3; i++) {
            try {
                var decoded = decodeURIComponent(out.replace(/\+/g, ' '));
                if (decoded === out) break;
                out = decoded;
            } catch (error) {
                break;
            }
        }
        return out.replace(/\u0000/g, '').replace(/\s+/g, ' ');
    }

    function inspect(input, mode) {
        var targets = [normalize(input.url), normalize(input.body)];
        var userAgent = String((input.headers && input.headers['user-agent']) || '');
        var matches = [];
        for (var i = 0; i < RULES.length; i++) {
            var rule = RULES[i];
            if (rule.maxOnly && mode !== 'maximum') continue;
            var haystack = rule.headerOnly ? [userAgent] : targets;
            var hit = haystack.some(function (text) {
                return rule.needs ? rule.needs.test(text) : rule.re.test(text);
            });
            if (hit) matches.push({ id: rule.id, name: rule.name, category: rule.category, tag: rule.tag || rule.category, score: rule.score });
        }
        var score = matches.reduce(function (max, match) { return Math.max(max, match.score); }, 0);
        var sorted = matches.slice().sort(function (a, b) { return b.score - a.score; });
        return { score: score, matches: matches, top: sorted[0] || null };
    }

    var DEMO_USER = 'admin';
    var DEMO_PASS = 'S3cret-demo';

    function demoApp(step) {
        var path = step.path.split('?')[0];
        if (path === '/login' && step.method === 'POST') {
            var fields = {};
            try { fields = JSON.parse(step.body || ''); } catch (error) { fields = {}; }
            var ok = fields.username === DEMO_USER && fields.password === DEMO_PASS;
            return ok ? 200 : 401;
        }
        return 200;
    }

    function MockGateway() {
        this.mode = 'normal';
        this.banned = {};
        this.rate = {};
        this.loginFails = {};
    }

    MockGateway.prototype.reset = function () {
        this.banned = {};
        this.rate = {};
        this.loginFails = {};
    };

    MockGateway.prototype.bump = function (store, ip, windowMs) {
        var now = Date.now();
        var hits = (store[ip] || []).filter(function (at) { return now - at < windowMs; });
        hits.push(now);
        store[ip] = hits;
        return hits.length;
    };

    MockGateway.prototype.isBanned = function (ip) {
        var until = this.banned[ip];
        if (!until) return false;
        if (until < Date.now()) { delete this.banned[ip]; return false; }
        return true;
    };

    MockGateway.prototype.handle = function (step, ip) {
        var policy = POLICY[this.mode];
        if (this.mode === 'emergency') return { code: 503, action: 'emergency', rule: 'EMERGENCY', score: 100 };
        if (this.isBanned(ip)) return { code: 403, action: 'banned', rule: 'IP-BANNED', score: 100 };
        if (policy.allowedMethods && policy.allowedMethods.indexOf(step.method) === -1) {
            return { code: 405, action: 'blocked', rule: 'METHOD', score: 60 };
        }
        if (this.bump(this.rate, ip, 60000) > policy.ratePerMin) {
            return { code: 429, action: 'rate', rule: 'RATE-LIMIT', score: 70 };
        }
        var verdict = inspect({ url: step.path, body: step.body || '', headers: step.headers || {} }, this.mode);
        if (verdict.score >= policy.blockScore && verdict.score > 0) {
            return { code: 403, action: 'blocked', rule: verdict.top.id + ' ' + verdict.top.name, score: verdict.score };
        }
        if (verdict.score > 0) {
            return { code: 200, action: 'monitored', rule: verdict.matches[0].id, score: verdict.score };
        }
        var code = demoApp(step);
        if (step.method === 'POST' && /login/i.test(step.path) && code === 401) {
            var fails = this.bump(this.loginFails, ip, 5 * 60000);
            if (fails >= policy.loginFails) {
                this.banned[ip] = Date.now() + policy.banMinutes * 60000;
                return { code: 401, action: 'monitored', rule: 'LOGIN-FAIL ' + fails + ' then BRUTE-FORCE ban', score: 95 };
            }
            return { code: 401, action: 'monitored', rule: 'LOGIN-FAIL ' + fails, score: 20 };
        }
        return { code: code, action: 'allowed', rule: '', score: 0 };
    };

    window.ThertixEngine = { RULES: RULES, POLICY: POLICY, inspect: inspect, MockGateway: MockGateway };
}());
