/**
 * Shared Cloudflare Workers & Pages Edge Honeypot, Scanner Trap & 24-Hour KV IP Ban Engine
 * Repository: https://github.com/cbrothers/cloudflare-edge-honeypot
 */

import { clearEmailBans } from './email-trap.js';

export const BAN_TTL_MS = 24 * 60 * 60 * 1000;
export const BAN_TTL_SECONDS = 24 * 60 * 60;
export const DEFAULT_OVERRIDE_COOKIE_NAME = '__studio_override';
export const OVERRIDE_COOKIE_MAX_AGE = 2592000; // 30 days in seconds
export const MAX_IN_MEMORY_BANS = 10000;

/**
 * In-memory edge isolate ban table mapping IP -> expiration timestamp (ms).
 * @type {Map<string, number>}
 */
export const bannedIps = new Map();

/**
 * How long a "not banned" answer from KV is trusted before KV is asked again.
 */
export const NEGATIVE_BAN_CACHE_TTL_MS = 60 * 1000;
export const CUSTOM_RULES_KV_KEY = 'config:rules';
export const CUSTOM_RULES_CACHE_TTL_MS = 60 * 1000;

/**
 * In-memory negative cache mapping IP -> timestamp (ms) until which the IP is
 * known not to be banned in KV. Saves one KV read per request for clean visitors.
 * @type {Map<string, number>}
 */
export const notBannedIps = new Map();

let cachedCustomRules = null;
let cachedCustomRulesUntil = 0;

export function clearBannedIps() {
    bannedIps.clear();
    notBannedIps.clear();
    cachedCustomRules = null;
    cachedCustomRulesUntil = 0;
    clearEmailBans();
}

export function normalizeRuleList(list) {
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const out = [];
    for (const raw of list) {
        if (typeof raw !== 'string') continue;
        let s = raw.trim().toLowerCase();
        if (!s) continue;
        if (!s.startsWith('/')) s = `/${s}`;
        if (s.length > 1) s = s.replace(/\/+$/, '');
        if (!seen.has(s)) {
            seen.add(s);
            out.push(s);
        }
    }
    return out;
}

export async function getCustomRules(env, now = Date.now()) {
    if (cachedCustomRules && cachedCustomRulesUntil > now) {
        return cachedCustomRules;
    }
    const empty = {
        strongSegments: [],
        weakSegments: [],
        allowPaths: [],
        disabledSegments: [],
        updatedAt: null
    };
    if (!env || !env.SECURITY_BANS || typeof env.SECURITY_BANS.get !== 'function') {
        return empty;
    }
    try {
        const raw = await env.SECURITY_BANS.get(CUSTOM_RULES_KV_KEY);
        if (raw) {
            const parsed = JSON.parse(raw);
            cachedCustomRules = {
                strongSegments: normalizeRuleList(parsed.strongSegments),
                weakSegments: normalizeRuleList(parsed.weakSegments),
                allowPaths: normalizeRuleList(parsed.allowPaths),
                disabledSegments: normalizeRuleList(parsed.disabledSegments),
                updatedAt: parsed.updatedAt || null
            };
        } else {
            cachedCustomRules = empty;
        }
        cachedCustomRulesUntil = now + CUSTOM_RULES_CACHE_TTL_MS;
        return cachedCustomRules;
    } catch {
        return empty;
    }
}

export async function saveCustomRules(rules, env, now = Date.now()) {
    const normalized = {
        strongSegments: normalizeRuleList(rules && rules.strongSegments),
        weakSegments: normalizeRuleList(rules && rules.weakSegments),
        allowPaths: normalizeRuleList(rules && rules.allowPaths),
        disabledSegments: normalizeRuleList(rules && rules.disabledSegments),
        updatedAt: new Date(now).toISOString()
    };
    cachedCustomRules = normalized;
    cachedCustomRulesUntil = now + CUSTOM_RULES_CACHE_TTL_MS;
    if (env && env.SECURITY_BANS && typeof env.SECURITY_BANS.put === 'function') {
        await env.SECURITY_BANS.put(CUSTOM_RULES_KV_KEY, JSON.stringify(normalized));
    }
    return normalized;
}

export const SCANNER_SEGMENTS = [
    '/wp-admin',
    '/wp-login',
    '/wp-content',
    '/wp-includes',
    '/wp-config',
    '/wp-json',
    '/wp-sitemap',
    '/xmlrpc.php',
    '/wlwmanifest.xml',
    '/phpmyadmin',
    '/pma',
    '/myadmin',
    '/vendor/phpunit',
    '/vendor/composer',
    '/composer.json',
    '/composer.lock',
    '/cgi-bin',
    '/actuator',
    '/service-account.json',
    '/serviceaccountcredentials.json',
    '/service-account-credentials.json',
    '/google-service-account.json',
    '/google-credentials.json',
    '/google-services.json',
    '/application_default_credentials.json',
    '/client_secrets.json',
    '/client_secret.json',
    '/amplifyconfiguration.json',
    '/firebase-adminsdk',
    '/firebase-credentials.json',
    '/firebase-admin.json',
    '/firebase-config.json',
    '/firebase-debug.log',
    '/gcp-credentials.json',
    '/gcp-key.json',
    '/gc-service.json',
    '/s3_config.json',
    '/config/aws.json',
    '/config/aws.yml',
    '/config/database.yml',
    '/config/database.yaml',
    '/config/database.json',
    '/config/parameters.yml',
    '/config/runtime.json',
    '/config/runtime-env.js',
    '/config/production.json',
    '/config/development.json',
    '/config/local.json',
    '/assets/environments/environment.json',
    '/assets/environments/environment.prod.json',
    '/aws-credentials.json',
    '/aws-credentials.yml',
    '/aws-credentials',
    '/aws-config.json',
    '/awsconfig.json',
    '/dockerrun.aws.json',
    '/aws.json',
    '/aws.yml',
    '/aws.yaml',
    '/aws-ses.json',
    '/aws-exports.js',
    '/stripe-credentials.json',
    '/stripe.json',
    '/twilio.json',
    '/credentials',
    '/credentials.json',
    '/credentials.yml',
    '/credentials.yaml',
    '/credentials.ini',
    '/credentials.js',
    '/database_credentials.inc',
    '/database-config.json',
    '/ssh-config.json',
    '/id_rsa',
    '/authorized_keys',
    '/auth.json',
    '/key.json',
    '/sa.json',
    '/secrets.json',
    '/secrets.yml',
    '/secrets.yaml',
    '/secrets.py',
    '/parseable-env-secret',
    '/application-prod.properties',
    '/application-dev.properties',
    '/application.properties',
    '/application.yml',
    '/application.yaml',
    '/parameters.yml',
    '/database.yml',
    '/sentry.properties',
    '/next.config.js',
    '/app.config.js',
    '/runtime-config.js',
    '/env-config.js',
    '/__env.js',
    '/_environment',
    '/env.js',
    '/env.production.js',
    '/env.txt',
    '/env.json',
    '/env.template',
    '/env.backup',
    '/env.bak',
    '/env.old',
    '/configprops',
    '/procfile',
    '/properties/launchsettings.json',
    '/deployment-config.json',
    '/cpanel.config',
    '/config.rb',
    '/config.toml',
    '/config.ts',
    '/configs.json',
    '/configuration.json',
    '/app-config.json',
    '/user-config.json',
    '/appsettings.json',
    '/appsettings.development.json',
    '/appsettings.production.json',
    '/web.config',
    '/settings.py',
    '/local_settings.py',
    '/config.py',
    '/server-status',
    '/server-info',
    '/phpinfo',
    '/_profiler',
    '/_debugbar',
    '/telescope/requests',
    '/_ignition',
    '/elmah.axd',
    '/metrics',
    '/swagger.json',
    '/openapi.json',
    '/api/session/properties',
    '/api/v1/namespaces',
    '/v2/_catalog',
    '/flowise/api',
    '/@fs/',
    '/proc/self',
    '/etc/passwd',
    '/etc/shadow',
    '/etc/boto.cfg',
    '/laravel.log',
    '/debug.log',
    '/error_log',
    '/errors.log',
    '/access.log',
    '/logs/access.log',
    '/log/production.log',
    '/npm-debug.log',
    '/ftpsync.settings',
    '/sftp-config.json',
    '/sftp.json',
    '/recentservers.xml',
    '/_netrc',
    '/cvs/root',
    '/_darcs',
    '/terraform.tfstate',
    '/terraform.tfvars',
    '/jenkinsfile',
    '/dockerfile',
    '/docker-compose',
    '/compose.yaml',
    '/compose.yml',
    '/serverless.yml',
    '/serverless.yaml',
    '/azure-pipelines.yml',
    '/bitbucket-pipelines.yml',
    '/buildspec.yml',
    '/buildspec.yaml',
    '/netlify.toml',
    '/vercel.json',
    '/fly.toml',
    '/railway.json',
    '/supabase/config.toml',
    '/wordpress.sql',
    '/wordpress.tar.gz',
    '/backup.zip',
    '/backup.tar.gz',
    '/backup.tgz',
    '/backup.rar',
    '/backup.7z',
    '/backups/backup.tar.gz',
    '/public_html.zip',
    '/site.zip',
    '/htdocs.zip',
    '/website.zip',
    '/db.zip',
    '/database.zip',
    '/www.zip',
    '/dump.zip',
    '/wwwroot.zip',
    '/app/etc/local.xml',
    '/media/system/js/core.js',
    '/.codex/auth.json',
    '/.gemini/settings.json',
    '/.claude/.credentials.json'
];

export const WEAK_SCANNER_SEGMENTS = [
    '/admin',
    '/env',
    '/backup',
    '/core',
    '/config.json',
    '/settings.json',
    '/config.js',
    '/api/config',
    '/api/settings',
    '/graphql',
    '/api/graphql'
];

export const DOTFILE_SEGMENT_REGEX =
    /(?:^|\/)\.(?:env(?:[0-9]|rc|s)?|git(?:modules|ignore|config|attributes|-credentials)?|svn|hg|bzr|aws|ssh|docker(?:cfg|ignore)?|vscode|idea|codex|claude|gemini|cursor|continue|anthropic|codeium|streamlit|dbeaver|llm|config|kube|azure|cargo|gem|m2|nuget|flowconfig|composer-auth|credentials|msmtprc|ftpconfig|bash_history|sh_history|zsh_history|psql_history|pry_history|postgresql_history|python_history|mysql_history|pnpmrc|esmtprc|secrets|putty|elasticbeanstalk|wp-env|terraform(?:\.rc)?|circleci|github|gitlab-ci|drone|travis|npmrc|pypirc|netrc|s3cfg|boto|htpasswd|htaccess|pgpass|amplifyrc|firebaserc|vault-token|turbo|next|output|ds_store)(?:$|\.|\/|;|-|~|_)/i;
export const SCANNER_EXTENSIONS_REGEX =
    /\.(?:php\d?|phtml|asp|aspx|axd|jsp|jspx|cgi|env|sql|sqlite3?|rdb|ppk|alfa|cnf|key|pem|tfstate|tfvars|enc|bak|old|orig|swp|ini|conf|yml|yaml|properties)(?:$|\/|\.|~)/i;

/**
 * Strong signals: no static site serves these, so one request bans the client.
 */
export const STRONG_SCANNER_EXTENSIONS_REGEX =
    /\.(?:php\d?|phtml|asp|aspx|axd|jsp|jspx|cgi|env|sql|sqlite3?|rdb|ppk|alfa|cnf|key|pem|tfstate|tfvars|enc|swp)(?:$|\/|\.|~)/i;

/**
 * Weak signals: suspicious, but plausible on a real site or in a mistyped link.
 * The request is refused, but the client is not banned.
 */
export const WEAK_SCANNER_EXTENSIONS_REGEX =
    /\.(?:bak|old|orig|ini|conf|yml|yaml|properties)(?:$|\/)/i;

const PARENT_SEGMENT_REGEX = /(?:^|\/)\.{2,}(?:\/|$)/;

export const VERIFIED_CRAWLER_UA_REGEX =
    /\b(?:googlebot|google-inspectiontool|googleother|storebot-google|adsbot-google|mediapartners-google|apis-google|bingbot|adidxbot|applebot|duckduckbot|slurp|baiduspider|yandexbot|facebookexternalhit|facebot|linkedinbot|twitterbot|slackbot|discordbot)\b/i;

export const GOOGLEBOT_IP_PREFIXES = [
    '66.249.',
    '64.233.172.',
    '64.233.173.',
    '2001:4860:4801:'
];

/**
 * Autonomous systems operated by the crawler owners named in
 * VERIFIED_CRAWLER_UA_REGEX: Google, Microsoft (Bing), Apple, Yandex, Meta,
 * LinkedIn, X/Twitter and Baidu. Compared against `request.cf.asn`.
 */
export const VERIFIED_CRAWLER_ASNS = new Set([15169, 8075, 714, 13238, 32934, 14413, 13414, 55967]);

/**
 * Detects verified search engine and social preview crawlers so they are never
 * written to the 24-hour cross-domain IP ban table and receive 404 + noindex on
 * missing/scanner URLs instead of 403 blocks.
 *
 * A crawler User-Agent is never trusted on its own, because any client can send
 * one. It only counts when Cloudflare's network data corroborates it.
 */
export function isVerifiedCrawler(request, clientIp = '') {
    const cf = request && request.cf ? request.cf : null;
    if (cf && cf.botManagement && cf.botManagement.verifiedBot === true) {
        return true;
    }
    const ip = (clientIp || getClientIp(request) || '').trim().toLowerCase();
    if (ip && GOOGLEBOT_IP_PREFIXES.some((prefix) => ip.startsWith(prefix))) {
        return true;
    }
    if (!cf || !request.headers || typeof request.headers.get !== 'function') {
        return false;
    }
    const ua = request.headers.get('User-Agent') || '';
    if (!ua || !VERIFIED_CRAWLER_UA_REGEX.test(ua)) {
        return false;
    }
    if (typeof cf.verifiedBotCategory === 'string' && cf.verifiedBotCategory.trim()) {
        return true;
    }
    return VERIFIED_CRAWLER_ASNS.has(Number(cf.asn));
}

/**
 * Constant-time string comparison that does not short-circuit on length mismatch.
 */
export function constantTimeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    if (a.length === 0 || b.length === 0) return false;
    const lenA = a.length;
    const lenB = b.length;
    const maxLen = Math.max(lenA, lenB);
    let diff = lenA ^ lenB;
    for (let i = 0; i < maxLen; i++) {
        const codeA = i < lenA ? a.charCodeAt(i) : 0;
        const codeB = i < lenB ? b.charCodeAt(i) : 0;
        diff |= codeA ^ codeB;
    }
    return diff === 0;
}

/**
 * Derives a deterministic token for the HttpOnly override cookie.
 */
export function deriveOverrideToken(secret, prefix = 'ovr') {
    if (typeof secret !== 'string' || !secret.trim()) return '';
    const trimmed = secret.trim();
    let h1 = 0x811c9dc5;
    let h2 = 0x01000193;
    for (let i = 0; i < trimmed.length; i++) {
        const ch = trimmed.charCodeAt(i);
        h1 ^= ch;
        h1 = Math.imul(h1, 0x01000193) >>> 0;
        h2 ^= ch + i;
        h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
    }
    return `${prefix}_${h1.toString(16).padStart(8, '0')}_${h2.toString(16).padStart(8, '0')}`;
}

/**
 * Percent-decodes a string, leaving malformed escapes (e.g. a literal "50%-off")
 * untouched instead of throwing.
 */
function lenientDecode(value) {
    try {
        return decodeURIComponent(value);
    } catch {
        return value.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
            try {
                return decodeURIComponent(run);
            } catch {
                return run;
            }
        });
    }
}

function hasScannerSegment(normalized, segments, boundaryChars) {
    for (const seg of segments) {
        let idx = normalized.indexOf(seg);
        while (idx !== -1) {
            const after = normalized[idx + seg.length];
            if (after === undefined || boundaryChars.includes(after)) {
                return true;
            }
            idx = normalized.indexOf(seg, idx + 1);
        }
    }
    return false;
}

/**
 * Inspects a URL pathname for CMS, dotfile, cloud credential, or exploit scanner probes.
 * Returns true for both strong and weak signals; see classifyScannerPath.
 */
export function isScannerPath(pathname, options = {}) {
    return classifyScannerPath(pathname, options) !== null;
}

/**
 * Classifies a URL pathname as a scanner probe.
 * Returns 'strong' (refuse and ban), 'weak' (refuse, do not ban) or null (not a probe).
 */
export function classifyScannerPath(
    pathname,
    { allowPaths = null, safePaths = null, customRules = null } = {}
) {
    if (!pathname || typeof pathname !== 'string') return null;

    let decoded = lenientDecode(pathname);
    if (decoded.includes('%')) {
        decoded = lenientDecode(decoded);
    }

    const normalized = decoded.replace(/\\/g, '/').replace(/\/+/g, '/').toLowerCase();
    const trimmed = normalized.replace(/\/+$/, '') || '/';

    if (
        normalized === '/' ||
        normalized === '/index.html' ||
        normalized === '/__health' ||
        normalized === '/robots.txt' ||
        normalized === '/sitemap.xml' ||
        normalized === '/favicon.svg' ||
        normalized === '/favicon.png' ||
        normalized === '/apple-touch-icon.png' ||
        normalized === '/favicon.ico' ||
        normalized.startsWith('/cdn-cgi/')
    ) {
        return null;
    }

    const effectiveAllowPaths = allowPaths || safePaths;
    if (effectiveAllowPaths) {
        if (
            typeof effectiveAllowPaths.has === 'function' &&
            (effectiveAllowPaths.has(normalized) || effectiveAllowPaths.has(trimmed))
        ) {
            return null;
        }
        if (
            Array.isArray(effectiveAllowPaths) &&
            (effectiveAllowPaths.includes(normalized) || effectiveAllowPaths.includes(trimmed))
        ) {
            return null;
        }
    }

    if (customRules) {
        if (
            Array.isArray(customRules.allowPaths) &&
            (customRules.allowPaths.includes(normalized) ||
                customRules.allowPaths.includes(trimmed) ||
                hasScannerSegment(normalized, customRules.allowPaths, '/'))
        ) {
            return null;
        }
        if (
            Array.isArray(customRules.strongSegments) &&
            customRules.strongSegments.length > 0 &&
            hasScannerSegment(normalized, customRules.strongSegments, '/.-_')
        ) {
            return 'strong';
        }
        if (
            Array.isArray(customRules.weakSegments) &&
            customRules.weakSegments.length > 0 &&
            hasScannerSegment(normalized, customRules.weakSegments, '/')
        ) {
            return 'weak';
        }
    }

    const disabledSet =
        customRules && Array.isArray(customRules.disabledSegments) && customRules.disabledSegments.length > 0
            ? new Set(customRules.disabledSegments)
            : null;
    const activeStrongSegments = disabledSet
        ? SCANNER_SEGMENTS.filter((s) => !disabledSet.has(s))
        : SCANNER_SEGMENTS;
    const activeWeakSegments = disabledSet
        ? WEAK_SCANNER_SEGMENTS.filter((s) => !disabledSet.has(s))
        : WEAK_SCANNER_SEGMENTS;

    // A ".." path segment, not any two dots: "/blog/wait...what" is an ordinary URL.
    if (PARENT_SEGMENT_REGEX.test(normalized) || normalized.includes('\0')) {
        return 'strong';
    }

    if (DOTFILE_SEGMENT_REGEX.test(normalized)) {
        return 'strong';
    }

    if (hasScannerSegment(normalized, activeStrongSegments, '/.-_')) {
        return 'strong';
    }

    if (STRONG_SCANNER_EXTENSIONS_REGEX.test(normalized)) {
        return 'strong';
    }

    // Weak segments must be a whole path segment: "/admin" and "/admin/x", not "/admin-guide".
    if (hasScannerSegment(normalized, activeWeakSegments, '/')) {
        return 'weak';
    }

    if (WEAK_SCANNER_EXTENSIONS_REGEX.test(normalized)) {
        return 'weak';
    }

    return null;
}

export function getClientIp(request) {
    if (!request || !request.headers || typeof request.headers.get !== 'function') {
        return '';
    }
    const cfIp = request.headers.get('CF-Connecting-IP');
    if (cfIp && cfIp.trim()) return cfIp.trim().toLowerCase();
    const xff = request.headers.get('x-forwarded-for');
    if (xff && xff.trim()) {
        return xff.split(',')[0].trim().toLowerCase();
    }
    return '';
}

export function getOverrideSecret(env, fallbackSecret = '') {
    if (env && typeof env.STUDIO_OVERRIDE_KEY === 'string' && env.STUDIO_OVERRIDE_KEY.trim()) {
        return env.STUDIO_OVERRIDE_KEY.trim();
    }
    return fallbackSecret;
}

export function isIpAllowlisted(clientIp, env, fallbackAllowlist = '') {
    const rawAllowlist =
        env && typeof env.ALLOWLIST_IPS === 'string' && env.ALLOWLIST_IPS.trim()
            ? env.ALLOWLIST_IPS
            : fallbackAllowlist;
    if (!clientIp || !rawAllowlist || !rawAllowlist.trim()) {
        return false;
    }
    const normalizedIp = clientIp.trim().toLowerCase();
    const allowed = rawAllowlist
        .split(',')
        .map((ip) => ip.trim().toLowerCase())
        .filter(Boolean);
    return allowed.includes(normalizedIp);
}

export function parseCookies(cookieHeader) {
    const map = new Map();
    if (!cookieHeader || typeof cookieHeader !== 'string') return map;
    for (const part of cookieHeader.split(';')) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) continue;
        const k = part.slice(0, eqIdx).trim();
        let v = part.slice(eqIdx + 1).trim();
        if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
            v = v.slice(1, -1);
        }
        if (k) {
            try {
                map.set(k, decodeURIComponent(v));
            } catch {
                map.set(k, v);
            }
        }
    }
    return map;
}

export function hasValidOverrideCookie(
    request,
    env,
    { cookieName = DEFAULT_OVERRIDE_COOKIE_NAME, tokenPrefix = 'ovr', fallbackSecret = '' } = {}
) {
    const secret = getOverrideSecret(env, fallbackSecret);
    if (!secret || !request || !request.headers) return false;
    const cookieHeader = request.headers.get('Cookie') || request.headers.get('cookie') || '';
    if (!cookieHeader) return false;
    const cookies = parseCookies(cookieHeader);
    const cookieVal = cookies.get(cookieName);
    if (!cookieVal || cookieVal === 'locked') return false;
    const derived = deriveOverrideToken(secret, tokenPrefix);
    return constantTimeEqual(cookieVal, secret) || constantTimeEqual(cookieVal, derived);
}

export function hasValidOverrideSupply(request, url, env, { fallbackSecret = '' } = {}) {
    const secret = getOverrideSecret(env, fallbackSecret);
    if (!secret) return { matched: false, viaQuery: false, viaHeader: false };

    const queryCandidate = url && url.searchParams ? url.searchParams.get('studio_override') : null;
    if (typeof queryCandidate === 'string' && constantTimeEqual(queryCandidate, secret)) {
        return { matched: true, viaQuery: true, viaHeader: false };
    }

    const headerCandidate =
        request && request.headers ? request.headers.get('x-studio-override') : null;
    if (typeof headerCandidate === 'string' && constantTimeEqual(headerCandidate.trim(), secret)) {
        return { matched: true, viaQuery: false, viaHeader: true };
    }

    return { matched: false, viaQuery: false, viaHeader: false };
}

export function buildOverrideCookieHeader(
    secret,
    { cookieName = DEFAULT_OVERRIDE_COOKIE_NAME, tokenPrefix = 'ovr', maxAge = OVERRIDE_COOKIE_MAX_AGE } = {}
) {
    const token = deriveOverrideToken(secret, tokenPrefix);
    return `${cookieName}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

/**
 * Checks only the in-memory ban table. Synchronous and free of KV calls.
 */
export function isIpBannedInMemory(clientIp, now = Date.now()) {
    if (!clientIp) return false;
    const normalizedIp = clientIp.trim().toLowerCase();
    const memExpiry = bannedIps.get(normalizedIp);
    if (typeof memExpiry !== 'number') return false;
    if (memExpiry > now) return true;
    bannedIps.delete(normalizedIp);
    return false;
}

export async function isIpBanned(clientIp, env, now = Date.now()) {
    if (!clientIp) return false;
    const normalizedIp = clientIp.trim().toLowerCase();

    if (isIpBannedInMemory(normalizedIp, now)) {
        return true;
    }

    const notBannedUntil = notBannedIps.get(normalizedIp);
    if (typeof notBannedUntil === 'number') {
        if (notBannedUntil > now) {
            return false;
        }
        notBannedIps.delete(normalizedIp);
    }

    if (env && env.SECURITY_BANS && typeof env.SECURITY_BANS.get === 'function') {
        try {
            const kvVal = await env.SECURITY_BANS.get(`ban:${normalizedIp}`);
            if (kvVal) {
                let expiresAt = now + BAN_TTL_MS;
                try {
                    const parsed = JSON.parse(kvVal);
                    if (parsed && typeof parsed.expiresAt === 'number') {
                        expiresAt = parsed.expiresAt;
                    }
                } catch {}
                if (expiresAt > now) {
                    bannedIps.set(normalizedIp, expiresAt);
                    return true;
                }
            }
            // KV answered "not banned": remember it so the next requests skip the read.
            if (notBannedIps.size >= MAX_IN_MEMORY_BANS) {
                notBannedIps.clear();
            }
            notBannedIps.set(normalizedIp, now + NEGATIVE_BAN_CACHE_TTL_MS);
        } catch {}
    }

    return false;
}

export function extractRequestMetadata(request = null, url = null) {
    const cf = request && request.cf ? request.cf : null;
    const country =
        (cf && typeof cf.country === 'string' && cf.country.trim()) ||
        (request && request.headers && typeof request.headers.get === 'function'
            ? request.headers.get('CF-IPCountry') || ''
            : '');
    const city = cf && typeof cf.city === 'string' ? cf.city.trim() : '';
    const region = cf && typeof cf.region === 'string' ? cf.region.trim() : '';
    const asn = cf && cf.asn ? Number(cf.asn) : null;
    const asOrganization =
        cf && typeof cf.asOrganization === 'string' ? cf.asOrganization.trim() : '';
    const userAgent =
        request && request.headers && typeof request.headers.get === 'function'
            ? (request.headers.get('User-Agent') || '').slice(0, 180)
            : '';
    const host =
        (url && typeof url.hostname === 'string' && url.hostname.trim().toLowerCase()) || '';

    return {
        host: host || undefined,
        country: country || undefined,
        city: city || undefined,
        region: region || undefined,
        asn: asn || undefined,
        asOrganization: asOrganization || undefined,
        userAgent: userAgent || undefined
    };
}

export async function banIp(clientIp, pathname, env, now = Date.now(), meta = null) {
    if (!clientIp) return;
    const normalizedIp = clientIp.trim().toLowerCase();
    const expiresAt = now + BAN_TTL_MS;

    if (bannedIps.size >= MAX_IN_MEMORY_BANS && !bannedIps.has(normalizedIp)) {
        for (const [ip, exp] of bannedIps.entries()) {
            if (exp <= now) bannedIps.delete(ip);
        }
        if (bannedIps.size >= MAX_IN_MEMORY_BANS) {
            const oldestKey = bannedIps.keys().next().value;
            if (oldestKey !== undefined) bannedIps.delete(oldestKey);
        }
    }

    bannedIps.set(normalizedIp, expiresAt);
    notBannedIps.delete(normalizedIp);

    if (env && env.SECURITY_BANS && typeof env.SECURITY_BANS.put === 'function') {
        try {
            const extra = meta && typeof meta === 'object' ? meta : {};
            const payload = JSON.stringify({
                ip: normalizedIp,
                path: pathname,
                ...extra,
                bannedAt: now,
                expiresAt
            });
            await env.SECURITY_BANS.put(`ban:${normalizedIp}`, payload, {
                expirationTtl: BAN_TTL_SECONDS
            });
        } catch {}
    }
}

export async function unbanIp(clientIp, env) {
    if (!clientIp) return;
    const normalizedIp = clientIp.trim().toLowerCase();
    bannedIps.delete(normalizedIp);

    if (env && env.SECURITY_BANS && typeof env.SECURITY_BANS.delete === 'function') {
        try {
            await env.SECURITY_BANS.delete(`ban:${normalizedIp}`);
        } catch {}
    }
}

export function createForbiddenResponse(reason = 'Access Denied', extraHeaders = {}) {
    return new Response(`Access Denied // Security Telemetry Logged (${reason})`, {
        status: 403,
        statusText: 'Forbidden',
        headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'Cache-Control': 'no-store',
            'CDN-Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Robots-Tag': 'noindex, nofollow',
            ...extraHeaders
        }
    });
}

export function createNotFoundScannerResponse(reason = 'Not Found', extraHeaders = {}) {
    return new Response(`Not Found (${reason})`, {
        status: 404,
        statusText: 'Not Found',
        headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'Cache-Control': 'no-store',
            'CDN-Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Robots-Tag': 'noindex, nofollow',
            ...extraHeaders
        }
    });
}

export function isNonProductionHost(hostname, productionHostnames = []) {
    if (typeof hostname !== 'string' || !hostname.trim()) return false;
    const normalized = hostname.trim().toLowerCase();
    for (const prodHost of productionHostnames) {
        if (typeof prodHost === 'string' && normalized === prodHost.trim().toLowerCase()) {
            return false;
        }
    }
    return true;
}

export function injectStageNoIndexHtml(rawHtml, { isNonProd = false } = {}) {
    if (typeof rawHtml !== 'string' || !rawHtml || !isNonProd) {
        return { html: rawHtml, modified: false };
    }

    if (
        /<head\b/i.test(rawHtml) &&
        !/<meta\b[^>]*\bname\s*=\s*(?:"robots"|'robots')/i.test(rawHtml)
    ) {
        const html = rawHtml.replace(
            /(<head\b[^>]*>)/i,
            '$1\n<meta name="robots" content="noindex, nofollow">'
        );
        return { html, modified: true };
    }

    return { html: rawHtml, modified: false };
}

/**
 * Evaluates the honeypot, IP ban, and owner override state for an incoming request.
 * Returns `{ blockedResponse, setCookieHeader }`.
 */
export async function evaluateHoneypotRequest({
    request,
    url,
    env = {},
    now = Date.now(),
    cookieName = DEFAULT_OVERRIDE_COOKIE_NAME,
    tokenPrefix = 'ovr',
    allowPaths = null
}) {
    const clientIp = getClientIp(request);
    let setCookieHeader = null;

    // Use already-cached in-memory custom rules (zero KV reads on fast path)
    const customRules = cachedCustomRules && cachedCustomRulesUntil > now ? cachedCustomRules : null;

    const overrideCheck = hasValidOverrideSupply(request, url, env);
    if (overrideCheck.matched) {
        await unbanIp(clientIp, env);
        const secret = getOverrideSecret(env);
        setCookieHeader = buildOverrideCookieHeader(secret, { cookieName, tokenPrefix });

        if (isScannerPath(url.pathname, { allowPaths, customRules })) {
            return {
                blockedResponse: createForbiddenResponse(
                    'Scanner Probe Blocked // Owner Override Active',
                    { 'Set-Cookie': setCookieHeader }
                ),
                setCookieHeader
            };
        }
        return { blockedResponse: null, setCookieHeader };
    }

    const hasCookieOverride = hasValidOverrideCookie(request, env, { cookieName, tokenPrefix });
    const isExemptOwner = hasCookieOverride || isIpAllowlisted(clientIp, env);
    if (isExemptOwner) {
        if (clientIp && bannedIps.has(clientIp)) {
            await unbanIp(clientIp, env);
        }
        if (isScannerPath(url.pathname, { allowPaths, customRules })) {
            return {
                blockedResponse: createForbiddenResponse('Scanner Probe Blocked // Exempt Owner IP'),
                setCookieHeader: null
            };
        }
        return { blockedResponse: null, setCookieHeader: null };
    }

    // Verified search engine and social preview crawlers are never banned in memory or KV.
    // If a crawler IP was previously banned, auto-heals it and returns 404 + noindex on scanner paths.
    if (isVerifiedCrawler(request, clientIp)) {
        // Only touch KV when a ban actually exists: deletes are a scarce quota.
        if (clientIp && (await isIpBanned(clientIp, env, now))) {
            await unbanIp(clientIp, env);
        }
        if (isScannerPath(url.pathname, { allowPaths, customRules })) {
            return {
                blockedResponse: createNotFoundScannerResponse('Scanner Path Not Found'),
                setCookieHeader: null
            };
        }
        return { blockedResponse: null, setCookieHeader: null };
    }

    // Cheapest checks first: memory, then the built-in static path rules, and KV only for
    // requests that are not already caught by built-in strong traps.
    if (isIpBannedInMemory(clientIp, now)) {
        return {
            blockedResponse: createForbiddenResponse('IP Address Banned'),
            setCookieHeader: null
        };
    }

    const staticProbe = classifyScannerPath(url.pathname, { allowPaths, customRules });
    if (staticProbe === 'strong') {
        await banIp(clientIp, url.pathname, env, now, extractRequestMetadata(request, url));
        return {
            blockedResponse: createForbiddenResponse('Honeypot Triggered'),
            setCookieHeader: null
        };
    }

    // Load dynamic KV custom rules only when not already caught by a built-in strong trap
    // and only when env.ENABLE_DYNAMIC_KV_RULES !== 'false' (or when config:rules exists).
    let effectiveCustomRules = customRules;
    if (
        !effectiveCustomRules &&
        env &&
        env.SECURITY_BANS &&
        (env.ENABLE_DYNAMIC_KV_RULES === 'true' || env.ENABLE_DYNAMIC_KV_RULES === true)
    ) {
        effectiveCustomRules = await getCustomRules(env, now);
    }

    const probe =
        effectiveCustomRules !== customRules
            ? classifyScannerPath(url.pathname, { allowPaths, customRules: effectiveCustomRules })
            : staticProbe;

    if (probe === 'strong') {
        await banIp(clientIp, url.pathname, env, now, extractRequestMetadata(request, url));
        return {
            blockedResponse: createForbiddenResponse('Honeypot Triggered'),
            setCookieHeader: null
        };
    }
    if (probe === 'weak') {
        return {
            blockedResponse: createForbiddenResponse('Scanner Probe Blocked'),
            setCookieHeader: null
        };
    }

    if (await isIpBanned(clientIp, env, now)) {
        return {
            blockedResponse: createForbiddenResponse('IP Address Banned'),
            setCookieHeader: null
        };
    }

    return { blockedResponse: null, setCookieHeader: null };
}

/**
 * Factory creating a complete Cloudflare Pages / Workers `onRequest` middleware.
 */
export function createEdgeHoneypotMiddleware({
    apexHostname,
    wwwHostname,
    overrideCookieName = DEFAULT_OVERRIDE_COOKIE_NAME,
    tokenPrefix = 'ovr',
    allowPaths = null,
    securityHeaders = null
} = {}) {
    const prodHosts = [apexHostname, wwwHostname].filter(Boolean);

    async function finalizeResponse(request, url, response) {
        if (!response || !response.headers) return response;

        const isNonProd = prodHosts.length > 0 && isNonProductionHost(url && url.hostname, prodHosts);
        const isErrorStatus = typeof response.status === 'number' && response.status >= 400;
        const contentType = (response.headers.get('Content-Type') || '').toLowerCase();
        const isHtml = contentType.includes('text/html');
        const isHead = Boolean(request && request.method === 'HEAD');

        const headers = new Headers(response.headers);
        if (securityHeaders) {
            for (const [k, v] of Object.entries(securityHeaders)) {
                if (!headers.has(k)) {
                    headers.set(k, v);
                }
            }
        }

        if (isNonProd || isErrorStatus) {
            headers.set('X-Robots-Tag', 'noindex, nofollow');
        }

        if (isHtml && !isHead && isNonProd) {
            const rawHtml = await response.text();
            const { html, modified } = injectStageNoIndexHtml(rawHtml, { isNonProd });
            if (modified) {
                headers.delete('Content-Length');
            }
            return new Response(html, {
                status: response.status,
                statusText: response.statusText,
                headers
            });
        }

        if (!isNonProd && !isErrorStatus && !securityHeaders) {
            return response;
        }

        return new Response(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers
        });
    }

    async function onRequest(context) {
        const { request, env = {}, next } = context;
        const url = new URL(request.url);
        const now = Date.now();

        if (url.pathname === '/__health') {
            if (request.method !== 'GET' && request.method !== 'HEAD') {
                return finalizeResponse(
                    request,
                    url,
                    new Response('405 Method Not Allowed\n', {
                        status: 405,
                        statusText: 'Method Not Allowed',
                        headers: {
                            Allow: 'GET, HEAD',
                            'Content-Type': 'text/plain; charset=utf-8',
                            'Cache-Control': 'no-store',
                            'CDN-Cache-Control': 'no-store',
                            'X-Content-Type-Options': 'nosniff',
                            'X-Robots-Tag': 'noindex, nofollow'
                        }
                    })
                );
            }
            const body =
                request.method === 'HEAD' ? null : JSON.stringify({ ok: true, status: 'healthy' });
            return finalizeResponse(
                request,
                url,
                new Response(body, {
                    status: 200,
                    headers: {
                        'Content-Type': 'application/json; charset=utf-8',
                        'Cache-Control': 'no-store',
                        'CDN-Cache-Control': 'no-store',
                        'X-Content-Type-Options': 'nosniff'
                    }
                })
            );
        }

        if (
            prodHosts.length > 0 &&
            isNonProductionHost(url.hostname, prodHosts) &&
            url.pathname.toLowerCase() === '/robots.txt'
        ) {
            const body = request.method === 'HEAD' ? null : 'User-agent: *\nDisallow: /\n';
            return new Response(body, {
                status: 200,
                headers: {
                    'Content-Type': 'text/plain; charset=utf-8',
                    'Cache-Control': 'no-store',
                    'CDN-Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Robots-Tag': 'noindex, nofollow'
                }
            });
        }

        const { blockedResponse, setCookieHeader } = await evaluateHoneypotRequest({
            request,
            url,
            env,
            now,
            cookieName: overrideCookieName,
            tokenPrefix,
            allowPaths
        });

        if (blockedResponse) {
            return finalizeResponse(request, url, blockedResponse);
        }

        const upstreamRes =
            typeof next === 'function' ? await next() : new Response('OK', { status: 200 });
        if (!setCookieHeader) {
            return finalizeResponse(request, url, upstreamRes);
        }

        const headers = new Headers(upstreamRes.headers);
        headers.append('Set-Cookie', setCookieHeader);
        headers.set('Cache-Control', 'private, no-store, no-cache, must-revalidate');
        headers.set('CDN-Cache-Control', 'no-store');
        return finalizeResponse(
            request,
            url,
            new Response(upstreamRes.body, {
                status: upstreamRes.status,
                statusText: upstreamRes.statusText,
                headers
            })
        );
    }

    return { onRequest, finalizeResponse };
}

export {
    DEFAULT_AI_CONFIDENCE_THRESHOLD,
    DEFAULT_AI_MIN_MESSAGE_LENGTH,
    DEFAULT_AI_MODEL,
    DEFAULT_AI_TIMEOUT_MS,
    DEFAULT_EMAIL_TRAP_THRESHOLD,
    DEFAULT_MIN_SUBMIT_MS,
    DOMAIN_BAN_KV_PREFIX,
    EMAIL_BAN_KV_PREFIX,
    EMAIL_TRAP_KV_PREFIX,
    EMAIL_TRAP_TTL_SECONDS,
    FREE_EMAIL_PROVIDERS,
    SOLICITATION_PATTERNS,
    banEmailAddress,
    banEmailDomain,
    bannedDomains,
    bannedEmails,
    checkEmailOrDomainBan,
    checkSubmissionBlocklist,
    classifyInquiryWithAi,
    classifyPhoneQuality,
    clearEmailBans,
    clearGoogleJwksCache,
    countTopicKeywordMatches,
    deleteTrappedEmail,
    evaluateEmailHeuristics,
    evaluateEmailTrap,
    extractEmailDomain,
    extractMessageEntities,
    isFreeOrSharedEmailDomain,
    isPlaceholderPhone,
    listEmailAndDomainBans,
    listTrappedEmails,
    logTrappedEmail,
    normalizeEmailAddress,
    unbanEmailOrDomain,
    verifyGoogleIdToken
} from './email-trap.js';
