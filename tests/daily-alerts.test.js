import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import dashboardWorker, {
    ALERT_LAST_RUN_KV_KEY,
    ALERT_SEEN_PATHS_KV_KEY,
    buildThreatAlertEmail,
    filterNewThreatCandidates,
    isBenignAlertPath,
    runDailyThreatCheck,
    suggestRuleTier
} from '../dashboard/worker.js';

function createMemoryKv() {
    const store = new Map();
    return {
        store,
        binding: {
            async get(k) {
                return store.has(k) ? store.get(k) : null;
            },
            async put(k, v) {
                store.set(k, String(v));
            },
            async delete(k) {
                store.delete(k);
            },
            async list({ prefix = '' } = {}) {
                const keys = [...store.keys()]
                    .filter((k) => k.startsWith(prefix))
                    .map((name) => ({ name }));
                return { keys, list_complete: true };
            }
        }
    };
}

describe('Daily Threat Alert Cron Engine (cf-hp-stats)', () => {
    test('isBenignAlertPath filters standard static, ACME, and public navigation paths', () => {
        for (const benign of [
            '/',
            '/robots.txt',
            '/favicon.ico',
            '/sitemap.xml',
            '/.well-known/acme-challenge/test-token-123',
            '/.well-known/security.txt',
            '/cdn-cgi/rum',
            '/contact',
            '/about',
            '/apple-touch-icon-120x120.png',
            '/images/missing-photo.jpg'
        ]) {
            assert.equal(isBenignAlertPath(benign), true, `Expected ${benign} to be treated as benign`);
        }

        for (const suspicious of [
            '/serviceAccountCredentials.json',
            '/.env1',
            '/public_html.zip',
            '/weird-new-cve-endpoint'
        ]) {
            assert.equal(isBenignAlertPath(suspicious), false, `Expected ${suspicious} not to be benign`);
        }
    });

    test('suggestRuleTier classifies credential/archive/dotfile probes as strong and generic paths as weak', () => {
        assert.equal(suggestRuleTier('/.new_secret_tool'), 'strong');
        assert.equal(suggestRuleTier('/dump_2026.zip'), 'strong');
        assert.equal(suggestRuleTier('/api/internal-probe'), 'weak');
    });

    test('filterNewThreatCandidates enforces minHits/minZones and 7-day KV deduplication', () => {
        const now = Date.parse('2026-12-18T13:00:00Z');
        const dedupeMs = 7 * 24 * 60 * 60 * 1000;
        const seenMap = {
            '/already-alerted-yesterday': now - 24 * 60 * 60 * 1000,
            '/expired-eight-days-ago': now - 8 * 24 * 60 * 60 * 1000
        };

        const uncaught = [
            { path: '/contact', count: 80, status: 404, zoneCount: 5, zones: ['a.com', 'b.com'] },
            { path: '/one-hit-typo', count: 1, status: 404, zoneCount: 1, zones: ['a.com'] },
            { path: '/api/v3/queue/details', count: 18, status: 504, zoneCount: 1, zones: ['emerald-glen.com'], hosts: ['sonarr.emerald-glen.com'] },
            { path: '/already-alerted-yesterday', count: 25, status: 404, zoneCount: 4, zones: ['a.com'] },
            { path: '/expired-eight-days-ago', count: 5, status: 404, zoneCount: 1, zones: ['a.com'], hosts: ['www.a.com'] },
            { path: '/new-cve-probe.json', count: 4, status: 404, zoneCount: 1, zones: ['a.com'], hosts: ['www.a.com'] },
            { path: '/multi-zone-probe', count: 2, status: 404, zoneCount: 2, zones: ['a.com', 'b.com'], hosts: ['www.a.com', 'b.com'] }
        ];

        const { candidates, nextSeen } = filterNewThreatCandidates(uncaught, seenMap, {
            minHits: 3,
            minZones: 2,
            now,
            dedupeMs
        });

        assert.deepEqual(
            candidates.map((c) => c.path),
            ['/expired-eight-days-ago', '/new-cve-probe.json', '/multi-zone-probe']
        );
        assert.deepEqual(candidates[2].hosts, ['www.a.com', 'b.com']);
        assert.equal(nextSeen['/new-cve-probe.json'], now);
        assert.equal(nextSeen['/already-alerted-yesterday'], seenMap['/already-alerted-yesterday']);
    });

    test('runDailyThreatCheck sends email only when new threats appear and deduplicates next day', async () => {
        const kv = createMemoryKv();
        const sentEmails = [];
        const env = {
            SECURITY_BANS: kv.binding,
            CF_ANALYTICS_TOKEN: 'test-token',
            ALERT_MAIL_TO: 'craig@craigbrothers.com',
            ALERT_MAIL_FROM: 'honeypot@emerald-glen.com',
            ALERT_MIN_HITS: '3',
            ALERT_MIN_ZONES: '2',
            ALERT_DEDUPE_DAYS: '7',
            EMAIL: {
                async send(payload) {
                    sentEmails.push(payload);
                    return { messageId: 'msg-test-001' };
                }
            }
        };

        const day1 = Date.parse('2026-12-18T13:00:00Z');
        const mockTelemetryQuiet = async () => ({
            configured: true,
            error: null,
            generatedAt: new Date(day1).toISOString(),
            totalTrapHits: 400,
            total403Blocks: 350,
            domainMatrix: [{ zone: 'emerald-glen.com' }],
            uncaughtPaths: [
                { path: '/contact', count: 20, status: 404, zoneCount: 3, zones: ['emerald-glen.com'] },
                { path: '/typo-once', count: 1, status: 404, zoneCount: 1, zones: ['emerald-glen.com'] }
            ]
        });

        // 1. Quiet day -> zero email sent
        const resQuiet = await runDailyThreatCheck(env, { now: day1, fetchTelemetryFn: mockTelemetryQuiet });
        assert.equal(resQuiet.ok, true);
        assert.equal(resQuiet.newThreatsCount, 0);
        assert.equal(resQuiet.emailSent, false);
        assert.equal(sentEmails.length, 0);
        assert.ok(kv.store.has(ALERT_LAST_RUN_KV_KEY));

        // 2. New threat appears -> email sent and recorded in KV
        const mockTelemetryThreat = async () => ({
            configured: true,
            error: null,
            generatedAt: new Date(day1).toISOString(),
            totalTrapHits: 512,
            total403Blocks: 490,
            domainMatrix: [{ zone: 'emerald-glen.com' }, { zone: 'craigbrothers.com' }],
            uncaughtPaths: [
                {
                    path: '/new-mcp-token.json',
                    count: 14,
                    status: 404,
                    zoneCount: 3,
                    zones: ['artificialintegritymusic.com', 'craigbrothers.com', 'emerald-glen.com']
                }
            ]
        });

        const resAlert = await runDailyThreatCheck(env, { now: day1, fetchTelemetryFn: mockTelemetryThreat });
        assert.equal(resAlert.ok, true);
        assert.equal(resAlert.newThreatsCount, 1);
        assert.equal(resAlert.emailSent, true);
        assert.equal(sentEmails.length, 1);
        assert.equal(sentEmails[0].to[0].email, 'craig@craigbrothers.com');
        assert.equal(sentEmails[0].from.email, 'honeypot@emerald-glen.com');
        assert.ok(sentEmails[0].subject.includes('1 new unmatched probe path'));
        assert.ok(sentEmails[0].text.includes('/new-mcp-token.json'));
        assert.ok(sentEmails[0].html.includes('/new-mcp-token.json'));
        assert.ok(kv.store.has(ALERT_SEEN_PATHS_KV_KEY));

        // 3. Same probe repeats 24h later -> deduped, zero duplicate email
        const day2 = day1 + 24 * 60 * 60 * 1000;
        const resRepeat = await runDailyThreatCheck(env, { now: day2, fetchTelemetryFn: mockTelemetryThreat });
        assert.equal(resRepeat.ok, true);
        assert.equal(resRepeat.newThreatsCount, 0);
        assert.equal(resRepeat.emailSent, false);
        assert.equal(sentEmails.length, 1);
    });

    test('buildThreatAlertEmail escapes HTML in probe paths safely and displays Target FQDNs', () => {
        const msg = buildThreatAlertEmail({
            newThreats: [
                {
                    path: '/<script>alert(1)</script>',
                    count: 9,
                    status: 404,
                    zoneCount: 2,
                    zones: ['emerald-glen.com', 'brothersblues.com'],
                    hosts: ['www.emerald-glen.com', 'brothersblues.com'],
                    suggestedTier: 'weak'
                }
            ],
            telemetry: { totalTrapHits: 10, total403Blocks: 8 },
            activeBansCount: 4
        });
        assert.equal(msg.html.includes('<script>'), false);
        assert.ok(msg.html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
        assert.ok(msg.text.includes('www.emerald-glen.com'));
        assert.ok(msg.html.includes('Target FQDNs'));
        assert.ok(msg.html.includes('www.emerald-glen.com'));
    });

    test('dashboard root renders full-width Uncaught Probe Candidates section grouped by FQDN', async () => {
        const res = await dashboardWorker.fetch(new Request('https://cf-hp-stats.emerald-glen.com/'), {});
        assert.equal(res.status, 200);
        const html = await res.text();
        assert.ok(html.includes('id="uncaught-table-wrap" style="max-height: 640px;"'));
        assert.ok(html.includes('id="uncaught-filter"'));
        assert.ok(html.includes('id="uncaught-host-filter"'));
        assert.ok(html.includes('id="uncaught-show-5xx"'));
        assert.ok(html.includes('id="uncaught-show-wellknown"'));
        assert.ok(html.includes('<th>FQDN</th>'));
        assert.ok(html.includes('id="toggle-uncaught-size-btn"'));
        assert.ok(html.includes('id="uncaught-count-badge"'));
        assert.ok(html.includes('id="uncaught-paths-tbody"'));
    });
});
