import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
    DOMAIN_BAN_KV_PREFIX,
    EMAIL_BAN_KV_PREFIX,
    EMAIL_TRAP_KV_PREFIX,
    bannedDomains,
    bannedEmails,
    bannedIps,
    clearBannedIps,
    clearGoogleJwksCache,
    deleteTrappedEmail,
    deriveOverrideToken,
    evaluateEmailHeuristics,
    evaluateEmailTrap,
    isFreeOrSharedEmailDomain,
    isPlaceholderPhone,
    listEmailAndDomainBans,
    listTrappedEmails,
    verifyGoogleIdToken
} from '../src/index.js';
import dashboardWorker from '../dashboard/worker.js';

function createKv() {
    const store = new Map();
    return {
        store,
        binding: {
            get: async (k) => store.get(k) || null,
            put: async (k, v) => {
                store.set(k, v);
            },
            delete: async (k) => {
                store.delete(k);
            },
            list: async ({ prefix = '', limit = 100 } = {}) => {
                const keys = [];
                for (const name of store.keys()) {
                    if (name.startsWith(prefix)) {
                        keys.push({ name });
                        if (keys.length >= limit) break;
                    }
                }
                return { keys };
            }
        }
    };
}

const SITE_OPTIONS = {
    siteName: 'Emerald Glen Equestrian Center',
    siteDomain: 'emerald-glen.com',
    cookieName: '__eg_studio_override',
    tokenPrefix: 'eg_ovr',
    topicDescription: 'Riding lessons, horse boarding, equine rehabilitation, and gift certificates.',
    topicKeywords: [
        'horse',
        'horses',
        'equine',
        'dressage',
        'riding',
        'lesson',
        'lessons',
        'boarding',
        'rehab',
        'rehabilitation',
        'gift certificate'
    ]
};

describe('email-trap module', () => {
    test('detects placeholder phone numbers without flagging valid test numbers', () => {
        assert.equal(isPlaceholderPhone('1000000000'), true);
        assert.equal(isPlaceholderPhone('0000000000'), true);
        assert.equal(isPlaceholderPhone('1234567890'), true);
        assert.equal(isPlaceholderPhone('555-555-5555'), true);
        assert.equal(isPlaceholderPhone('518-555-0192'), false);
        assert.equal(isPlaceholderPhone('518-768-1233'), false);
        assert.equal(isPlaceholderPhone(''), false);
    });

    test('traps Robert Hahn / Tourist catalogue solicitation verbatim, bans IP, and logs KV audit record', async () => {
        clearBannedIps();
        const kv = createKv();
        const env = { SECURITY_BANS: kv.binding };
        const attackerIp = '198.51.100.91';
        const request = new Request('https://www.emerald-glen.com/api/inquiry', {
            method: 'POST',
            headers: {
                'CF-Connecting-IP': attackerIp,
                'CF-IPCountry': 'DE'
            }
        });

        const result = await evaluateEmailTrap({
            request,
            env,
            submission: {
                name: 'Robert Hahn',
                email: 'robert@touristcraft.com',
                phone: '1000000000',
                interest: 'lessons',
                subject: 'Inquiry: Riding lessons (Robert Hahn)',
                message: [
                    'Hi,',
                    'I wrote to you through your website form a few days ago and wanted to follow up. I would like to add emerald-glen.com to Tourist. It is a catalogue of travel offers. The listing is free, we take no commission, and guests book with you directly.',
                    'A short "yes" to robert@touristcraft.com is all it takes, I\'ll do the rest. If you prefer, you can register yourself here: touristcraft.com',
                    'Not for you? Tell me and I\'ll leave it.',
                    'Thank you,',
                    'Robert',
                    'Tourist'
                ].join('\n')
            },
            options: SITE_OPTIONS
        });

        assert.equal(result.trapped, true);
        assert.equal(result.source, 'heuristics');
        assert.equal(result.banned, true);
        assert.ok(result.score >= 60);
        assert.ok(result.reasons.includes('placeholder_phone'));
        assert.ok(result.reasons.includes('directory_catalog_pitch'));
        assert.ok(result.reasons.includes('external_url_or_domain'));
        assert.equal(bannedIps.has(attackerIp), true);
        assert.equal(kv.store.has(`ban:${attackerIp}`), true);

        const logged = await listTrappedEmails(env);
        assert.equal(logged.length, 1);
        assert.equal(logged[0].ip, attackerIp);
        assert.equal(logged[0].email, 'robert@touristcraft.com');
        assert.equal(logged[0].source, 'heuristics');
        assert.ok(logged[0].key.startsWith(EMAIL_TRAP_KV_PREFIX));
    });

    test('traps SEO, web redesign, guest post, B2B loan pitches, and fast submissions', () => {
        const seo = evaluateEmailHeuristics(
            {
                name: 'Alex',
                email: 'alex@growthagency.io',
                phone: '518-555-0192',
                message:
                    'We specialize in SEO and link building to help you rank higher on Google with digital marketing. Check https://growthagency.io for details.'
            },
            SITE_OPTIONS
        );
        assert.equal(seo.trapped, true);
        assert.ok(seo.reasons.includes('seo_marketing_pitch'));

        const web = evaluateEmailHeuristics(
            {
                name: 'Sam',
                email: 'sam@webstudio.co',
                message:
                    'Our agency can redesign your website and boost your sales with a modern Shopify store. See https://webstudio.co'
            },
            SITE_OPTIONS
        );
        assert.equal(web.trapped, true);
        assert.ok(web.reasons.includes('web_dev_design_pitch'));

        const guestPost = evaluateEmailHeuristics(
            {
                name: 'Mia',
                email: 'mia@content.net',
                message:
                    'We have a partnership opportunity for a sponsored post and guest post with high domain authority links. Visit https://content.net'
            },
            SITE_OPTIONS
        );
        assert.equal(guestPost.trapped, true);
        assert.ok(guestPost.reasons.includes('b2b_sales_pitch'));

        const loan = evaluateEmailHeuristics(
            {
                name: 'Dan',
                email: 'dan@funding.biz',
                phone: '0000000000',
                message:
                    'We offer fast business loans and working capital with zero obligation. Not for you? Tell me and I will remove you.'
            },
            SITE_OPTIONS
        );
        assert.equal(loan.trapped, true);
        assert.ok(loan.reasons.includes('placeholder_phone'));

        const now = 1_700_000_000_000;
        const fastBot = evaluateEmailHeuristics(
            {
                name: 'Bot',
                email: 'bot@example.com',
                phone: '1234567890',
                startedAt: now - 400,
                message: 'Hello'
            },
            { ...SITE_OPTIONS, now }
        );
        assert.equal(fastBot.trapped, true);
        assert.ok(fastBot.reasons.includes('fast_submit'));
        assert.ok(fastBot.reasons.includes('placeholder_phone'));
    });

    test('allows legitimate inquiries including short, casual, and empty-message submissions', async () => {
        clearBannedIps();
        const kv = createKv();
        const env = { SECURITY_BANS: kv.binding };
        const cases = [
            {
                name: 'Sarah Miller',
                email: 'sarah@example.com',
                phone: '518-555-0192',
                interest: 'lessons',
                message: 'Hi! Looking for weekly beginner riding lessons for my 9-year-old daughter on weekends.'
            },
            {
                name: 'Mark Johnson',
                email: 'mark@example.com',
                phone: '518-555-0144',
                interest: 'rehabilitation',
                message: 'My gelding is recovering from a tendon injury and needs quiet pasture rehab board.'
            },
            {
                name: 'Emily Davis',
                email: 'emily@example.com',
                phone: '518-555-0118',
                interest: 'lessons',
                message: ''
            },
            {
                name: 'Chris Lee',
                email: 'chris@example.com',
                phone: '518-555-0177',
                interest: 'other',
                message: 'Are you open next Saturday morning? I would love to stop by and chat.'
            }
        ];

        for (const submission of cases) {
            const res = await evaluateEmailTrap({
                request: new Request('https://www.emerald-glen.com/api/inquiry', {
                    method: 'POST',
                    headers: { 'CF-Connecting-IP': '198.51.100.55' }
                }),
                env,
                submission,
                options: SITE_OPTIONS
            });
            assert.equal(res.trapped, false, `Expected clean inquiry for ${submission.name}`);
        }
        assert.equal(bannedIps.has('198.51.100.55'), false);
        assert.equal((await listTrappedEmails(env)).length, 0);
    });

    test('uses Workers AI hybrid classification for subtle off-topic pitches and fails open on errors', async () => {
        clearBannedIps();
        const kv = createKv();
        const attackerIp = '203.0.113.45';
        const subtlePitch = {
            name: 'Greg',
            email: 'greg@localplow.com',
            phone: '518-555-0181',
            interest: 'other',
            message: 'Hey neighbor, I run a commercial snow plowing and driveway sealing crew in Rensselaer County and have openings this winter.'
        };

        // 1. Object response from AI -> trapped
        const envObjectAi = {
            SECURITY_BANS: kv.binding,
            AI: {
                run: async () => ({
                    response: {
                        verdict: 'solicitation',
                        confidence: 0.94,
                        reason: 'Unsolicited commercial plowing pitch'
                    }
                })
            }
        };
        const aiTrapped = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': attackerIp }
            }),
            env: envObjectAi,
            submission: subtlePitch,
            options: SITE_OPTIONS
        });
        assert.equal(aiTrapped.trapped, true);
        assert.equal(aiTrapped.source, 'ai');
        assert.equal(aiTrapped.banned, true);
        assert.ok(aiTrapped.reasons.includes('ai_solicitation'));
        assert.equal(bannedIps.has(attackerIp), true);

        // 2. Stringified JSON response from AI -> parsed properly (fresh KV + distinct email)
        clearBannedIps();
        const kv2 = createKv();
        const envStringAi = {
            SECURITY_BANS: kv2.binding,
            AI: {
                run: async () => ({
                    response: '```json\n{"verdict":"off_topic","confidence":0.9,"reason":"Unrelated paving pitch"}\n```'
                })
            }
        };
        const aiStringTrapped = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.46' }
            }),
            env: envStringAi,
            submission: subtlePitch,
            options: SITE_OPTIONS
        });
        assert.equal(aiStringTrapped.trapped, true);
        assert.equal(aiStringTrapped.source, 'ai');

        // 3. On-topic AI verdict -> allowed
        clearBannedIps();
        const kv3 = createKv();
        const envOnTopicAi = {
            SECURITY_BANS: kv3.binding,
            AI: {
                run: async () => ({
                    response: { verdict: 'on_topic', confidence: 0.96, reason: 'Genuine lesson inquiry' }
                })
            }
        };
        const onTopicRes = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.47' }
            }),
            env: envOnTopicAi,
            submission: subtlePitch,
            options: SITE_OPTIONS
        });
        assert.equal(onTopicRes.trapped, false);

        // 4. Low-confidence off-topic -> allowed (conservative threshold)
        clearBannedIps();
        const kv4 = createKv();
        const envLowConfAi = {
            SECURITY_BANS: kv4.binding,
            AI: {
                run: async () => ({
                    response: { verdict: 'off_topic', confidence: 0.55, reason: 'Uncertain' }
                })
            }
        };
        const lowConfRes = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.48' }
            }),
            env: envLowConfAi,
            submission: subtlePitch,
            options: SITE_OPTIONS
        });
        assert.equal(lowConfRes.trapped, false);

        // 5. Failing AI -> fails open for clean inquiry, heuristics still catch obvious spam without calling AI
        clearBannedIps();
        const kv5 = createKv();
        let aiCalled = false;
        const envFailingAi = {
            SECURITY_BANS: kv5.binding,
            AI: {
                run: async () => {
                    aiCalled = true;
                    throw new Error('AI binding unavailable');
                }
            }
        };
        const failOpenRes = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.49' }
            }),
            env: envFailingAi,
            submission: subtlePitch,
            options: SITE_OPTIONS
        });
        assert.equal(aiCalled, true);
        assert.equal(failOpenRes.trapped, false);

        aiCalled = false;
        const heuristicFirst = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.50' }
            }),
            env: envFailingAi,
            submission: {
                name: 'Spammer',
                email: 'spam@agency.io',
                phone: '1000000000',
                message: 'Boost your sales with our SEO link building package at https://agency.io'
            },
            options: SITE_OPTIONS
        });
        assert.equal(heuristicFirst.trapped, true);
        assert.equal(aiCalled, false);
    });

    test('exempts allowlisted owner IPs and valid override cookies from banning', async () => {
        clearBannedIps();
        const kv = createKv();
        const ownerIp = '74.209.21.245';
        const spamSubmission = {
            name: 'Test Owner',
            email: 'owner@test.com',
            phone: '1000000000',
            message: 'We offer SEO and directory listing with no commission at https://example.org'
        };

        const allowlistedRes = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': ownerIp }
            }),
            env: { SECURITY_BANS: kv.binding, ALLOWLIST_IPS: ownerIp },
            submission: spamSubmission,
            options: SITE_OPTIONS
        });
        assert.equal(allowlistedRes.trapped, true);
        assert.equal(allowlistedRes.isExemptOwner, true);
        assert.equal(allowlistedRes.banned, false);
        assert.equal(bannedIps.has(ownerIp), false);

        const secret = 'override-secret-xyz';
        const token = deriveOverrideToken(secret, 'eg_ovr');
        const cookieIp = '74.209.21.246';
        const cookieRes = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: {
                    'CF-Connecting-IP': cookieIp,
                    Cookie: `__eg_studio_override=${encodeURIComponent(token)}`
                }
            }),
            env: { SECURITY_BANS: kv.binding, STUDIO_OVERRIDE_KEY: secret },
            submission: spamSubmission,
            options: SITE_OPTIONS
        });
        assert.equal(cookieRes.trapped, true);
        assert.equal(cookieRes.isExemptOwner, true);
        assert.equal(cookieRes.banned, false);
        assert.equal(bannedIps.has(cookieIp), false);
    });

    test('listTrappedEmails, deleteTrappedEmail, and dashboard worker endpoints work end to end', async () => {
        clearBannedIps();
        const kv = createKv();
        const env = { SECURITY_BANS: kv.binding };

        const trap = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '198.51.100.70' }
            }),
            env,
            submission: {
                name: 'Spammer',
                email: 'spam@example.org',
                phone: '1000000000',
                message: 'Free listing with no commission on https://example.org, not for you? Tell me.'
            },
            options: SITE_OPTIONS
        });
        assert.ok(trap.kvKey);

        const statsRes = await dashboardWorker.fetch(new Request('https://cf-hp-stats.emerald-glen.com/api/stats?days=7'), env);
        assert.equal(statsRes.status, 200);
        const statsJson = await statsRes.json();
        assert.equal(statsJson.trappedEmails.length, 1);
        assert.equal(statsJson.trappedEmails[0].key, trap.kvKey);

        const testRes = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-traps/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    phone: '1000000000',
                    message: 'We offer SEO and backlinks at https://seo-spam.biz'
                })
            }),
            env
        );
        assert.equal(testRes.status, 200);
        const testJson = await testRes.json();
        assert.equal(testJson.trapped, true);

        const delRes = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-traps/delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ key: trap.kvKey })
            }),
            env
        );
        assert.equal(delRes.status, 200);
        const delJson = await delRes.json();
        assert.equal(delJson.ok, true);
        assert.equal((await listTrappedEmails(env)).length, 0);
        assert.equal(await deleteTrappedEmail('ban:198.51.100.70', env), false);
    });

    test('layered IP + exact email + safeguarded full-domain blocking works end to end', async () => {
        clearBannedIps();
        const kv = createKv();
        let aiCalled = false;
        const env = {
            SECURITY_BANS: kv.binding,
            AI: {
                run: async () => {
                    aiCalled = true;
                    return { response: { verdict: 'on_topic', confidence: 0.99, reason: 'ok' } };
                }
            }
        };

        // 1. Robert Hahn triggers heuristics -> bans IP, exact email, and touristcraft.com domain
        const trap1 = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '198.51.100.91' }
            }),
            env,
            submission: {
                name: 'Robert Hahn',
                email: 'robert@touristcraft.com',
                phone: '1000000000',
                message:
                    'I wrote to you through your website form and would like to add emerald-glen.com to Tourist, a catalogue of travel offers. Listing is free, no commission. touristcraft.com'
            },
            options: SITE_OPTIONS
        });
        assert.equal(trap1.trapped, true);
        assert.equal(trap1.bannedEmail, 'robert@touristcraft.com');
        assert.equal(trap1.bannedDomain, 'touristcraft.com');
        assert.equal(kv.store.has(`${EMAIL_BAN_KV_PREFIX}robert@touristcraft.com`), true);
        assert.equal(kv.store.has(`${DOMAIN_BAN_KV_PREFIX}touristcraft.com`), true);

        // 2. Different rep on a brand-new IP from @touristcraft.com -> blocked immediately by domain_ban without calling AI
        aiCalled = false;
        const trap2 = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.199' }
            }),
            env,
            submission: {
                name: 'Sarah Jones',
                email: 'sarah@touristcraft.com',
                phone: '518-555-0192',
                message: 'Hi there, following up on our earlier note about your lessons.'
            },
            options: SITE_OPTIONS
        });
        assert.equal(trap2.trapped, true);
        assert.equal(trap2.source, 'domain_ban');
        assert.ok(trap2.reasons.includes('blocked_sender_domain'));
        assert.equal(aiCalled, false);
        assert.equal(bannedIps.has('203.0.113.199'), true);

        // 3. Spammer using gmail.com -> bans IP + exact email ONLY, never full gmail.com domain
        const gmailSpam = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '198.51.100.120' }
            }),
            env,
            submission: {
                name: 'SEO Guru',
                email: 'spammer123@gmail.com',
                phone: '1000000000',
                message: 'Boost your website with our SEO and link building package at https://seo-guru.biz'
            },
            options: SITE_OPTIONS
        });
        assert.equal(gmailSpam.trapped, true);
        assert.equal(gmailSpam.bannedEmail, 'spammer123@gmail.com');
        assert.equal(gmailSpam.bannedDomain, null);
        assert.equal(bannedDomains.has('gmail.com'), false);
        assert.equal(kv.store.has(`${DOMAIN_BAN_KV_PREFIX}gmail.com`), false);

        // Legitimate parent using gmail.com still passes cleanly
        const legitGmail = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '198.51.100.121' }
            }),
            env,
            submission: {
                name: 'Real Parent',
                email: 'realparent@gmail.com',
                phone: '518-555-0192',
                message: 'Looking for beginner riding lessons for my son.'
            },
            options: SITE_OPTIONS
        });
        assert.equal(legitGmail.trapped, false);

        // 4. Shared consumer/ISP/edu/gov/own domain safeguard checks
        assert.equal(isFreeOrSharedEmailDomain('gmail.com', 'emerald-glen.com'), true);
        assert.equal(isFreeOrSharedEmailDomain('nycap.rr.com', 'emerald-glen.com'), true);
        assert.equal(isFreeOrSharedEmailDomain('spectrum.net', 'emerald-glen.com'), true);
        assert.equal(isFreeOrSharedEmailDomain('harvard.edu', 'emerald-glen.com'), true);
        assert.equal(isFreeOrSharedEmailDomain('ny.gov', 'emerald-glen.com'), true);
        assert.equal(isFreeOrSharedEmailDomain('emerald-glen.com', 'emerald-glen.com'), true);
        assert.equal(isFreeOrSharedEmailDomain('touristcraft.com', 'emerald-glen.com'), false);

        // 5. Owner exemption does not create IP, email, or domain bans
        clearBannedIps();
        const ownerIp = '74.209.21.245';
        const ownerTest = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': ownerIp }
            }),
            env: { SECURITY_BANS: kv.binding, ALLOWLIST_IPS: ownerIp },
            submission: {
                name: 'Owner Test',
                email: 'test@customtestdomain.com',
                phone: '1000000000',
                message: 'Free listing with no commission at https://customtestdomain.com'
            },
            options: SITE_OPTIONS
        });
        assert.equal(ownerTest.trapped, true);
        assert.equal(ownerTest.isExemptOwner, true);
        assert.equal(ownerTest.banned, false);
        assert.equal(ownerTest.bannedEmail, null);
        assert.equal(ownerTest.bannedDomain, null);
        assert.equal(bannedEmails.has('test@customtestdomain.com'), false);
        assert.equal(bannedDomains.has('customtestdomain.com'), false);

        // 6. Dashboard /api/email-bans/add, /api/stats, and /api/email-bans/delete
        const refusedFree = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-bans/add', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: 'gmail.com' })
            }),
            env
        );
        assert.equal(refusedFree.status, 400);

        const addedDomain = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-bans/add', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: 'spambiz.io', reason: 'Manual test' })
            }),
            env
        );
        assert.equal(addedDomain.status, 200);
        const addedJson = await addedDomain.json();
        assert.equal(addedJson.record.key, `${DOMAIN_BAN_KV_PREFIX}spambiz.io`);

        const statsRes = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/stats?days=7'),
            env
        );
        const statsJson = await statsRes.json();
        assert.ok(statsJson.emailAndDomainBans.some((b) => b.key === `${DOMAIN_BAN_KV_PREFIX}spambiz.io`));

        // Dashboard /api/email-traps/test catches blocked domain both via email field and via message text
        const testSenderRes = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-traps/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: 'robert@spambiz.io', message: 'Hi' })
            }),
            env
        );
        const testSenderJson = await testSenderRes.json();
        assert.equal(testSenderJson.trapped, true);
        assert.equal(testSenderJson.source, 'domain_ban');

        const testMsgRes = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-traps/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: '', message: 'robert@spambiz.io' })
            }),
            env
        );
        const testMsgJson = await testMsgRes.json();
        assert.equal(testMsgJson.trapped, true);
        assert.equal(testMsgJson.source, 'domain_ban');

        // Throwaway Gmail sender mentioning a blocked domain in message body is also trapped
        const throwawayRes = await evaluateEmailTrap({
            request: new Request('https://www.emerald-glen.com/api/inquiry', {
                method: 'POST',
                headers: { 'CF-Connecting-IP': '203.0.113.210' }
            }),
            env,
            submission: {
                name: 'Robert',
                email: 'throwaway99@gmail.com',
                phone: '518-555-0192',
                message: 'Please reply to sales@touristcraft.com for details.'
            },
            options: SITE_OPTIONS
        });
        assert.equal(throwawayRes.trapped, true);
        assert.equal(throwawayRes.source, 'domain_ban');
        assert.equal(throwawayRes.bannedEmail, 'throwaway99@gmail.com');
        assert.equal(throwawayRes.bannedDomain, null);

        const delBan = await dashboardWorker.fetch(
            new Request('https://cf-hp-stats.emerald-glen.com/api/email-bans/delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ key: `${DOMAIN_BAN_KV_PREFIX}spambiz.io` })
            }),
            env
        );
        assert.equal(delBan.status, 200);
        assert.equal((await listEmailAndDomainBans(env)).some((b) => b.value === 'spambiz.io'), false);
    });

    test('verifyGoogleIdToken cryptographically verifies RS256 Google JWTs and enforces @gmail.com', async () => {
        clearGoogleJwksCache();
        const keyPair = await crypto.subtle.generateKey(
            {
                name: 'RSASSA-PKCS1-v1_5',
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: 'SHA-256'
            },
            true,
            ['sign', 'verify']
        );
        const pubJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
        pubJwk.kid = 'test-key-1';
        const jwks = { keys: [pubJwk] };
        const clientId = '815977672828-test.apps.googleusercontent.com';

        const toB64Url = (input) => {
            const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
            return Buffer.from(bytes).toString('base64url');
        };
        const signJwt = async (claims, kid = 'test-key-1') => {
            const header = toB64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid }));
            const payload = toB64Url(JSON.stringify(claims));
            const sig = await crypto.subtle.sign(
                'RSASSA-PKCS1-v1_5',
                keyPair.privateKey,
                new TextEncoder().encode(`${header}.${payload}`)
            );
            return `${header}.${payload}.${toB64Url(new Uint8Array(sig))}`;
        };

        const now = Date.now();
        const futureExp = Math.floor((now + 3600_000) / 1000);

        // 1. Valid @gmail.com token passes
        const validJwt = await signJwt({
            iss: 'https://accounts.google.com',
            aud: clientId,
            sub: '12345',
            email: 'Sarah.Miller@gmail.com',
            email_verified: true,
            name: 'Sarah Miller',
            exp: futureExp
        });
        const okRes = await verifyGoogleIdToken(validJwt, { clientId, jwks, now });
        assert.equal(okRes.valid, true);
        assert.equal(okRes.email, 'sarah.miller@gmail.com');
        assert.equal(okRes.name, 'Sarah Miller');

        // 2. Google Workspace account passes by default, fails only when requireGmail is true
        const workspaceJwt = await signJwt({
            iss: 'https://accounts.google.com',
            aud: clientId,
            email: 'craig@craigbrothers.com',
            email_verified: true,
            name: 'Craig Brothers',
            exp: futureExp
        });
        const wsAllowedRes = await verifyGoogleIdToken(workspaceJwt, { clientId, jwks, now });
        assert.equal(wsAllowedRes.valid, true);
        assert.equal(wsAllowedRes.email, 'craig@craigbrothers.com');

        const nonGmailRes = await verifyGoogleIdToken(workspaceJwt, {
            clientId,
            requireGmail: true,
            jwks,
            now
        });
        assert.equal(nonGmailRes.valid, false);
        assert.match(nonGmailRes.error, /@gmail\.com/);

        // 3. Wrong audience fails
        const wrongAudJwt = await signJwt({
            iss: 'https://accounts.google.com',
            aud: 'other-client.apps.googleusercontent.com',
            email: 'sarah@gmail.com',
            email_verified: true,
            exp: futureExp
        });
        assert.equal((await verifyGoogleIdToken(wrongAudJwt, { clientId, jwks, now })).valid, false);

        // 4. Expired token fails
        const expiredJwt = await signJwt({
            iss: 'https://accounts.google.com',
            aud: clientId,
            email: 'sarah@gmail.com',
            email_verified: true,
            exp: Math.floor((now - 120_000) / 1000)
        });
        assert.equal((await verifyGoogleIdToken(expiredJwt, { clientId, jwks, now })).valid, false);

        // 5. Unverified email fails
        const unverifiedJwt = await signJwt({
            iss: 'https://accounts.google.com',
            aud: clientId,
            email: 'sarah@gmail.com',
            email_verified: false,
            exp: futureExp
        });
        assert.equal((await verifyGoogleIdToken(unverifiedJwt, { clientId, jwks, now })).valid, false);

        // 6. Tampered payload fails signature check
        const parts = validJwt.split('.');
        const tamperedPayload = toB64Url(
            JSON.stringify({
                iss: 'https://accounts.google.com',
                aud: clientId,
                email: 'attacker@gmail.com',
                email_verified: true,
                exp: futureExp
            })
        );
        const tamperedJwt = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
        assert.equal((await verifyGoogleIdToken(tamperedJwt, { clientId, jwks, now })).valid, false);
    });
});
