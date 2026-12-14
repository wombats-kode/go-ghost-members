// Run inside an official Ghost image by scripts/verify-ghost.py.
// Uses installed upstream services, synthetic members and an ephemeral signing key.
// Only public keys, synthetic profiles and fixed-time test proofs leave the process.
const {createRequire} = require('node:module');
const crypto = require('node:crypto');
const root = '/var/lib/ghost/current';
const ghostRequire = createRequire(`${root}/package.json`);
const release = ghostRequire('./package.json').version;
const expectedRelease = process.env.EXPECTED_GHOST_RELEASE;
if (release !== expectedRelease) throw new Error(`Wrong fixture image version: ${release}`);
// From 6.83.0 Ghost's models need the adapter manager registered first; same steps as Ghost's MigratorConfig.
if (require('node:fs').existsSync(`${root}/core/legacy-registry`)) {
    ghostRequire('./core/legacy-registry').registerAdapterManager(ghostRequire('./bootstrap').composition.provideAdapterManager());
}
const TokenService = ghostRequire('./core/server/services/members/members-api/services/token-service');
const MemberService = ghostRequire('./core/server/services/members/members-api/services/member-bread-service');
const serializer = ghostRequire('./core/server/api/endpoints/utils/serializers/output/members');
const nql = ghostRequire('@tryghost/nql');
const now = '2026-10-17T12:00:00.000Z';
Date.now = () => new Date(now).getTime();
const issuer = 'https://ghost.example.test/members/api';
const uuid = '01234567-89ab-cdef-0123-456789abcdef';
const tierID = '1123456789abcdef01234567';
const {privateKey, publicKey} = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
const {kty, n, e} = publicKey.export({format: 'jwk'});
const kid = crypto.createHash('sha256').update(JSON.stringify({e, kty, n})).digest('base64url');
const jwks = {keys: [{kty, n, e, kid, use: 'sig'}]};
const tokens = release === '6.67.0'
    ? new TokenService({issuer,
        privateKey: privateKey.export({type: 'pkcs1', format: 'pem'}),
        publicKey: publicKey.export({type: 'pkcs1', format: 'pem'})})
    : new TokenService({issuer, signingKeys: {
        getSigningKey: async () => ({privateKey, kid, legacy: false}),
        getJwks: async () => jwks
    }});
const service = new MemberService({memberRepository: {
    isActiveSubscriptionStatus: state => ['active', 'trialing', 'past_due', 'unpaid'].includes(state)
}});

function member(status, expiry) {
    const tier = {id: tierID, name: 'Fixture tier', type: 'paid', active: true, expiry_at: expiry};
    const data = {
        id: '0123456789abcdef01234567', uuid, email: 'member@example.com', name: 'Fixture member',
        status, labels: [{id: '2123456789abcdef01234567', name: 'Organisers'}],
        products: status === 'free' ? [] : [tier], productEvents: [{product_id: tierID, action: 'added', created_at: now}],
        subscriptions: status === 'paid' ? [{
            id: 'sub_fixture', status: 'active', start_date: now, current_period_end: expiry, cancel_at_period_end: true,
            price: {id: 'price_fixture', product: {id: 'prod_fixture', product_id: tierID}}
        }] : []
    };
    service.attachSubscriptionsToMember(data, new Map([[data.id, {cadence: 'year', currency: 'EUR', amount: 5000}]]));
    const frame = {options: {}};
    serializer.read(data, {}, frame);
    return frame.response.members[0];
}

(async () => {
    // Exercise Ghost's actual NQL parser for a literal containing quote/backslash.
    const email = "o'brien\\test@example.com";
    const escaped = email.replace(/'/g, "\\'");
    const parsed = nql(`email:'${escaped}'`).toJSON();
    if (parsed.email?.$eq !== email && parsed.email !== email) {
        throw new Error(`NQL literal did not round-trip: ${JSON.stringify(parsed)}`);
    }
    // Member discovery uses Ghost's server-side contains operators and OR group;
    // parsing this with the pinned runtime guards the adapter's exact NQL shape.
    const search = nql("(name:~'Ann',email:~'Ann')").toJSON();
    if (!Array.isArray(search.$or) || search.$or.length !== 2 || !(search.$or[0]?.name?.$regex instanceof RegExp)
        || !(search.$or[1]?.email?.$regex instanceof RegExp) || !search.$or.every(v => Object.values(v)[0].$regex.test('Ann Other'))) {
        throw new Error(`NQL member search did not parse: ${JSON.stringify(search)}`);
    }
    const result = {
        release, now, issuer, jwks,
        identity: await tokens.encodeIdentityToken({sub: 'member@example.com'}),
        entitlement: await tokens.encodeEntitlementToken({sub: 'member@example.com', memberUuid: uuid, paid: true, activeTierIds: [tierID]}),
        members: [
            member('free', null),
            member('paid', '2026-10-18T12:00:00.000Z'),
            member('paid', '2026-10-16T12:00:00.000Z'),
            member('comped', '2026-10-18T12:00:00.000Z'),
            member('comped', null),
            member('comped', '2026-10-16T12:00:00.000Z'),
            member('gift', '2026-10-18T12:00:00.000Z'),
            member('gift', '2026-10-16T12:00:00.000Z')
        ]
    };
    process.stdout.write(JSON.stringify(result, null, 2)+'\n');
})().catch(err => { console.error(err); process.exitCode = 1; });
