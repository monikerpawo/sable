'use strict';

const test = require('node:test');
const assert = require('node:assert');

const {
  parseSetCookie,
  serialiseSetCookie,
  rewriteSetCookie,
  rewriteSetCookieList,
  parseCookieHeader,
  serialiseCookieHeader,
  isDomainOf,
  filterCookieHeaderForUpstream,
  registrableDomain,
  CookieJar
} = require('../src/main/proxy/cookies');

const OPTS = {
  baseDomain: 'sable.test',
  phishHost: 'login.sable.test',
  origHost: 'login.microsoftonline.com',
  origDomains: ['microsoftonline.com', 'live.com', 'microsoft.com']
};

function attrsOf(header) {
  const parsed = parseSetCookie(header);
  const out = {};
  for (const a of parsed.attrs) out[a.name] = a.value;
  return out;
}

test('parseSetCookie handles attributes with and without values', () => {
  const c = parseSetCookie('a=b; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600');
  assert.strictEqual(c.name, 'a');
  assert.strictEqual(c.value, 'b');
  assert.deepStrictEqual(
    c.attrs.map((x) => [x.name, x.value]),
    [['path', '/'], ['secure', null], ['httponly', null], ['samesite', 'Lax'], ['max-age', '3600']]
  );
  assert.strictEqual(serialiseSetCookie(c), 'a=b; path=/; secure; httponly; samesite=Lax; max-age=3600');
});

test('parseSetCookie keeps "=" inside the value', () => {
  const c = parseSetCookie('ESTSAUTH=AQABAAIAAA==; path=/; secure');
  assert.strictEqual(c.name, 'ESTSAUTH');
  assert.strictEqual(c.value, 'AQABAAIAAA==');
});

// --- __Host- ---------------------------------------------------------------

test('__Host-: Domain is REMOVED (browser rejects __Host- with Domain)', () => {
  const out = rewriteSetCookie(
    '__Host-1PLSID=abc123; Domain=.google.com; Path=/; Secure; HttpOnly',
    { ...OPTS, origHost: 'accounts.google.com', origDomains: ['google.com'] }
  );
  const a = attrsOf(out);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(a, 'domain'), false, out);
  assert.strictEqual(a.path, '/');
  assert.strictEqual(Object.prototype.hasOwnProperty.call(a, 'secure'), true);
});

test('__Host-: a Domain from the phish apex is also removed', () => {
  const out = rewriteSetCookie(
    '__Host-GAPS=x; Domain=sable.test; Path=/; Secure',
    { ...OPTS, origHost: 'accounts.google.com', origDomains: ['google.com'] }
  );
  assert.doesNotMatch(out, /domain=/i);
});

test('__Host-: Path is forced to exactly "/" even if origin said /foo', () => {
  const out = rewriteSetCookie(
    '__Host-GAPS=x; Path=/accounts; Secure',
    { ...OPTS, origHost: 'accounts.google.com' }
  );
  assert.strictEqual(attrsOf(out).path, '/');
});

test('__Host-: missing Path and Secure are added', () => {
  const out = rewriteSetCookie(
    '__Host-X=y; HttpOnly',
    { ...OPTS, origHost: 'accounts.google.com' }
  );
  const a = attrsOf(out);
  assert.strictEqual(a.path, '/');
  assert.strictEqual(Object.prototype.hasOwnProperty.call(a, 'secure'), true);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(a, 'domain'), false);
});

test('__Host-: value is never touched', () => {
  const out = rewriteSetCookie(
    '__Host-1PLSID=AwBz+Z/x==; Domain=.google.com; Path=/; Secure',
    { ...OPTS, origHost: 'accounts.google.com', origDomains: ['google.com'] }
  );
  assert.match(out, /^__Host-1PLSID=AwBz\+Z\/x==;/);
});

// --- __Secure- -------------------------------------------------------------

test('__Secure-: Domain is REWRITTEN to the base domain, not dropped', () => {
  const out = rewriteSetCookie(
    '__Secure-1PSID=abc; Domain=.google.com; Path=/; Secure; HttpOnly',
    { ...OPTS, origHost: 'accounts.google.com', origDomains: ['google.com'] }
  );
  const a = attrsOf(out);
  assert.strictEqual(a.domain, 'sable.test', out);
  assert.strictEqual(a.path, '/');
});

test('__Secure-: Domain is re-added when origin omitted it', () => {
  const out = rewriteSetCookie(
    '__Secure-3PSID=abc; Path=/; Secure',
    { ...OPTS, origHost: 'accounts.google.com', origDomains: ['google.com'] }
  );
  const a = attrsOf(out);
  assert.strictEqual(a.domain, 'sable.test', out);
});

test('__Host- and __Secure- side by side in one response', () => {
  const headers = [
    '__Host-1PLSID=one; Domain=.google.com; Path=/; Secure',
    '__Host-GAPS=two; Domain=.google.com; Path=/; Secure',
    '__Secure-1PSID=three; Domain=.google.com; Path=/; Secure',
    'SAPISID=four; Domain=.google.com; Path=/; Secure'
  ];
  const out = rewriteSetCookieList(headers, {
    ...OPTS, origHost: 'accounts.google.com', origDomains: ['google.com']
  });
  assert.strictEqual(out.length, 4);

  const host = out.filter((h) => h.startsWith('__Host-'));
  const secure = out.filter((h) => h.startsWith('__Secure-'));
  for (const h of host) {
    assert.doesNotMatch(h, /domain=/i);
    assert.match(h, /path=\//i);
    assert.match(h, /secure\b/i);
  }
  for (const h of secure) {
    assert.match(h, /domain=sable\.test/i);
  }
  assert.match(out[3], /domain=sable\.test/i);
});

// --- ordinary cookies ------------------------------------------------------

test('ordinary cookie domain is re-pointed at the base domain', () => {
  const out = rewriteSetCookie(
    'ESTSAUTH=v; Domain=login.microsoftonline.com; Path=/; Secure; HttpOnly',
    OPTS
  );
  assert.match(out, /domain=sable\.test/);
  assert.match(out, /httponly/i);
});

test('foreign third-party domain is left intact', () => {
  const out = rewriteSetCookie(
    'partner=1; Domain=adnetwork.example; Path=/; Secure; SameSite=None',
    OPTS
  );
  assert.match(out, /domain=adnetwork\.example/);
  assert.match(out, /secure\b/i);
});

test('SameSite=None without Secure gains Secure', () => {
  const out = rewriteSetCookie('a=b; Path=/; SameSite=None', OPTS);
  assert.match(out, /secure\b/i);
});

test('host-only cookie with no Domain stays host-only', () => {
  const out = rewriteSetCookie('a=b; Path=/; Secure', OPTS);
  assert.doesNotMatch(out, /domain=/i);
});

test('Max-Age=0 (deletion) survives with attributes intact', () => {
  const out = rewriteSetCookie(
    'ESTSAUTH=; Domain=.microsoftonline.com; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    OPTS
  );
  const a = attrsOf(out);
  assert.strictEqual(a['max-age'], '0');
  assert.strictEqual(a.expires, 'Thu, 01 Jan 1970 00:00:00 GMT');
  assert.strictEqual(a.domain, 'sable.test');
});

test('garbage Set-Cookie returns null rather than throwing', () => {
  assert.strictEqual(rewriteSetCookie('', OPTS), null);
  assert.strictEqual(rewriteSetCookie('novalue', OPTS), null);
  assert.strictEqual(rewriteSetCookie(undefined, OPTS), null);
});

test('host_cookie_scope (opt-in): origin-host Domain stays on the phish host', () => {
  const opts = {
    baseDomain: 'sable.test',
    phishHost: 'ylogin.sable.test',
    origHost: 'login.yahoo.com',
    origDomains: ['yahoo.com']
  };
  const live = 'AS=v=1&s=abc; Domain=login.yahoo.com; Path=/; Secure; HttpOnly';
  const cleaner = 'AS=COOKIECLEANER; Expires=Sat, 22-Nov-1980 20:00:00 GMT; Domain=.yahoo.com; Path=/';

  // default (flag off): old apex-collapsing behaviour, Microsoft unchanged
  assert.strictEqual(attrsOf(rewriteSetCookie(live, opts)).domain, 'sable.test');

  // opted in: narrow host cookie kept on the phish host, cleaner still apex
  assert.strictEqual(attrsOf(rewriteSetCookie(live, { ...opts, hostCookieScope: true })).domain, 'ylogin.sable.test');
  assert.strictEqual(attrsOf(rewriteSetCookie(cleaner, { ...opts, hostCookieScope: true })).domain, 'sable.test');

  // Microsoft (flag off) keeps a host-scoped Domain on the apex, exactly as before
  assert.strictEqual(
    attrsOf(rewriteSetCookie('esctx=a; Domain=.login.microsoftonline.com; Path=/', {
      baseDomain: 'sable.test',
      phishHost: 'login.sable.test',
      origHost: 'login.microsoftonline.com',
      origDomains: ['microsoftonline.com']
    })).domain,
    'sable.test'
  );
});

// --- jar-side helpers ------------------------------------------------------

test('parseCookieHeader / serialiseCookieHeader round-trip', () => {
  const parsed = parseCookieHeader('A1=abc; Y=def; T=ghi');
  assert.deepStrictEqual(parsed, [
    { name: 'A1', value: 'abc' },
    { name: 'Y', value: 'def' },
    { name: 'T', value: 'ghi' }
  ]);
  assert.strictEqual(serialiseCookieHeader(parsed), 'A1=abc; Y=def; T=ghi');
});

test('isDomainOf is suffix-safe', () => {
  assert.strictEqual(isDomainOf('a.example.com', 'example.com'), true);
  assert.strictEqual(isDomainOf('example.com', 'example.com'), true);
  assert.strictEqual(isDomainOf('badexample.com', 'example.com'), false);
  assert.strictEqual(isDomainOf('.example.com', 'example.com'), true);
});

test('outbound cookies are scoped to the upstream registrable domain', () => {
  const jar = new CookieJar();
  const meta = (origHost) => ({ baseDomain: 'sable.test', phishHost: 'x.sable.test', origHost });
  jar.store('ESTSAUTH=aaa; Domain=live.com; Path=/', meta('login.live.com'));
  jar.store('buid=bbb; Domain=live.com; Path=/', meta('login.live.com'));
  jar.store('esctx=ccc; Domain=microsoftonline.com; Path=/', meta('login.microsoftonline.com'));
  jar.store('__Host-MSAAUTH=ddd; Path=/', meta('login.live.com'));
  jar.store('MUID=eee; Domain=microsoft.com; Path=/', meta('account.microsoft.com'));
  const header = '__sable_sid_microsoft=s1; ESTSAUTH=aaa; buid=bbb; esctx=ccc; __Host-MSAAUTH=ddd; MUID=eee; jsset=zzz';
  assert.strictEqual(registrableDomain('ipv6.login.live.com'), 'live.com');
  const forFpt = filterCookieHeaderForUpstream(header, jar, 'fpt.live.com');
  assert.match(forFpt, /ESTSAUTH=aaa/);
  assert.match(forFpt, /buid=bbb/);
  assert.doesNotMatch(forFpt, /esctx=ccc/);
  assert.doesNotMatch(forFpt, /MUID=eee/);
  // JS-set cookies the jar does not know stay.
  assert.match(forFpt, /jsset=zzz/);
  // Host-only cookie follows its exact host.
  const forLive = filterCookieHeaderForUpstream(header, jar, 'login.live.com');
  assert.match(forLive, /__Host-MSAAUTH=ddd/);
  assert.doesNotMatch(filterCookieHeaderForUpstream(header, jar, 'account.microsoft.com'), /__Host-MSAAUTH=ddd/);
});

test('a Domain cookie follows its domain, not the host that set it', () => {
  // MSA sets NAP/MSPPre/MSPAuth as `Domain=.live.com` while the browser is on an
  // AAD host, so their recorded origHost is microsoftonline.com. The
  // select-account POST to login.live.com/ppsecure must still carry them
  // (BUGS 6o: dropping them gave "contextID ... did not have a matching cookie").
  const jar = new CookieJar();
  const meta = (origHost) => ({ baseDomain: 'sable.test', phishHost: 'x.sable.test', origHost });
  jar.store('NAP=ctx; Domain=live.com; Path=/', meta('login.microsoftonline.com'));
  jar.store('MSPAuth=abc; Domain=live.com; Path=/', meta('login.microsoftonline.com'));
  jar.store('esctx=ccc; Domain=microsoftonline.com; Path=/', meta('login.microsoftonline.com'));
  const header = 'NAP=ctx; MSPAuth=abc; esctx=ccc';
  const post = filterCookieHeaderForUpstream(header, jar, 'login.live.com');
  assert.match(post, /NAP=ctx/);
  assert.match(post, /MSPAuth=abc/);
  assert.doesNotMatch(post, /esctx=ccc/);
  // The AAD host still gets its own domain's cookies and not the live ones.
  const aad = filterCookieHeaderForUpstream(header, jar, 'login.microsoftonline.com');
  assert.match(aad, /esctx=ccc/);
  assert.doesNotMatch(aad, /NAP=ctx/);
  // A different registrable domain gets neither.
  assert.strictEqual(filterCookieHeaderForUpstream(header, jar, 'outlook.office365.com'), '');
});

test('a legacy replay jar keeps its Domain cookies on the declared origins', () => {
  // Snapshots captured before `origDomain` have the original Domain collapsed
  // onto our apex, so a record looks like a broad cookie on the apex. It must
  // still reach live.com, or the replay's account picker dies.
  const jar = new CookieJar();
  const meta = (origHost) => ({ baseDomain: 'sable.test', phishHost: 'live.sable.test', origHost, origDomains: ['live.com', 'microsoftonline.com', 'microsoft.com'] });
  const nap = jar.store('NAP=ctx; Domain=live.com; Path=/', meta('login.microsoftonline.com'));
  const hostOnly = jar.store('__Host-MSAAUTH=ho; Path=/', meta('login.microsoftonline.com'));
  for (const c of [nap, hostOnly]) delete c.origDomain;
  assert.strictEqual(nap.domain.replace(/^\./, ''), 'sable.test');
  const extra = ['live.com', 'microsoftonline.com', 'microsoft.com'];
  const out = filterCookieHeaderForUpstream('NAP=ctx; __Host-MSAAUTH=ho', jar, 'login.live.com', undefined, extra);
  assert.match(out, /NAP=ctx/);
  // Host-only stays on its own host even with the origin set.
  assert.doesNotMatch(out, /__Host-MSAAUTH=ho/);
  assert.match(filterCookieHeaderForUpstream('__Host-MSAAUTH=ho', jar, 'login.microsoftonline.com', undefined, extra), /__Host-MSAAUTH=ho/);
});

test('the outbound cookie header is size-capped, auth cookies first', () => {
  const jar = new CookieJar();
  const meta = (origHost) => ({ baseDomain: 'sable.test', phishHost: 'x.sable.test', origHost });
  const parts = ['ESTSAUTHPERSISTENT=big; Domain=live.com'];
  jar.store('ESTSAUTHPERSISTENT=big; Domain=live.com', meta('login.live.com'));
  for (let i = 0; i < 40; i++) {
    jar.store(`pad${i}=${'x'.repeat(400)}; Domain=live.com`, meta('login.live.com'));
    parts.push(`pad${i}=${'x'.repeat(400)}`);
  }
  const out = filterCookieHeaderForUpstream(parts.join('; '), jar, 'fpt.live.com', 3000);
  assert.ok(out.length <= 3000, String(out.length));
  assert.match(out, /ESTSAUTHPERSISTENT=big/);
});

test('the size cap keeps AAD session-context cookies over padding', () => {
  const jar = new CookieJar();
  const meta = (origHost) => ({ baseDomain: 'sable.test', phishHost: 'x.sable.test', origHost });
  const parts = [];
  for (let i = 0; i < 40; i++) {
    jar.store(`pad${i}=${'x'.repeat(400)}; Domain=microsoftonline.com`, meta('login.microsoftonline.com'));
    parts.push(`pad${i}=${'x'.repeat(400)}`);
  }
  // Session-context cookies arrive last in the browser's header.
  jar.store('esctx=ctx; Domain=microsoftonline.com', meta('login.microsoftonline.com'));
  jar.store('buid=bid; Domain=microsoftonline.com', meta('login.microsoftonline.com'));
  parts.push('esctx=ctx', 'buid=bid');
  const out = filterCookieHeaderForUpstream(parts.join('; '), jar, 'login.microsoftonline.com', 3000);
  assert.ok(out.length <= 3000, String(out.length));
  assert.match(out, /esctx=ctx/);
  assert.match(out, /buid=bid/);
});

test('extra domains carry consumer SSO cookies onto an AAD host', () => {
  const jar = new CookieJar();
  const meta = (origHost) => ({ baseDomain: 'sable.test', phishHost: 'x.sable.test', origHost });
  jar.store('MSPAuth=abc; Domain=live.com; Path=/', meta('login.live.com'));
  const header = 'MSPAuth=abc';
  assert.strictEqual(filterCookieHeaderForUpstream(header, jar, 'login.microsoftonline.com'), '');
  assert.strictEqual(filterCookieHeaderForUpstream(header, jar, 'login.microsoftonline.com', undefined, ['live.com']), 'MSPAuth=abc');
});
