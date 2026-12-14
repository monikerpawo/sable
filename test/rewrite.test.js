'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const {
  rewriteHtml,
  rewriteUrl,
  rewriteSrcset,
  buildHostMap,
  buildTextReplacer,
  fixFlightRows,
  fixRscFlightHtml,
  streamHtml,
  unmapHostsInText,
  unmapUrl,
  mapHost
} = require('../src/main/proxy/rewrite');

const ROOT = path.resolve(__dirname, '..');
const fixture = (name) => fs.readFileSync(path.join(ROOT, 'testdata', name), 'utf8');

const HOSTS = [
  { orig: 'login.microsoftonline.com', phish: 'login.sable.test' },
  { orig: 'login.live.com', phish: 'live.sable.test' },
  { orig: 'login.microsoft.com', phish: 'ms.sable.test' },
  { orig: 'aadcdn.msftauth.net', phish: 'aadcdn.sable.test' },
  { orig: 'logincdn.msauth.net', phish: 'logincdn.sable.test' }
];

const map = buildHostMap(HOSTS, 'sable.test');

test('unmapHostsInText puts every phish host in a body back to the origin', () => {  // Google's batchexecute f.req carries several percent-encoded URLs; all of
  // them must reach Google as its own hosts, not ours.
  const gmap = buildHostMap([
    { orig: 'accounts.google.com', phish: 'accounts.sable.test' },
    { orig: 'mail.google.com', phish: 'gmail.sable.test' }
  ], 'sable.test');
  const body = 'f.req=%5B%5B%5B%22MI613e%22%2C%22%5Bnull%2C%5C%22a%40b.com%5C%22%2C1%2C%5C%22https%3A%2F%2Faccounts.sable.test%2F%3Fl%3Dx%5C%22%2C%5C%22https%3A%2F%2Fgmail.sable.test%2Fmail%2F%5C%22%5D%5D%5D';
  const out = unmapHostsInText(body, gmap);
  assert.ok(!out.includes('sable.test'), out);
  assert.ok(out.includes('accounts.google.com'));
  assert.ok(out.includes('mail.google.com'));
  // The rest of the payload (escapes, commas) survives untouched.
  assert.ok(out.includes('%5C%22a%40b.com%5C%22'));
});

test('drift hosts are unmapped in Origin/Referer and bodies too', () => {
  // account.microsoft.com is pulled in by MSA's identity-confirm hop and has no
  // declared entry. Once the rewrite has learned it (rememberDrift), the reverse
  // pass must put the real host back as well or upstream sees a phish Origin.
  const dmap = buildHostMap(HOSTS, 'sable.test');
  const phish = mapHost('account.microsoft.com', dmap);
  assert.strictEqual(phish, 'account.sable.test');
  assert.strictEqual(dmap.drift.get(phish), 'account.microsoft.com');
  assert.strictEqual(unmapUrl(`https://${phish}/identity/confirm?x=1`, dmap),
    'https://account.microsoft.com/identity/confirm?x=1');
  const body = `ru=https%3A%2F%2F${phish}%2Fx&h=${phish}`;
  const out = unmapHostsInText(body, dmap);
  assert.ok(!out.includes('sable.test'), out);
  assert.ok(out.includes('account.microsoft.com'));
});

test('parse5-sax-parser is a Transform constructor (D2 pin)', () => {  const SAX = require('parse5-sax-parser');
  assert.strictEqual(typeof SAX, 'function');
  const p = new SAX();
  assert.strictEqual(typeof p.write, 'function');
  assert.strictEqual(typeof p.end, 'function');
  assert.strictEqual(typeof p.pause, 'function');
  assert.strictEqual(typeof p.resume, 'function');
});

test('microsoft fixture: URL attributes rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /href="https:\/\/logincdn\.sable\.test\/16\.000\.1\/css\/style\.css(?:\?__s=[a-z0-9]+)?"/);
  assert.match(out, /src="https:\/\/aadcdn\.sable\.test\/shared\/1\.0\/js\/app\.js(?:\?__s=[a-z0-9]+)?"/);
  assert.match(out, /src="https:\/\/aadcdn\.sable\.test\/logo\.svg(?:\?__s=[a-z0-9]+)?"/);
  assert.match(out, /href="https:\/\/live\.sable\.test\/oauth20_authorize\.srf\?x=1"/);
  assert.match(out, /href="https:\/\/ms\.sable\.test\/"/);
  assert.match(out, /action="https:\/\/login\.sable\.test\/common\/login"/);
  // Only the comment may still name the origin host (comments are inert).
  const withoutComments = out.replace(/<!--[\s\S]*?-->/g, '');
  assert.doesNotMatch(withoutComments, /login\.microsoftonline\.com/);
  assert.match(out, /<!-- a comment mentioning login\.microsoftonline\.com stays put -->/);
});

test('microsoft fixture: integrity stripped, crossorigin preserved', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.doesNotMatch(out, /integrity=/);
  assert.match(out, /crossorigin="anonymous"/);
});

test('microsoft fixture: srcset rewritten per candidate', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /srcset="https:\/\/aadcdn\.sable\.test\/logo\.png 1x, https:\/\/aadcdn\.sable\.test\/logo@2x\.png 2x"/);
});

test('microsoft fixture: inline script and style text rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /auth:\s*"https:\/\/login\.sable\.test\/common\/oauth2\/authorize"/);
  assert.match(out, /cdn:\s*"https:\/\/aadcdn\.sable\.test\/x\.js"/);
  assert.match(out, /same:\s*"ms\.sable\.test"/);
  assert.match(out, /location\.host === "login\.sable\.test"/);
  assert.match(out, /@import url\("https:\/\/logincdn\.sable\.test\/theme\.css"\)/);
  assert.match(out, /url\(https:\/\/aadcdn\.sable\.test\/bg\.png\)/);
  assert.match(out, /content: "visit login\.sable\.test today"/);
});

test('microsoft fixture: meta refresh, CSP and base rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /content="0; url=https:\/\/login\.sable\.test\/common\/oauth2\/v2\.0\/authorize\?client_id=x"/);
  assert.match(out, /content="default-src 'self' https:\/\/login\.sable\.test"/);
  assert.match(out, /<base href="https:\/\/login\.sable\.test\/">/);
});

test('microsoft fixture: relative, anchor and mailto untouched', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /href="\/relative\/path"/);
  assert.match(out, /href="#anchor"/);
  assert.match(out, /href="mailto:a@b\.c"/);
});

test('microsoft fixture: comments are left alone', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /<!-- a comment mentioning login\.microsoftonline\.com stays put -->/);
});

test('microsoft fixture: onclick handler rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /onclick="location\.href='https:\/\/login\.sable\.test\/ok'"/);
});

test('microsoft fixture: noscript inner HTML is parsed and rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /<noscript><img src="https:\/\/aadcdn\.sable\.test\/noscript\.png(?:\?__s=[a-z0-9]+)?"><\/noscript>/);
});

test('google fixture: accounts hosts mapped, integrity stripped', () => {
  const gmap = buildHostMap([
    { orig: 'accounts.google.com', phish: 'accounts.sable.test' },
    { orig: 'accounts.youtube.com', phish: 'yt.sable.test' },
    { orig: 'myaccount.google.com', phish: 'myaccount.sable.test' },
    { orig: 'ssl.gstatic.com', phish: 'ssl.sable.test' },
    { orig: 'www.gstatic.com', phish: 'www.sable.test' }
  ], 'sable.test');
  const out = rewriteHtml(fixture('google.html'), { hostMap: gmap });
  assert.match(out, /href="https:\/\/ssl\.sable\.test\/accounts\/ui\/1\.0\/style\.css(?:\?__s=[a-z0-9]+)?"/);
  assert.match(out, /href="https:\/\/accounts\.sable\.test\/signin\/v2\/identifier\?continue=https%3A%2F%2Fmyaccount\.sable\.test"/);
  assert.match(out, /href="https:\/\/yt\.sable\.test\/accounts\/SetSID\?ssdc=1"/);
  assert.match(out, /href="https:\/\/www\.sable\.test\/images\/branding\/googlelogo\/1x\/logo\.png"/);
  assert.match(out, /"host":"accounts\.sable\.test"/);
  assert.match(out, /"cdnHost":"ssl\.sable\.test"/);
  assert.doesNotMatch(out, /integrity=/);
  assert.match(out, /nonce="abc"/);
});

test('google fixture: unencoded URL in script value rewritten', () => {
  const gmap = buildHostMap([{ orig: 'accounts.google.com', phish: 'accounts.sable.test' }], 'sable.test');
  const out = rewriteHtml(fixture('google.html'), { hostMap: gmap });
  assert.match(out, /'https:\/\/accounts\.sable\.test\/o\/oauth2\/iframerpc\?action=checkOrigin'/);
});

test('yahoo fixture routes to mapped hosts', () => {
  const ymap = buildHostMap([
    { orig: 'login.yahoo.com', phish: 'login.sable.test' },
    { orig: 'api.login.yahoo.com', phish: 'api.sable.test' },
    { orig: 's.yimg.com', phish: 's.sable.test' }
  ], 'sable.test');
  const out = rewriteHtml(fixture('yahoo.html'), { hostMap: ymap });
  assert.match(out, /href="https:\/\/login\.sable\.test\/account\/challenge"/);
  assert.match(out, /src="https:\/\/s\.sable\.test\/rz\/p\/yahoo/);
  assert.match(out, /action="https:\/\/api\.sable\.test\/account\/challenge"/);
});

test('edge fixture: rawtext textarea is NOT rewritten (browser shows literal)', () => {
  const out = rewriteHtml(fixture('edge.html'), { hostMap: map });
  assert.match(out, /<textarea>https:\/\/login\.live\.com\/rawtext<\/textarea>/);
});

test('edge fixture: xlink:href rewritten', () => {
  const out = rewriteHtml(fixture('edge.html'), { hostMap: map });
  assert.match(out, /xlink:href="https:\/\/aadcdn\.sable\.test\/sprite\.svg#i"/);
});

test('edge fixture: srcset without spaces after comma', () => {
  const out = rewriteHtml(fixture('edge.html'), { hostMap: map });
  assert.match(out, /srcset="https:\/\/aadcdn\.sable\.test\/z1\.png 1x, https:\/\/aadcdn\.sable\.test\/z2\.png 2x"/);
});

test('rewriteUrl: port handling', () => {
  assert.strictEqual(
    rewriteUrl('https://login.live.com:443/x', map),
    'https://live.sable.test/x'
  );
  assert.strictEqual(
    rewriteUrl('https://login.live.com:8443/x', map),
    'https://live.sable.test:8443/x'
  );
});

test('rewriteUrl: unrelated host untouched', () => {
  assert.strictEqual(rewriteUrl('https://example.org/a', map), 'https://example.org/a');
});

test('rewriteUrl: subdomain of mapped host follows parent', () => {
  const out = rewriteUrl('https://sub.login.live.com/x', map);
  assert.strictEqual(out, 'https://sub.live.sable.test/x');
});

test('host map absorbs unknown subdomains of a mapped apex (IdP drift) onto the base', () => {
  // Drift lands on <sub>.<base>, not <sub>.<phish_sub>.<base> - the latter is a
  // name nothing serves (see test/drift.test.js for the regression this pins).
  const out = rewriteUrl('https://newcdn.gstatic.com/a.js', buildHostMap([
    { orig: 'ssl.gstatic.com', phish: 'ssl.sable.test' }
  ], 'sable.test'));
  assert.strictEqual(out, 'https://newcdn.sable.test/a.js');
});

test('text replacer maps whole hostnames, never substrings', () => {
  const replace = buildTextReplacer(map);
  // A leading label is part of the hostname, so this is *parent-domain drift*:
  // it maps onto <label>.<base>, never gluing two phish_subs together.
  assert.strictEqual(replace('xlogin.microsoftonline.com'), 'xlogin.sable.test');
  // A hostname outside every mapped apex is untouched.
  assert.strictEqual(replace('login.microsoftonline.com.evil.example'), 'login.microsoftonline.com.evil.example');
  assert.strictEqual(replace('notlogin.example.org'), 'notlogin.example.org');
  assert.strictEqual(replace('login.microsoftonline.com'), 'login.sable.test');
  // Percent-encoded redirect targets keep their escapes.
  assert.strictEqual(
    replace('https%3A%2F%2Flogin.microsoftonline.com%2Fcommon'),
    'https%3A%2F%2Flogin.sable.test%2Fcommon'
  );
});

test('text replacer keeps punctuation around a hostname', () => {
  const replace = buildTextReplacer(map);
  assert.strictEqual(replace('(--login.microsoftonline.com--),'), '(--login.sable.test--),');
  // A `/.default` scope is an identifier URI: host stays real, no port.
  assert.strictEqual(
    replace('https://login.microsoftonline.com/.default'),
    'https://login.microsoftonline.com/.default'
  );
});

test('a long dotless run does not blow up the replacer (custom-oneds 2MB case)', () => {
  // The old regex backtracked per start position over this run: 355k chars in
  // the real bundle took >40s and pinned the event loop.
  const blob = 'A'.repeat(300000);
  let t = Date.now();
  const out = buildTextReplacer(map)(`${blob} https://login.microsoftonline.com/x ${blob}`);
  let ms = Date.now() - t;
  assert.ok(out.includes('https://login.sable.test/x'));
  assert.ok(ms < 1000, `dotless run took ${ms}ms`);

  // Same size, but the run terminates in a mapped host (one long token).
  t = Date.now();
  const tail = buildTextReplacer(map)(`${blob}.login.microsoftonline.com`);
  ms = Date.now() - t;
  assert.ok(tail.endsWith('login.sable.test'));
  assert.ok(ms < 1000, `long host token took ${ms}ms`);
});

test('srcset keeps data: URIs intact', () => {
  const out = rewriteSrcset('data:image/png;base64,AAA 1x, https://aadcdn.msftauth.net/b.png 2x', map);
  assert.match(out, /^data:image\/png;base64,AAA 1x, https:\/\/aadcdn\.sable\.test\/b\.png 2x$/);
});

test('entities round-trip', () => {
  const out = rewriteHtml('<p>a &amp; b &lt; c &gt; d</p>', { hostMap: map });
  assert.strictEqual(out, '<p>a &amp; b &lt; c &gt; d</p>');
});

test('attribute escaping keeps JSON-safe quoting', () => {
  const out = rewriteHtml('<div data-x=\'he said "hi" &amp; left\'></div>', { hostMap: map });
  assert.match(out, /data-x="he said &quot;hi&quot; &amp; left"/);
});

test('inject_js lands before </body>, exactly once', () => {
  const out = rewriteHtml('<html><body><p>x</p></body></html>', {
    hostMap: map,
    injectJs: 'console.log(1);'
  });
  assert.strictEqual((out.match(/data-sable="1"/g) || []).length, 1);
  assert.ok(out.indexOf('<script data-sable="1">console.log(1);</script></body>') > -1);
});

test('inject_js lands at EOF when there is no body (fragment)', () => {
  const out = rewriteHtml('<div>x</div>', { hostMap: map, injectJs: 'X()' });
  assert.match(out, /^<div>x<\/div><script data-sable="1">X\(\)<\/script>$/);
});

test('a scheme-relative meta content URL is mapped like any other URL', () => {
  // OWA ships <meta name="cdnUrl" content="//res.public.onecdn.static.microsoft/">
  // and builds every asset URL from it. The bare-host pass rejects the slashes
  // and the refresh pass wants `url=`, so it used to be left pointing at the
  // real CDN (several hundred KB per boot off the phish domain).
  const omap = buildHostMap([
    { orig: 'res.public.onecdn.static.microsoft', phish: 'resonecdn.sable.test' },
    { orig: 'outlook.cloud.microsoft', phish: 'outlookcloud.sable.test' }
  ], 'sable.test');
  const out = rewriteHtml(
    '<head><meta name="cdnUrl" content="//res.public.onecdn.static.microsoft/owamail/x.js"></head>',
    { hostMap: omap }
  );
  assert.match(out, /content="\/\/resonecdn\.sable\.test\/owamail\/x\.js"/);
  // A host the map does not know is left alone.
  const out2 = rewriteHtml(
    '<head><meta name="x" content="//other.example/"></head>',
    { hostMap: omap }
  );
  assert.match(out2, /content="\/\/other\.example\/"/);
});

test('strip_csp_meta removes the policy meta tag', () => {
  const out = rewriteHtml(
    '<head><meta http-equiv="Content-Security-Policy" content="default-src x"><title>t</title></head>',
    { hostMap: map, policy: { strip_csp_meta: true } }
  );
  assert.doesNotMatch(out, /Content-Security-Policy/);
  assert.match(out, /<title>t<\/title>/);
});

test('script type=application/json is still host-rewritten', () => {
  const out = rewriteHtml(
    '<script type="application/json">{"u":"https://login.live.com/x"}</script>',
    { hostMap: map }
  );
  assert.match(out, /"u":"https:\/\/live\.sable\.test\/x"/);
});

test('script type=text/template left verbatim', () => {
  const src = '<script type="text/template"><a href="https://login.live.com/x"></script>';
  const out = rewriteHtml(src, { hostMap: map });
  assert.match(out, /href="https:\/\/login\.live\.com\/x"/);
});

test('streaming output equals synchronous output', async () => {
  const input = fixture('microsoft.html');
  const expected = rewriteHtml(input, { hostMap: map, injectJs: 'I()' });

  const stream = streamHtml({ hostMap: map, injectJs: 'I()' });
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  const done = new Promise((res, rej) => {
    stream.on('end', res);
    stream.on('error', rej);
  });
  // Feed in awkward multi-byte-boundary slices.
  const buf = Buffer.from(input, 'utf8');
  let i = 0;
  while (i < buf.length) {
    const n = 1 + (i % 7);
    stream.write(buf.subarray(i, i + n));
    i += n;
    if (i % 501 === 0) await new Promise((r) => setImmediate(r));
  }
  stream.end();
  await done;
  assert.strictEqual(Buffer.concat(chunks).toString('utf8'), expected);
});

test('streaming respects backpressure (push false parks the callback)', async () => {
  const big = '<div>' + '<img src="https://login.live.com/a.png">'.repeat(200) + '</div>';

  // No consumer attached yet: writes must go false instead of buffering forever.
  const stream = streamHtml({ hostMap: map });
  let ok = true;
  let writes = 0;
  for (let i = 0; i < 40 && ok; i++) {
    ok = stream.write(big);
    writes++;
  }
  assert.strictEqual(ok, false, 'writer must observe backpressure');
  assert.ok(writes < 40, `stream should stall before all 40 writes (stalled at ${writes})`);
  const stalledAt = writes;

  // Draining resumes delivery of every byte, rewritten exactly once.
  const out = [];
  stream.on('data', (c) => out.push(c));
  const done = new Promise((res) => stream.on('end', res));
  stream.end();
  await done;
  const joined = Buffer.concat(out).toString('utf8');
  assert.strictEqual((joined.match(/live\.sable\.test/g) || []).length, 200 * stalledAt);
  assert.doesNotMatch(joined, /login\.live\.com/);
});

test('rewriter handles a body split mid-tag and mid-entity', async () => {
  const input = '<html><body><a href="https://login.live.com/a?x=1&amp;y=2">t</a></body></html>';
  const stream = streamHtml({ hostMap: map });
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  const done = new Promise((r) => stream.on('end', r));
  for (const ch of input) stream.write(ch);
  stream.end();
  await done;
  assert.match(Buffer.concat(chunks).toString('utf8'), /href="https:\/\/live\.sable\.test\/a\?x=1&amp;y=2"/);
});

test('no integrity/marker regression: output is well-formed for empty input', () => {
  assert.strictEqual(rewriteHtml('', { hostMap: map }), '');
  assert.strictEqual(rewriteHtml('<!DOCTYPE html>', { hostMap: map }), '<!DOCTYPE html>');
});

// scope/resource/redirect_uri are identifier URIs: AAD/Google resolve them by
// exact string, so rewriting them produces AADSTS500011 / AADSTS50011.
test('scope, resource and redirect_uri query values keep the real host', () => {
  const url = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize'
    + '?client_id=abc'
    + '&redirect_uri=https%3A%2F%2Flogin.microsoftonline.com%2Fcb'
    + '&scope=openid%20https%3A%2F%2Flogin.microsoft.com%2Fv2%2FOfficeHome.All'
    + '&resource=https%3A%2F%2Flogin.microsoft.com'
    + '&continue=https%3A%2F%2Flogin.microsoftonline.com%2Fnext';
  const out = rewriteUrl(url, map);
  assert.ok(out.startsWith('https://login.sable.test/common/oauth2/v2.0/authorize'), out);
  assert.ok(out.includes('redirect_uri=https%3A%2F%2Flogin.microsoftonline.com%2Fcb'), out);
  assert.ok(out.includes('scope=openid%20https%3A%2F%2Flogin.microsoft.com%2Fv2%2FOfficeHome.All'), out);
  assert.ok(out.includes('resource=https%3A%2F%2Flogin.microsoft.com'), out);
  // A non-identifier param is still rewritten.
  assert.ok(out.includes('continue=https%3A%2F%2Flogin.sable.test%2Fnext'), out);
});

// RSC flight rows are length-prefixed (`<id>:T<hexlen>,<content>`, no
// terminator). Rewriting a host inside one changes its byte length; if the
// prefix is left stale the client's reader desyncs and throws React #412. These
// pin the fix. A newline row ends in `\n`; a length row is followed directly by
// the next row.
const flightT = (id, content) => `${id}:T${Buffer.byteLength(content, 'utf8').toString(16)},${content}`;
const flightJson = (id, json) => `${id}:${json}\n`;
const lenOfT = (s, id) => {
  const m = new RegExp(`(^|\\n)${id}:T([0-9a-f]+),`).exec(s);
  const declared = parseInt(m[2], 16);
  const start = m.index + m[0].length;
  return { declared, start, next: s.slice(start + declared) };
};

test('fixFlightRows: identity when nothing maps', () => {
  const replace = buildTextReplacer(buildHostMap([]));
  const flight = flightJson('1', '"x"') + flightJson('2', '["$","div",null,{}]') + flightT('2e', 'no.host.example,other') + flightJson('35', '["ok"]');
  assert.strictEqual(fixFlightRows(flight, replace), flight);
});

test('fixFlightRows: rewrites a length row and repairs its stale hex length', () => {
  const replace = buildTextReplacer(map);
  const content = 'ids:https://login.live.com/cb and https://logincdn.msauth.net/a.css end';
  const flight = flightJson('0', '{"q":""}') + flightT('2e', content) + flightJson('35', '["toolong","$L34"]');
  const out = fixFlightRows(flight, replace);
  assert.ok(out.includes('https://live.sable.test/cb'), out);
  assert.ok(out.includes('https://logincdn.sable.test/a.css'), out);
  assert.doesNotMatch(out, /login\.live\.com|logincdn\.msauth\.net/);

  const { declared, start, next } = lenOfT(out, '2e');
  assert.strictEqual(Buffer.byteLength(out.slice(start, start + declared), 'utf8'), declared);
  assert.ok(next.startsWith('35:'), next); // next row follows immediately
  assert.ok(out.startsWith('0:{"q":""}\n'));
});

test('fixFlightRows: length is recomputed in UTF-8 bytes for a trailing row', () => {
  const replace = buildTextReplacer(map);
  const content = 'cafÃ© https://login.live.com/x âœ…';
  const out = fixFlightRows(flightT('2e', content), replace);
  const { declared, start, next } = lenOfT(out, '2e');
  assert.strictEqual(Buffer.byteLength(out.slice(start, start + declared), 'utf8'), declared);
  assert.strictEqual(next, '');
});

test('fixRscFlightHtml: non-flight documents are returned untouched', () => {
  const html = '<html><body><script>var a=1;</script></body></html>';
  assert.strictEqual(fixRscFlightHtml(html, buildTextReplacer(map)), html);
});

test('fixRscFlightHtml: joins pushes split mid-row, fixes lengths, keeps streams valid', () => {
  const replace = buildTextReplacer(map);
  const flight = flightJson('1', '"x"') + flightT('2e', 'a https://login.live.com/p b') + flightJson('35', '["$L34"]');
  const cut = Math.floor(flight.length / 2);
  const lit = (s) => JSON.stringify(s).replace(/</g, '\\u003c');
  const html = `<html><body><script nonce="n1">self.__next_f.push([1,${lit(flight.slice(0, cut))}])</script>`
    + `<script nonce="n2">self.__next_f.push([1,${lit(flight.slice(cut))}])</script></body></html>`;

  const out = fixRscFlightHtml(html, replace);
  assert.match(out, /nonce="n1"/); // original scripts keep their positions/attrs
  const pushes = [...out.matchAll(/self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)/g)];
  assert.strictEqual(pushes.length, 2);
  const joined = pushes.map((p) => JSON.parse(p[1])).join('');
  assert.ok(joined.includes('https://live.sable.test/p'), joined);
  const { declared, start } = lenOfT(joined, '2e');
  assert.strictEqual(Buffer.byteLength(joined.slice(start, start + declared), 'utf8'), declared);
  assert.ok(joined.slice(start + declared).startsWith('35:'));
});

test('fixRscFlightHtml + rewriteHtml: a host-bearing T row keeps a valid length', () => {
  const replace = buildTextReplacer(map);
  const content = 'cfg:https://login.live.com/a https://logincdn.msauth.net/b';
  const html = `<html><body><script>self.__next_f.push([1,${JSON.stringify(flightJson('0', '{"q":""}') + flightT('2e', content))}])</script></body></html>`;
  const fixed = fixRscFlightHtml(html, replace);
  const out = rewriteHtml(fixed, { hostMap: map });
  const pushes = [...out.matchAll(/self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)/g)];
  const joined = pushes.map((p) => JSON.parse(p[1])).join('');
  const { declared, start, next } = lenOfT(joined, '2e');
  assert.strictEqual(Buffer.byteLength(joined.slice(start, start + declared), 'utf8'), declared);
  assert.strictEqual(next, '');
  assert.ok(joined.includes('https://live.sable.test/a'), joined);
});

test('text/x-component: a bare flight body needs its row lengths recomputed', () => {
  // The RSC soft-nav fetch (`_rsc`) has content-type text/x-component: a bare
  // flight stream, NOT wrapped in self.__next_f.push. The plain-text whole-body
  // branch used to rewrite hosts and leave the hex length stale, so the reader
  // consumed the wrong byte count, the tail desynced and Next threw React #412
  // ("closed incomplete") -> the page fell to "Something went wrong".
  const replace = buildTextReplacer(map);
  const flight = flightJson('0', '{"q":""}') + flightT('2e', 'a https://login.live.com/x') + flightJson('35', '["$L34"]');

  // Blind whole-body rewrite drifts: the declared length is now too short.
  const blind = replace(flight);
  const d = lenOfT(blind, '2e');
  assert.ok(!blind.slice(d.start + d.declared).startsWith('35:'), 'blind rewrite should drift');

  // Parsing the rows and recomputing the byte length keeps the stream in sync.
  const fixed = fixFlightRows(flight, replace);
  const { declared, start, next } = lenOfT(fixed, '2e');
  assert.strictEqual(Buffer.byteLength(fixed.slice(start, start + declared), 'utf8'), declared);
  assert.ok(next.startsWith('35:'), next);
  assert.ok(fixed.includes('https://live.sable.test/x'), fixed);
});

test('static asset URLs get a cache-busting stamp, navigation links do not', () => {
  const html = '<html><head><link rel="stylesheet" href="https://aadcdn.msftauth.net/x.css"><script src="https://aadcdn.msftauth.net/y.js"></script></head><body><a href="https://aadcdn.msftauth.net/page">p</a><img src="https://aadcdn.msftauth.net/i.png"></body></html>';
  const out = rewriteHtml(html, { hosts: HOSTS, baseDomain: 'sable.test' });
  assert.match(out, /x\.css\?__s=/);
  assert.match(out, /y\.js\?__s=/);
  assert.match(out, /i\.png\?__s=/);
  assert.doesNotMatch(out, /page\?__s=/);
});

