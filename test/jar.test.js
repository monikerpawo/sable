'use strict';

const test = require('node:test');
const assert = require('node:assert');

const { CookieJar, JarStore, defaultPath, isDomainOf } = require('../src/main/proxy/cookies');

const META = {
  baseDomain: 'sable.test',
  phishHost: 'accounts.sable.test',
  origHost: 'accounts.google.com',
  origDomains: ['google.com', 'youtube.com', 'gstatic.com']
};

test('jar stores __Host- without a Domain attribute', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('__Host-GAPS=abc; Domain=.google.com; Path=/; Secure; HttpOnly', META);
  const [c] = jar.snapshot();
  assert.strictEqual(c.name, '__Host-GAPS');
  assert.strictEqual(c.domain, '');
  assert.strictEqual(c.path, '/');
  assert.strictEqual(c.secure, true);
  assert.doesNotMatch(c.raw, /domain=/i);
});

test('jar stores __Secure- with the phish apex domain', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('__Secure-1PSID=abc; Domain=.google.com; Path=/; Secure', META);
  const [c] = jar.snapshot();
  assert.strictEqual(c.domain, 'sable.test');
  assert.strictEqual(c.secure, true);
});

test('__Host- cookie is only sent to its own host', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('__Host-GAPS=abc; Path=/; Secure', META);
  assert.match(jar.cookieHeaderFor('accounts.sable.test', '/'), /__Host-GAPS=abc/);
  assert.strictEqual(jar.cookieHeaderFor('mail.sable.test', '/'), '');
});

test('__Secure- cookie is sent to every phish subdomain', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('__Secure-1PSID=abc; Domain=.google.com; Path=/; Secure', META);
  assert.match(jar.cookieHeaderFor('accounts.sable.test', '/'), /__Secure-1PSID=abc/);
  assert.match(jar.cookieHeaderFor('mail.sable.test', '/'), /__Secure-1PSID=abc/);
});

test('jar keeps __Host- and __Secure- twins of the same base name', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('__Host-1PLSID=one; Path=/; Secure', META);
  jar.store('__Secure-1PSID=two; Path=/; Secure; Domain=sable.test', META);
  assert.strictEqual(jar.size(), 2);
  const names = jar.snapshot().map((c) => c.name).sort();
  assert.deepStrictEqual(names, ['__Host-1PLSID', '__Secure-1PSID']);
});

test('path scoping follows RFC 6265 prefix rules', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('a=1; Path=/accounts; Domain=sable.test', META);
  assert.match(jar.cookieHeaderFor('accounts.sable.test', '/accounts/x'), /a=1/);
  assert.match(jar.cookieHeaderFor('accounts.sable.test', '/accounts'), /a=1/);
  assert.strictEqual(jar.cookieHeaderFor('accounts.sable.test', '/other'), '');
});

test('longest path sorts first in the Cookie header', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('a=root; Path=/; Domain=sable.test', META);
  jar.store('a=deep; Path=/accounts/login; Domain=sable.test', META);
  assert.strictEqual(jar.cookieHeaderFor('accounts.sable.test', '/accounts/login'), 'a=deep; a=root');
});

test('expired cookie is removed from the jar', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('a=1; Path=/; Domain=sable.test', META);
  assert.strictEqual(jar.size(), 1);
  jar.store('a=; Path=/; Domain=sable.test; Max-Age=0', META);
  assert.strictEqual(jar.size(), 0);
});

test('Netscape export marks domain cookies with a leading dot', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('__Host-GAPS=abc; Path=/; Secure', META);
  jar.store('SAPISID=def; Domain=.google.com; Path=/; Secure', META);
  const txt = jar.toNetscape();
  assert.match(txt, /^# Netscape HTTP Cookie File/);
  const lines = txt.trim().split('\n').filter((l) => l && !l.startsWith('#'));
  assert.strictEqual(lines.length, 2);
  const sapisid = lines.find((l) => l.includes('SAPISID'));
  const gaps = lines.find((l) => l.includes('GAPS'));
  assert.ok(sapisid.startsWith('.sable.test\tTRUE\t/\tTRUE\t0\tSAPISID\tdef'));
  assert.ok(gaps.startsWith('accounts.sable.test\tFALSE\t/\tTRUE\t0\t__Host-GAPS\tabc'));
});

test('Netscape export keeps a captured Max-Age as a fixed expiry, not a session cookie', () => {
  const jar = new CookieJar({ clock: () => 0 });
  jar.store('ESTSAUTH=abc; Path=/; Domain=sable.test; Max-Age=86400', META);
  const txt = jar.toNetscape();
  const lines = txt.trim().split('\n').filter((l) => l && !l.startsWith('#'));
  const line = lines.find((l) => l.includes('ESTSAUTH'));
  assert.ok(line, 'the ESTSAUTH line is exported');
  assert.ok(line.startsWith('.sable.test\tTRUE\t/\tFALSE\t86400\tESTSAUTH\tabc'), `expected a fixed expiry of 86400s, got: ${line}`);
});

test('Netscape export keeps a captured Expires as an absolute epoch-seconds value', () => {
  const jar = new CookieJar({ clock: () => 0 });
  jar.store('ESTSAUTH=abc; Path=/; Domain=sable.test; Expires=Wed, 01 Jan 2027 00:00:00 GMT', META);
  const txt = jar.toNetscape();
  const lines = txt.trim().split('\n').filter((l) => l && !l.startsWith('#'));
  const line = lines.find((l) => l.includes('ESTSAUTH'));
  assert.ok(line, 'the ESTSAUTH line is exported');
  assert.ok(line.startsWith(`.sable.test\tTRUE\t/\tFALSE\t${Math.floor(Date.parse('Wed, 01 Jan 2027 00:00:00 GMT') / 1000)}\tESTSAUTH\tabc`), `expected the captured Expires (epoch seconds), got: ${line}`);
});

test('curl export contains every cookie', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('A1=abc; Path=/; Domain=yahoo.com', {
    baseDomain: 'sable.test', phishHost: 'login.sable.test', origHost: 'login.yahoo.com', origDomains: ['yahoo.com']
  });
  jar.store('T=xyz; Path=/; Secure', {
    baseDomain: 'sable.test', phishHost: 'login.sable.test', origHost: 'login.yahoo.com', origDomains: ['yahoo.com']
  });
  const curl = jar.toCurl('GET', 'https://mail.yahoo.com/');
  assert.match(curl, /^curl 'https:\/\/mail\.yahoo\.com\/' \\/);
  assert.match(curl, /-H 'Cookie: A1=abc; T=xyz'/);
});

test('inbound drops the challenge cookie only', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  const list = jar.inbound('A1=abc; __sable_chal=zzz; T=1', { drop: ['__sable_chal'] });
  assert.deepStrictEqual(list.map((c) => c.name), ['A1', 'T']);
});

test('jar round-trips through JSON', () => {
  const jar = new CookieJar({ clock: () => 1000 });
  jar.store('ESTSAUTH=v; Domain=login.microsoftonline.com; Path=/; Secure; HttpOnly', {
    baseDomain: 'sable.test', phishHost: 'login.sable.test', origHost: 'login.microsoftonline.com',
    origDomains: ['microsoftonline.com']
  });
  const clone = CookieJar.fromJSON(JSON.parse(JSON.stringify(jar.toJSON())));
  assert.strictEqual(clone.size(), 1);
  assert.strictEqual(clone.cookieHeaderFor('login.sable.test', '/'), 'ESTSAUTH=v');
});

test('JarStore isolates sessions', () => {
  const store = new JarStore();
  store.get('s1').store('a=1; Path=/; Secure; Domain=sable.test', META);
  store.get('s2').store('a=2; Path=/; Secure; Domain=sable.test', META);
  assert.strictEqual(store.get('s1').cookieHeaderFor('accounts.sable.test', '/'), 'a=1');
  assert.strictEqual(store.get('s2').cookieHeaderFor('accounts.sable.test', '/'), 'a=2');
  assert.deepStrictEqual(store.ids().sort(), ['s1', 's2']);
});

test('defaultPath follows the RFC', () => {
  assert.strictEqual(defaultPath('/a/b/c'), '/a/b');
  assert.strictEqual(defaultPath('/a'), '/');
  assert.strictEqual(defaultPath(''), '/');
});

test('isDomainOf is suffix-safe', () => {
  assert.strictEqual(isDomainOf('a.example.com', 'example.com'), true);
  assert.strictEqual(isDomainOf('example.com', 'example.com'), true);
  assert.strictEqual(isDomainOf('badexample.com', 'example.com'), false);
});
