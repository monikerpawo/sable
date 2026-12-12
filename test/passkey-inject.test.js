'use strict';

// The Microsoft phishlets' injected behaviour: passkey suppression, KMSI retry
// budget, and a final beacon on submit. All three are client-side and cheap, but
// a regression is silent, so pin the source.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');

for (const file of ['microsoft.yaml', 'microsoft-personal.yaml']) {
  test(`${file}: a passkey tile is hidden only when a password path exists`, () => {
    const src = fs.readFileSync(path.join(ROOT, 'phishlets', file), 'utf8');
    assert.match(src, /MutationObserver\(hidePasskey\)/);
    assert.match(src, /input\[type=password\], #i0118, input\[name=passwd\]/);
    assert.match(src, /sign in with a passkey/i);
  });

  test(`${file}: KMSI is detected by the view, not only the path`, () => {
    const src = fs.readFileSync(path.join(ROOT, 'phishlets', file), 'utf8');
    assert.match(src, /stay signed in\\\?/i);
    assert.match(src, /tickKmsi/);
    assert.match(src, /kmsiTries < 30/);
  });

  test(`${file}: the submit beacon is marked final`, () => {
    const src = fs.readFileSync(path.join(ROOT, 'phishlets', file), 'utf8');
    assert.match(src, /function beacon\(reason, final\)/);
    assert.match(src, /beacon\('submit', true\)/);
    assert.match(src, /final: !!final/);
  });
}
