'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { classifyMfa } = require('../src/main/mfa');

test('an OTC input always means code entry', () => {
  assert.strictEqual(classifyMfa({ hasCodeInput: true }), 'code');
  assert.strictEqual(classifyMfa({ hasCodeInput: true, text: 'Approve sign-in' }), 'code');
});

test('approval wording means wait for the phone', () => {
  assert.strictEqual(classifyMfa({ text: 'Open your Authenticator app and approve the request' }), 'push');
  assert.strictEqual(classifyMfa({ text: 'Enter the number shown on this screen to sign in' }), 'push');
  assert.strictEqual(classifyMfa({ hasApproveButton: true }), 'push');
});

test('method pickers and code offers are distinct', () => {
  assert.strictEqual(classifyMfa({ text: 'Choose a verification method' }), 'methods');
  assert.strictEqual(classifyMfa({ text: 'Use a verification code' }), 'code-choice');
  assert.strictEqual(classifyMfa({ text: 'Sign in to your account' }), null);
  assert.strictEqual(classifyMfa(), null);
});

test('passkey / security key pages are their own state', () => {
  assert.strictEqual(classifyMfa({ text: 'Face, fingerprint, PIN or security key' }), 'passkey');
  assert.strictEqual(classifyMfa({ text: 'Your device will open a security window.' }), 'passkey');
  assert.strictEqual(classifyMfa({ text: 'Sign in with a passkey' }), 'passkey');
});
