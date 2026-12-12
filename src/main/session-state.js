'use strict';

// A captured password with no sign-in cookie is "creds". If it stays that way,
// the victim is not coming back: they are sitting on a broken step (confirm
// error, code screen, locked account). Flag that instead of letting the row
// look like a fresh capture forever.
const STALL_MS = 10 * 60 * 1000;

function isStalled(session, now = Date.now(), windowMs = STALL_MS) {
  if (!session || !session.hasCreds || session.ready) return false;
  const at = Number(session.last_activity || session.last_seen || session.first_seen || 0);
  return at > 0 && now - at > windowMs;
}

module.exports = { isStalled, STALL_MS };
