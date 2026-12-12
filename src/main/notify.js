'use strict';

// Telegram capture alerts (cookie captures). The operator gets a message when a
// cookie hit lands, so a fresh capture never sits silent. Config: chatId + bot
// token, dashboard-stored (data/admin.json `telegram`) taking precedence over the
// SABLE_TELEGRAM_* env vars (AITM_* alias kept for parity with the other prefixes).

const SEND_TIMEOUT_MS = 8000;

async function sendTelegram({ chatId, token, text }) {
  if (!chatId || !token) return { ok: false, skipped: true };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), SEND_TIMEOUT_MS);
  try {
    const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text }),
      signal: ctrl.signal
    });
    if (!r.ok) return { ok: false, status: r.status };
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { sendTelegram };
