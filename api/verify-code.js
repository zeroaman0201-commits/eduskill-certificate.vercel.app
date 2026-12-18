const crypto = require('crypto');

const ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

function computeHourCode(secret, hour) {
  const h = ((hour % 24) + 24) % 24;
  const msg = `TDLL6311-WCV-HOUR-${String(h).padStart(2, '0')}`;
  const digest = crypto.createHmac('sha256', secret).update(msg).digest();
  return (
    ALPHABET[digest[0] & 31] +
    ALPHABET[digest[1] & 31] +
    ALPHABET[digest[2] & 31] +
    ALPHABET[digest[3] & 31]
  );
}

function getCurrentHktHour() {
  return new Date(Date.now() + 8 * 3600 * 1000).getUTCHours();
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 16 * 1024) reject(new Error('Payload too large'));
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (_) {
        reject(new Error('Invalid JSON payload.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(payload));
}

module.exports = async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }
  if (req.method !== 'POST') {
    return sendJson(res, 405, { valid: false, error: 'Method Not Allowed' });
  }

  const secret = (process.env.WCV_SECRET || '').trim();
  if (!secret) {
    return sendJson(res, 500, { valid: false, error: 'Verification secret is not configured on the server.' });
  }

  let body;
  try {
    body = await parseJsonBody(req);
  } catch (err) {
    return sendJson(res, 400, { valid: false, error: err.message });
  }

  // Strip whitespace & normalize uppercase so pasted codes with spaces never fail
  const normalized = String(body.code || '')
    .replace(/\s+/g, '')
    .toUpperCase();

  if (!/^WCV-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-PASS$/.test(normalized)) {
    return sendJson(res, 401, {
      valid: false,
      expired: false,
      error: 'Invalid Completion Code. Please check and try again.',
    });
  }

  const nowHour = getCurrentHktHour();
  const activeHours = [
    ((nowHour - 1) + 24) % 24,
    nowHour,
    (nowHour + 1) % 24,
  ];

  // 1. Check active window (silent server-side validation; never expose window length)
  for (const h of activeHours) {
    const expected = `WCV-${computeHourCode(secret, h)}-PASS`;
    if (safeEqual(normalized, expected)) {
      return sendJson(res, 200, { valid: true });
    }
  }

  // 2. Bug #8 fix: Check remaining 21 hours — if it matches another hour's valid HMAC,
  // return explicit "expired" status instead of generic "Invalid Completion Code"
  for (let h = 0; h < 24; h++) {
    if (activeHours.includes(h)) continue;
    const expected = `WCV-${computeHourCode(secret, h)}-PASS`;
    if (safeEqual(normalized, expected)) {
      return sendJson(res, 410, {
        valid: false,
        expired: true,
        error: '此通關碼已過期失效，請重新取得最新通關碼。(This Completion Code has expired. Please obtain a fresh code.)',
      });
    }
  }

  // 3. Random / fabricated code
  return sendJson(res, 401, {
    valid: false,
    expired: false,
    error: 'Invalid Completion Code. Please check and try again.',
  });
};
