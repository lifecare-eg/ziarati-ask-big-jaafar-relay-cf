const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
const DAY = 24 * 60 * 60 * 1000;

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), { status, headers: { ...JSON_HEADERS, ...extra } });
}
function cors(request) {
  const origin = request.headers.get('Origin');
  // Android WebView origins vary; authorization is by bearer token, never cookies.
  return {
    'access-control-allow-origin': origin || '*',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
    'access-control-allow-headers': 'Authorization,Content-Type,Idempotency-Key',
    'access-control-max-age': '600',
    'vary': 'Origin'
  };
}
async function sha256(value) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function bearer(request) {
  const h = request.headers.get('Authorization') || '';
  return h.startsWith('Bearer ') ? h.slice(7).trim() : '';
}
function randomToken() {
  const b = new Uint8Array(32); crypto.getRandomValues(b);
  return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
}
export function sanitizeText(input) {
  let s = String(input || '').slice(0, 2000);
  s = s.replace(/https?:\/\/\S+/gi, ' ');
  s = s.replace(/[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}/g, ' ');
  s = s.replace(/(?:\+?20|0)?1[0125](?:[\s-]?\d){8}/g, ' ');
  s = s.replace(/\b\d{1,3}\.\d{4,}\s*,\s*\d{1,3}\.\d{4,}\b/g, ' ');
  s = s.replace(/(العنوان|عنوانه|عنوانها|لوكيشن|الموقع|شارع|عمارة|عماره|الدور|شقة|شقه)\s*[:：]?\s*[^\n،,.]*/gi, ' ');
  return s.replace(/\s+/g, ' ').trim();
}
async function requireDevice(request, env) {
  const token = bearer(request);
  if (!token) return null;
  const hash = await sha256(token);
  const row = await env.DB.prepare('SELECT token_hash FROM devices WHERE token_hash=? AND revoked_at IS NULL').bind(hash).first();
  return row ? hash : null;
}
async function requireAgent(request, env) {
  const token = bearer(request);
  if (!token || !env.AGENT_TOKEN_HASH) return false;
  return (await sha256(token)) === env.AGENT_TOKEN_HASH;
}
async function cleanup(env, now = Date.now()) {
  await env.DB.prepare('DELETE FROM questions WHERE expires_at<=?').bind(now).run();
  // Keep used-code markers: deleting one would let a bootstrap code replay.
  await env.DB.prepare('DELETE FROM pairing_codes WHERE expires_at<=? AND used_at IS NULL').bind(now).run();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ch = cors(request);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: ch });
    const reply = (body, status = 200) => json(body, status, ch);
    try {
      if (url.pathname === '/health' && request.method === 'GET') return reply({ ok: true });

      if (url.pathname === '/v1/pair' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const code = String(body.code || '').trim();
        if (!code) return reply({ error: 'pairing_code_required' }, 400);
        const now = Date.now();
        const codeHash = await sha256(code);
        const row = await env.DB.prepare('SELECT code_hash FROM pairing_codes WHERE code_hash=? AND used_at IS NULL AND expires_at>?').bind(codeHash, now).first();
        // Deploy-button bootstrap: only the SHA-256 hash is entered as a Worker
        // secret on Cloudflare's setup page. It works once, then a used marker
        // in D1 prevents replay even though the secret remains configured.
        const bootstrap = !row && env.PAIRING_CODE_HASH && codeHash === env.PAIRING_CODE_HASH &&
          !(await env.DB.prepare('SELECT code_hash FROM pairing_codes WHERE code_hash=?').bind(codeHash).first());
        if (!row && !bootstrap) return reply({ error: 'invalid_or_expired_pairing_code' }, 401);
        const token = randomToken();
        const tokenHash = await sha256(token);
        await env.DB.batch([
          bootstrap
            ? env.DB.prepare('INSERT INTO pairing_codes(code_hash,expires_at,used_at) VALUES(?,?,?)').bind(codeHash, now, now)
            : env.DB.prepare('UPDATE pairing_codes SET used_at=? WHERE code_hash=?').bind(now, codeHash),
          env.DB.prepare('INSERT INTO devices(token_hash,created_at) VALUES(?,?)').bind(tokenHash, now)
        ]);
        return reply({ deviceToken: token }, 201);
      }

      if (url.pathname === '/v1/questions' && request.method === 'POST') {
        const deviceHash = await requireDevice(request, env);
        if (!deviceHash) return reply({ error: 'unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const idempotencyKey = String(request.headers.get('Idempotency-Key') || body.idempotencyKey || '').slice(0, 128);
        const text = sanitizeText(body.sanitizedText || body.text);
        if (!idempotencyKey || !text) return reply({ error: 'idempotency_key_and_text_required' }, 400);
        const existing = await env.DB.prepare('SELECT id,status,answer,failure_reason FROM questions WHERE device_hash=? AND idempotency_key=?').bind(deviceHash, idempotencyKey).first();
        if (existing) return reply(existing, 200);
        const now = Date.now();
        const id = crypto.randomUUID();
        await env.DB.prepare('INSERT INTO questions(id,device_hash,idempotency_key,sanitized_text,status,created_at,expires_at) VALUES(?,?,?,?,?,?,?)')
          .bind(id, deviceHash, idempotencyKey, text, 'queued', now, now + DAY).run();
        return reply({ id, status: 'queued' }, 202);
      }

      const qMatch = url.pathname.match(/^\/v1\/questions\/([0-9a-f-]{36})$/i);
      if (qMatch && request.method === 'GET') {
        const deviceHash = await requireDevice(request, env);
        if (!deviceHash) return reply({ error: 'unauthorized' }, 401);
        const row = await env.DB.prepare('SELECT id,status,answer,failure_reason,created_at,answered_at FROM questions WHERE id=? AND device_hash=?').bind(qMatch[1], deviceHash).first();
        return row ? reply(row) : reply({ error: 'not_found' }, 404);
      }

      if (url.pathname === '/v1/agent/questions' && request.method === 'GET') {
        if (!(await requireAgent(request, env))) return reply({ error: 'unauthorized' }, 401);
        const rows = await env.DB.prepare("SELECT id,sanitized_text,created_at FROM questions WHERE status='queued' ORDER BY created_at LIMIT 20").all();
        return reply({ questions: rows.results || [] });
      }

      const aMatch = url.pathname.match(/^\/v1\/agent\/questions\/([0-9a-f-]{36})\/answer$/i);
      if (aMatch && request.method === 'POST') {
        if (!(await requireAgent(request, env))) return reply({ error: 'unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const answer = String(body.answer || '').trim().slice(0, 4000);
        const failure = String(body.failureReason || '').trim().slice(0, 500);
        if (!answer && !failure) return reply({ error: 'answer_or_failure_required' }, 400);
        const now = Date.now();
        const result = await env.DB.prepare("UPDATE questions SET status=?,answer=?,failure_reason=?,answered_at=?,expires_at=? WHERE id=? AND status='queued'")
          .bind(answer ? 'answered' : 'failed', answer || null, failure || null, now, now + DAY, aMatch[1]).run();
        return result.meta?.changes ? reply({ id: aMatch[1], status: answer ? 'answered' : 'failed' }) : reply({ error: 'not_found_or_already_answered' }, 409);
      }

      return reply({ error: 'not_found' }, 404);
    } catch (e) {
      return reply({ error: 'relay_error' }, 500);
    }
  },
  async scheduled(event, env) { await cleanup(env); }
};
