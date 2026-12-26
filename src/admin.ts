/**
 * 管理员界面后端模块（2026-12-25）
 * 由 src/index.ts 在 app.all('*') 之前以 app.route('/api/admin', adminApp) 挂载。
 * 全局 /api/* 中间件已负责 Origin 校验与登录态（401），本模块负责：
 *   ① 实查库内 role='admin'（不信任 JWT 内的 role）
 *   ② 管理员分级（super / operator）与可选 TOTP 二次验证
 *   ③ 全部管理写操作落 admin_audit_log
 */
import { Hono } from 'hono';
import type { Context, Next } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';

type Env = {
  DB: D1Database;
  AI: Ai;
  ASSETS: Fetcher;
  JWT_SECRET: string;
  RESEND_API_KEY?: string | { get(): Promise<string> };
  RESEND_FROM?: string;
};

type SessionUser = {
  sub: string;
  role: 'internal' | 'member' | 'admin';
  nickname?: string;
  ver?: number;
  exp: number;
};

type AdminInfo = {
  id: string;
  level: 'super' | 'operator';
  nickname: string;
  totp_enabled: boolean;
};

type AdminEnv = {
  Bindings: Env;
  Variables: {
    user: SessionUser;
    admin: AdminInfo;
  };
};

const OTP_COOKIE = '__Host-admin-otp';
const enc = new TextEncoder();

function b64url(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64url(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

async function hmac(key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
}

async function importHmac(secret: string, hash: 'SHA-256' | 'SHA-1'): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash },
    false,
    ['sign'],
  );
}

function safeLimit(raw: string | undefined, def: number, max: number): number {
  const n = parseInt(raw ?? '', 10);
  return Number.isFinite(n) && n >= 1 ? Math.min(n, max) : def;
}

function safeOffset(raw: string | undefined): number {
  const n = parseInt(raw ?? '', 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

/* ---------------- TOTP (RFC 6238, SHA-1 / 6 digits / 30s) ---------------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(bytes: Uint8Array): string {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[^A-Z2-7]/g, '');
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) break;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

async function hotp(secretB32: string, counter: number): Promise<string> {
  // RFC 6238：HMAC 密钥是 base32 解码后的原始字节，不是 base32 字符串本身
  const key = await crypto.subtle.importKey(
    'raw',
    base32Decode(secretB32),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const msg = new Uint8Array(8);
  let v = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = v & 255;
    v = Math.floor(v / 256);
  }
  const digest = await hmac(key, msg);
  const off = digest[digest.length - 1] & 0x0f;
  const bin = ((digest[off] & 0x7f) << 24) | (digest[off + 1] << 16)
    | (digest[off + 2] << 8) | digest[off + 3];
  return String(bin % 1_000_000).padStart(6, '0');
}

async function verifyTotpCode(secretB32: string, code: string): Promise<boolean> {
  if (!/^\d{6}$/.test(code)) return false;
  const step = Math.floor(Date.now() / 30_000);
  for (const delta of [-1, 0, 1]) {
    if (await hotp(secretB32, step + delta) === code) return true;
  }
  return false;
}

async function signOtpToken(userId: string, ver: number, secret: string): Promise<string> {
  const body = b64url(enc.encode(JSON.stringify({
    sub: userId, ver, exp: Math.floor(Date.now() / 1000) + 1800,
  })));
  const key = await importHmac(secret, 'SHA-256');
  const sig = b64url(await hmac(key, enc.encode(body)));
  return `${body}.${sig}`;
}

async function verifyOtpToken(token: string, secret: string): Promise<string | null> {
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const key = await importHmac(secret, 'SHA-256');
  const expected = b64url(await hmac(key, enc.encode(body)));
  if (expected !== sig) return null;
  try {
    const p = JSON.parse(new TextDecoder().decode(unb64url(body)));
    if (!p.sub || p.exp < Math.floor(Date.now() / 1000)) return null;
    return String(p.sub);
  } catch {
    return null;
  }
}

/* ---------------- 审计 ---------------- */
async function audit(
  c: Context<AdminEnv>,
  action: string,
  targetType: string,
  targetId: string,
  detail?: unknown,
): Promise<void> {
  try {
    await c.env.DB.prepare(
      `INSERT INTO admin_audit_log (id, actor_id, action, target_type, target_id, detail)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      c.get('admin').id,
      action,
      targetType,
      targetId ?? '',
      detail == null ? null : JSON.stringify(detail),
    ).run();
  } catch (e) {
    console.error('[admin] audit write failed', action, e);
  }
}

const adminApp = new Hono<AdminEnv>();

/* ---------------- 管理员门禁（实查库内 role，不信任 JWT） ---------------- */
adminApp.use('*', async (c, next) => {
  const u = c.get('user');
  if (!u?.sub) return c.json({ error: 'unauthorized' }, 401);

  const row = await c.env.DB.prepare(
    `SELECT id, nickname, display_name, role, status, token_version
     FROM users WHERE id = ? AND status = 'active'`,
  ).bind(u.sub).first<{
    id: string; nickname: string | null; display_name: string | null;
    role: string; status: string; token_version: number;
  }>();
  if (!row || row.role !== 'admin') {
    return c.json({ error: 'admin_required' }, 403);
  }

  let sec = await c.env.DB.prepare(
    `SELECT level, totp_secret, totp_enabled FROM admin_security WHERE user_id = ?`,
  ).bind(row.id).first<{ level: string; totp_secret: string | null; totp_enabled: number }>();
  if (!sec) {
    // 向后兼容：既有 admin 首次进入管理界面，默认 super，未强制二次验证
    await c.env.DB.prepare(
      `INSERT OR IGNORE INTO admin_security (user_id, level, totp_enabled) VALUES (?, 'super', 0)`,
    ).bind(row.id).run();
    sec = { level: 'super', totp_secret: null, totp_enabled: 0 };
  }

  // app.route('/api/admin', adminApp) 挂载后 c.req.path 为 /api/admin/security/...
  const isSecurityPath = c.req.path.startsWith('/api/admin/security/')
    || c.req.path.startsWith('/security/');
  if (sec.totp_enabled === 1 && !isSecurityPath) {
    const otp = getCookie(c, OTP_COOKIE) ?? '';
    const claimed = await verifyOtpToken(otp, c.env.JWT_SECRET);
    if (claimed !== row.id) {
      return c.json({ error: 'admin_otp_required' }, 403);
    }
  }

  c.set('admin', {
    id: row.id,
    level: sec.level === 'operator' ? 'operator' : 'super',
    nickname: row.nickname ?? row.display_name ?? 'admin',
    totp_enabled: sec.totp_enabled === 1,
  });
  await next();
});

function requireSuper(c: Context<AdminEnv>): Response | null {
  if (c.get('admin').level !== 'super') {
    return c.json({ error: 'super_admin_required' }, 403);
  }
  return null;
}

/* ================================================================
 * P0-1 / P0-2：管理员身份与数据总览
 * ================================================================ */
adminApp.get('/me', async (c) => {
  const a = c.get('admin');
  return c.json({
    admin: a,
    permissions: {
      users: a.level === 'super',
      reviews: true,
      audit: true,
      subscriptions: true,
      diaries: true,
      foods: true,
      identityTypes: true,
      careRead: true,
      security: a.level === 'super',
      export: true,
    },
  });
});

adminApp.get('/overview', async (c) => {
  const DB = c.env.DB;
  const scalar = async (sql: string): Promise<number> => {
    const r = await DB.prepare(sql).first<{ n: number }>();
    return Number(r?.n ?? 0);
  };
  const [
    users, active_users, disabled_users, admins,
    foods_pending, foods_approved, foods_rejected,
    recipes_pending, recipes_approved, recipes_rejected,
    subscriptions_active, payments_paid, diaries_public,
    care_active, care_satisfaction, audit_count,
  ] = await Promise.all([
    scalar('SELECT count(*) AS n FROM users'),
    scalar("SELECT count(*) AS n FROM users WHERE status='active'"),
    scalar("SELECT count(*) AS n FROM users WHERE status='disabled'"),
    scalar("SELECT count(*) AS n FROM users WHERE role='admin'"),
    scalar("SELECT count(*) AS n FROM foods WHERE status='pending'"),
    scalar("SELECT count(*) AS n FROM foods WHERE status='approved'"),
    scalar("SELECT count(*) AS n FROM foods WHERE status='rejected'"),
    scalar("SELECT count(*) AS n FROM recipes WHERE status='pending'"),
    scalar("SELECT count(*) AS n FROM recipes WHERE status='approved'"),
    scalar("SELECT count(*) AS n FROM recipes WHERE status='rejected'"),
    scalar("SELECT count(*) AS n FROM subscriptions WHERE status='active'"),
    scalar("SELECT count(*) AS n FROM payments WHERE status='paid'"),
    scalar('SELECT count(*) AS n FROM diary_texts WHERE is_public=1'),
    scalar("SELECT count(*) AS n FROM care_relationships WHERE status='active'"),
    scalar('SELECT count(*) AS n FROM care_satisfaction'),
    scalar('SELECT count(*) AS n FROM admin_audit_log'),
  ]);
  return c.json({
    users, active_users, disabled_users, admins,
    foods_pending, foods_approved, foods_rejected,
    recipes_pending, recipes_approved, recipes_rejected,
    subscriptions_active, payments_paid, diaries_public,
    care_active, care_satisfaction, audit_count,
  });
});

/* ================================================================
 * P0-3：用户查询 / 停用 / 角色治理
 * ================================================================ */
adminApp.get('/users', async (c) => {
  const q = (c.req.query('q') ?? '').trim();
  const status = c.req.query('status') ?? '';
  const role = c.req.query('role') ?? '';
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const where: string[] = [];
  const args: any[] = [];
  if (q) {
    where.push('(lower(nickname) LIKE ? OR lower(email) LIKE ? OR lower(COALESCE(display_name,\'\')) LIKE ?)');
    const like = `%${q.toLowerCase()}%`;
    args.push(like, like, like);
  }
  if (status === 'active' || status === 'disabled') { where.push('status = ?'); args.push(status); }
  if (role === 'admin' || role === 'member' || role === 'internal') { where.push('role = ?'); args.push(role); }
  const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(
      `SELECT id, email, nickname, display_name, role, status, identity_code,
              created_at, last_login_at, token_version
       FROM users ${w} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
    ).bind(...args, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM users ${w}`).bind(...args).first<{ n: number }>(),
  ]);
  return c.json({ users: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

adminApp.patch('/users/:id', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const id = c.req.param('id');
  let body: { status?: string; role?: string };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const status = body.status;
  const role = body.role;
  if (!status && !role) return c.json({ error: 'nothing_to_update' }, 400);
  if (status && status !== 'active' && status !== 'disabled') return c.json({ error: 'invalid_status' }, 400);
  if (role && !['admin', 'member', 'internal'].includes(role)) return c.json({ error: 'invalid_role' }, 400);
  if ((status === 'disabled' || (role && role !== 'admin')) && id === c.get('admin').id) {
    return c.json({ error: 'cannot_disable_or_demote_self' }, 400);
  }
  const before = await c.env.DB.prepare('SELECT id, role, status FROM users WHERE id = ?')
    .bind(id).first<{ id: string; role: string; status: string }>();
  if (!before) return c.json({ error: 'not_found' }, 404);
  // 防止降级最后一个 active admin
  if (before.role === 'admin' && ((role && role !== 'admin') || status === 'disabled')) {
    const cnt = await c.env.DB.prepare(
      "SELECT count(*) AS n FROM users WHERE role='admin' AND status='active'",
    ).first<{ n: number }>();
    if (Number(cnt?.n ?? 0) <= 1) return c.json({ error: 'last_admin_protected' }, 400);
  }
  const sets: string[] = [];
  const args: any[] = [];
  if (status) { sets.push('status = ?'); args.push(status); }
  if (role) { sets.push('role = ?'); args.push(role); }
  // 停用或降权立即递增 token_version，使旧令牌失效
  if (status === 'disabled' || (role && role !== 'admin' && before.role === 'admin')) {
    sets.push('token_version = token_version + 1');
  }
  args.push(id);
  await c.env.DB.prepare(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`).bind(...args).run();
  await audit(c, 'admin.user.update', 'users', id, { before, status, role });
  return c.json({ ok: true, id, status: status ?? before.status, role: role ?? before.role });
});

/* ================================================================
 * P0-4：食品 / 食谱审核闭环
 * ================================================================ */
type ReviewType = 'foods' | 'recipes';
function parseReviewType(t: string): ReviewType | null {
  return t === 'foods' || t === 'recipes' ? t : null;
}

adminApp.get('/reviews', async (c) => {
  const type = parseReviewType(c.req.query('type') ?? 'foods');
  if (!type) return c.json({ error: 'invalid_type' }, 400);
  const status = c.req.query('status') ?? 'pending';
  if (!['pending', 'approved', 'rejected'].includes(status)) return c.json({ error: 'invalid_status' }, 400);
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const sql = type === 'foods'
    ? `SELECT f.id, f.name, f.category, f.source, f.status, f.created_by,
              f.reviewed_by, f.reviewed_at, f.created_at, f.updated_at,
              u.nickname AS creator_name, r.nickname AS reviewer_name
       FROM foods f
       LEFT JOIN users u ON u.id = f.created_by
       LEFT JOIN users r ON r.id = f.reviewed_by
       WHERE f.status = ? ORDER BY f.created_at DESC LIMIT ? OFFSET ?`
    : `SELECT r.id, r.title, r.description, r.author_id, r.status,
              r.reviewed_by, r.reviewed_at, r.created_at,
              u.nickname AS creator_name, rv.nickname AS reviewer_name
       FROM recipes r
       LEFT JOIN users u ON u.id = r.author_id
       LEFT JOIN users rv ON rv.id = r.reviewed_by
       WHERE r.status = ? ORDER BY r.created_at DESC LIMIT ? OFFSET ?`;
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(sql).bind(status, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM ${type} WHERE status = ?`).bind(status).first<{ n: number }>(),
  ]);
  return c.json({ type, status, items: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

adminApp.post('/reviews/:type/:id/decision', async (c) => {
  const type = parseReviewType(c.req.param('type'));
  if (!type) return c.json({ error: 'invalid_type' }, 400);
  const id = c.req.param('id');
  let body: { decision?: string; reason?: string };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const decision = body.decision;
  if (decision !== 'approve' && decision !== 'reject') return c.json({ error: 'invalid_decision' }, 400);
  const reason = (body.reason ?? '').trim().slice(0, 500);
  if (decision === 'reject' && !reason) return c.json({ error: 'reason_required' }, 400);

  const before = await c.env.DB.prepare(`SELECT id, status FROM ${type} WHERE id = ?`)
    .bind(id).first<{ id: string; status: string }>();
  if (!before) return c.json({ error: 'not_found' }, 404);

  const newStatus = decision === 'approve' ? 'approved' : 'rejected';
  await c.env.DB.prepare(
    `UPDATE ${type} SET status = ?, reviewed_by = ?, reviewed_at = datetime('now') WHERE id = ?`,
  ).bind(newStatus, c.get('admin').id, id).run();
  await audit(c, `admin.review.${decision}`, type, id, { before: before.status, after: newStatus, reason });
  return c.json({ ok: true, id, type, status: newStatus });
});

adminApp.delete('/reviews/:type/:id', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const type = parseReviewType(c.req.param('type'));
  if (!type) return c.json({ error: 'invalid_type' }, 400);
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(`SELECT id, status FROM ${type} WHERE id = ?`)
    .bind(id).first<{ id: string; status: string }>();
  if (!row) return c.json({ error: 'not_found' }, 404);
  // 只允许删除未通过审核的内容，保护已批准主数据
  if (row.status === 'approved') return c.json({ error: 'approved_content_protected' }, 400);
  await c.env.DB.prepare(`DELETE FROM ${type} WHERE id = ?`).bind(id).run();
  await audit(c, 'admin.review.delete', type, id, { before: row.status });
  return c.json({ ok: true, id, type });
});

/* ================================================================
 * P0-5：操作审计
 * ================================================================ */
adminApp.get('/audit', async (c) => {
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const actor = (c.req.query('actor') ?? '').trim();
  const action = (c.req.query('action') ?? '').trim();
  const where: string[] = [];
  const args: any[] = [];
  if (actor) { where.push('actor_id = ?'); args.push(actor); }
  if (action) { where.push('action LIKE ?'); args.push(`${action}%`); }
  const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(
      `SELECT a.id, a.actor_id, a.action, a.target_type, a.target_id, a.detail, a.created_at,
              u.nickname AS actor_name
       FROM admin_audit_log a LEFT JOIN users u ON u.id = a.actor_id
       ${w} ORDER BY a.created_at DESC, a.rowid DESC LIMIT ? OFFSET ?`,
    ).bind(...args, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM admin_audit_log ${w}`).bind(...args).first<{ n: number }>(),
  ]);
  return c.json({ items: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

/* ================================================================
 * P1-1：订阅与支付查看
 * ================================================================ */
adminApp.get('/subscriptions', async (c) => {
  const status = c.req.query('status') ?? '';
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const where = ['active', 'expired', 'cancelled'].includes(status) ? 'WHERE s.status = ?' : '';
  const args = where ? [status] : [];
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(
      `SELECT s.id, s.user_id, s.plan_code, s.started_at, s.expires_at, s.status, s.created_at,
              u.nickname, u.email
       FROM subscriptions s LEFT JOIN users u ON u.id = s.user_id
       ${where} ORDER BY s.created_at DESC LIMIT ? OFFSET ?`,
    ).bind(...args, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM subscriptions s ${where}`).bind(...args).first<{ n: number }>(),
  ]);
  return c.json({ items: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

adminApp.patch('/subscriptions/:id', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const id = c.req.param('id');
  let body: { status?: string; expires_at?: string };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const status = body.status;
  const expiresAt = body.expires_at;
  if (!status && !expiresAt) return c.json({ error: 'nothing_to_update' }, 400);
  if (status && !['active', 'expired', 'cancelled'].includes(status)) return c.json({ error: 'invalid_status' }, 400);
  if (expiresAt && !/^\d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2})?$/.test(expiresAt)) {
    return c.json({ error: 'invalid_expires_at' }, 400);
  }
  const before = await c.env.DB.prepare('SELECT id, status, expires_at FROM subscriptions WHERE id = ?')
    .bind(id).first<Record<string, any>>();
  if (!before) return c.json({ error: 'not_found' }, 404);
  const sets: string[] = [];
  const args: any[] = [];
  if (status) { sets.push('status = ?'); args.push(status); }
  if (expiresAt) { sets.push('expires_at = ?'); args.push(expiresAt); }
  args.push(id);
  await c.env.DB.prepare(`UPDATE subscriptions SET ${sets.join(', ')} WHERE id = ?`).bind(...args).run();
  await audit(c, 'admin.subscription.update', 'subscriptions', id, { before, status, expires_at: expiresAt });
  return c.json({ ok: true, id });
});

adminApp.get('/payments', async (c) => {
  const status = c.req.query('status') ?? '';
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const where = ['pending', 'paid', 'failed', 'refunded'].includes(status) ? 'WHERE p.status = ?' : '';
  const args = where ? [status] : [];
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(
      `SELECT p.id, p.user_id, p.plan_code, p.amount_cents, p.currency, p.provider,
              p.status, p.paid_at, p.created_at, u.nickname
       FROM payments p LEFT JOIN users u ON u.id = p.user_id
       ${where} ORDER BY p.created_at DESC LIMIT ? OFFSET ?`,
    ).bind(...args, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM payments p ${where}`).bind(...args).first<{ n: number }>(),
  ]);
  return c.json({ items: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

/* ================================================================
 * P1-2：公开日记治理
 * ================================================================ */
adminApp.get('/diaries', async (c) => {
  const isPublic = c.req.query('is_public') ?? '';
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const where = isPublic === '1' || isPublic === '0' ? 'WHERE d.is_public = ?' : '';
  const args = where ? [Number(isPublic)] : [];
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(
      `SELECT d.id, d.user_id, d.content, d.record_date, d.is_public, d.status,
              d.created_at, d.recorded_by, u.nickname
       FROM diary_texts d LEFT JOIN users u ON u.id = d.user_id
       ${where} ORDER BY d.created_at DESC LIMIT ? OFFSET ?`,
    ).bind(...args, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM diary_texts d ${where}`).bind(...args).first<{ n: number }>(),
  ]);
  return c.json({ items: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

adminApp.patch('/diaries/:id', async (c) => {
  const id = c.req.param('id');
  let body: { is_public?: number; status?: number };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const sets: string[] = [];
  const args: any[] = [];
  if (body.is_public === 0 || body.is_public === 1) { sets.push('is_public = ?'); args.push(body.is_public); }
  if (body.status === 0 || body.status === 1) { sets.push('status = ?'); args.push(body.status); }
  if (!sets.length) return c.json({ error: 'nothing_to_update' }, 400);
  const before = await c.env.DB.prepare('SELECT id, is_public, status FROM diary_texts WHERE id = ?')
    .bind(id).first<Record<string, any>>();
  if (!before) return c.json({ error: 'not_found' }, 404);
  args.push(id);
  await c.env.DB.prepare(`UPDATE diary_texts SET ${sets.join(', ')} WHERE id = ?`).bind(...args).run();
  await audit(c, 'admin.diary.update', 'diary_texts', id, { before, patch: body });
  return c.json({ ok: true, id });
});

adminApp.delete('/diaries/:id', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const id = c.req.param('id');
  const before = await c.env.DB.prepare('SELECT id, user_id FROM diary_texts WHERE id = ?')
    .bind(id).first<Record<string, any>>();
  if (!before) return c.json({ error: 'not_found' }, 404);
  await c.env.DB.prepare('DELETE FROM diary_texts WHERE id = ?').bind(id).run();
  await audit(c, 'admin.diary.delete', 'diary_texts', id, { before });
  return c.json({ ok: true, id });
});

/* ================================================================
 * P1-3：食品库主数据维护
 * ================================================================ */
adminApp.get('/foods', async (c) => {
  const q = (c.req.query('q') ?? '').trim();
  const status = c.req.query('status') ?? '';
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const where: string[] = [];
  const args: any[] = [];
  if (q) { where.push('(lower(name) LIKE ? OR lower(COALESCE(name_en,\'\')) LIKE ?)'); const like = `%${q.toLowerCase()}%`; args.push(like, like); }
  if (['pending', 'approved', 'rejected'].includes(status)) { where.push('status = ?'); args.push(status); }
  const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const [rows, total] = await Promise.all([
    c.env.DB.prepare(
      `SELECT id, name, name_en, category, source, status, created_by, reviewed_by, reviewed_at,
              created_at, updated_at FROM foods ${w} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
    ).bind(...args, limit, offset).all<Record<string, any>>(),
    c.env.DB.prepare(`SELECT count(*) AS n FROM foods ${w}`).bind(...args).first<{ n: number }>(),
  ]);
  return c.json({ items: rows.results ?? [], total: Number(total?.n ?? 0), limit, offset });
});

adminApp.patch('/foods/:id', async (c) => {
  const id = c.req.param('id');
  let body: Record<string, any>;
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const allow = ['status', 'name', 'name_en', 'category', 'description'] as const;
  const sets: string[] = [];
  const args: any[] = [];
  for (const k of allow) {
    if (body[k] !== undefined) {
      if (k === 'status' && !['pending', 'approved', 'rejected'].includes(body[k])) {
        return c.json({ error: 'invalid_status' }, 400);
      }
      if (k !== 'status' && (typeof body[k] !== 'string' || body[k].length > 500)) {
        return c.json({ error: 'invalid_field', field: k }, 400);
      }
      sets.push(`${k} = ?`);
      args.push(body[k]);
    }
  }
  if (!sets.length) return c.json({ error: 'nothing_to_update' }, 400);
  const before = await c.env.DB.prepare(
    'SELECT id, status, name, name_en, category, description FROM foods WHERE id = ?',
  ).bind(id).first<Record<string, any>>();
  if (!before) return c.json({ error: 'not_found' }, 404);
  if (body.status !== undefined) {
    sets.push('reviewed_by = ?'); args.push(c.get('admin').id);
    sets.push("reviewed_at = datetime('now')");
  }
  sets.push("updated_at = datetime('now')");
  args.push(id);
  await c.env.DB.prepare(`UPDATE foods SET ${sets.join(', ')} WHERE id = ?`).bind(...args).run();
  await audit(c, 'admin.food.update', 'foods', id, { before, patch: body });
  return c.json({ ok: true, id });
});

/* ================================================================
 * P1-4：身份类型字典
 * ================================================================ */
adminApp.get('/identity-types', async (c) => {
  const rows = await c.env.DB.prepare(
    'SELECT code, label, description, sort_order, created_at FROM identity_types ORDER BY sort_order, code',
  ).all<Record<string, any>>();
  return c.json({ items: rows.results ?? [] });
});

adminApp.post('/identity-types', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  let body: { code?: string; label?: string; description?: string; sort_order?: number };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const code = (body.code ?? '').trim();
  const label = (body.label ?? '').trim();
  if (!/^[a-z0-9_-]{2,32}$/.test(code) || !label || label.length > 64) {
    return c.json({ error: 'invalid_input' }, 400);
  }
  const sort = Number.isFinite(body.sort_order) ? Math.trunc(body.sort_order as number) : 0;
  try {
    await c.env.DB.prepare(
      `INSERT INTO identity_types (code, label, description, sort_order) VALUES (?, ?, ?, ?)`,
    ).bind(code, label, (body.description ?? '').slice(0, 500), sort).run();
  } catch {
    return c.json({ error: 'duplicate_code' }, 409);
  }
  await audit(c, 'admin.identity.create', 'identity_types', code, body);
  return c.json({ ok: true, code }, 201);
});

adminApp.patch('/identity-types/:code', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const code = c.req.param('code');
  let body: { label?: string; description?: string; sort_order?: number };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const sets: string[] = [];
  const args: any[] = [];
  if (body.label !== undefined) {
    if (!body.label.trim() || body.label.length > 64) return c.json({ error: 'invalid_label' }, 400);
    sets.push('label = ?'); args.push(body.label.trim());
  }
  if (body.description !== undefined) { sets.push('description = ?'); args.push(body.description.slice(0, 500)); }
  if (body.sort_order !== undefined && Number.isFinite(body.sort_order)) { sets.push('sort_order = ?'); args.push(Math.trunc(body.sort_order)); }
  if (!sets.length) return c.json({ error: 'nothing_to_update' }, 400);
  const before = await c.env.DB.prepare('SELECT * FROM identity_types WHERE code = ?').bind(code).first();
  if (!before) return c.json({ error: 'not_found' }, 404);
  args.push(code);
  await c.env.DB.prepare(`UPDATE identity_types SET ${sets.join(', ')} WHERE code = ?`).bind(...args).run();
  await audit(c, 'admin.identity.update', 'identity_types', code, { before, patch: body });
  return c.json({ ok: true, code });
});

adminApp.delete('/identity-types/:code', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const code = c.req.param('code');
  if (code === 'member') return c.json({ error: 'default_identity_protected' }, 400);
  const before = await c.env.DB.prepare('SELECT * FROM identity_types WHERE code = ?').bind(code).first();
  if (!before) return c.json({ error: 'not_found' }, 404);
  await c.env.DB.prepare('DELETE FROM identity_types WHERE code = ?').bind(code).run();
  await audit(c, 'admin.identity.delete', 'identity_types', code, { before });
  return c.json({ ok: true, code });
});

/* ================================================================
 * P2-1：照护关系与满意度总览（只读）
 * ================================================================ */
adminApp.get('/care/overview', async (c) => {
  const scalar = async (sql: string): Promise<number> => {
    const r = await c.env.DB.prepare(sql).first<{ n: number }>();
    return Number(r?.n ?? 0);
  };
  const [relationships, active, pending, ended, satisfaction, confirmed, avg_score, audit] = await Promise.all([
    scalar('SELECT count(*) AS n FROM care_relationships'),
    scalar("SELECT count(*) AS n FROM care_relationships WHERE status='active'"),
    scalar("SELECT count(*) AS n FROM care_relationships WHERE status='pending'"),
    scalar("SELECT count(*) AS n FROM care_relationships WHERE status='ended'"),
    scalar('SELECT count(*) AS n FROM care_satisfaction'),
    scalar('SELECT count(*) AS n FROM care_satisfaction WHERE confirmed_at IS NOT NULL'),
    (async () => {
      const r = await c.env.DB.prepare('SELECT avg(score) AS a FROM care_satisfaction WHERE score IS NOT NULL')
        .first<{ a: number | null }>();
      return r?.a == null ? null : Number(Number(r.a).toFixed(2));
    })(),
    scalar('SELECT count(*) AS n FROM care_audit_log'),
  ]);
  return c.json({
    relationships, active, pending, ended, satisfaction, confirmed, avg_score, care_audit: audit,
  });
});

adminApp.get('/care/relationships', async (c) => {
  const status = c.req.query('status') ?? '';
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const where = ['active', 'pending', 'ended'].includes(status) ? 'WHERE r.status = ?' : '';
  const args = where ? [status] : [];
  const rows = await c.env.DB.prepare(
    `SELECT r.id, r.caregiver_id, r.client_id, r.status, r.started_at, r.ended_at, r.created_at,
            cg.nickname AS caregiver_name, cl.nickname AS client_name
     FROM care_relationships r
     LEFT JOIN users cg ON cg.id = r.caregiver_id
     LEFT JOIN users cl ON cl.id = r.client_id
     ${where} ORDER BY r.created_at DESC LIMIT ? OFFSET ?`,
  ).bind(...args, limit, offset).all<Record<string, any>>();
  return c.json({ items: rows.results ?? [], limit, offset });
});

adminApp.get('/care/satisfaction', async (c) => {
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  const offset = safeOffset(c.req.query('offset'));
  const rows = await c.env.DB.prepare(
    `SELECT s.id, s.relationship_id, s.submitter_id, s.submitter_role, s.score, s.tags,
            s.submitted_at, s.confirmed_at, u.nickname AS submitter_name
     FROM care_satisfaction s LEFT JOIN users u ON u.id = s.submitter_id
     ORDER BY s.submitted_at DESC LIMIT ? OFFSET ?`,
  ).bind(limit, offset).all<Record<string, any>>();
  return c.json({ items: rows.results ?? [], limit, offset });
});

/* ================================================================
 * P2-2：管理员分级与 TOTP 二次验证
 * ================================================================ */
adminApp.get('/security', async (c) => {
  const a = c.get('admin');
  const sec = await c.env.DB.prepare(
    'SELECT level, totp_enabled, created_at, updated_at FROM admin_security WHERE user_id = ?',
  ).bind(a.id).first<Record<string, any>>();
  return c.json({ admin: a, security: sec ?? null });
});

adminApp.patch('/security/level', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  let body: { user_id?: string; level?: string };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const userId = (body.user_id ?? '').trim();
  const level = body.level;
  if (!userId || (level !== 'super' && level !== 'operator')) return c.json({ error: 'invalid_input' }, 400);
  if (userId === c.get('admin').id && level !== 'super') {
    return c.json({ error: 'cannot_demote_self' }, 400);
  }
  const u = await c.env.DB.prepare("SELECT id, role FROM users WHERE id = ? AND role = 'admin'")
    .bind(userId).first<{ id: string; role: string }>();
  if (!u) return c.json({ error: 'admin_not_found' }, 404);
  if (level === 'operator') {
    const cnt = await c.env.DB.prepare(
      "SELECT count(*) AS n FROM admin_security WHERE level='super'",
    ).first<{ n: number }>();
    const cur = await c.env.DB.prepare('SELECT level FROM admin_security WHERE user_id = ?')
      .bind(userId).first<{ level: string }>();
    if (Number(cnt?.n ?? 0) <= 1 && cur?.level === 'super') {
      return c.json({ error: 'last_super_protected' }, 400);
    }
  }
  await c.env.DB.prepare(
    `INSERT INTO admin_security (user_id, level, totp_enabled) VALUES (?, ?, 0)
     ON CONFLICT(user_id) DO UPDATE SET level=excluded.level, updated_at=datetime('now')`,
  ).bind(userId, level).run();
  await audit(c, 'admin.security.level', 'admin_security', userId, { level });
  return c.json({ ok: true, user_id: userId, level });
});

adminApp.post('/security/totp/setup', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const a = c.get('admin');
  const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
  await c.env.DB.prepare(
    `INSERT INTO admin_security (user_id, level, totp_secret, totp_enabled) VALUES (?, 'super', ?, 0)
     ON CONFLICT(user_id) DO UPDATE SET totp_secret=excluded.totp_secret,
       totp_enabled=0, updated_at=datetime('now')`,
  ).bind(a.id, secret).run();
  await audit(c, 'admin.security.totp_setup', 'admin_security', a.id);
  const issuer = encodeURIComponent('sinoshop-health-admin');
  return c.json({
    secret,
    otpauth_uri: `otpauth://totp/${issuer}:${encodeURIComponent(a.nickname)}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`,
  });
});

adminApp.post('/security/totp/verify', async (c) => {
  const a = c.get('admin');
  let body: { code?: string };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const sec = await c.env.DB.prepare('SELECT totp_secret, totp_enabled FROM admin_security WHERE user_id = ?')
    .bind(a.id).first<{ totp_secret: string | null; totp_enabled: number }>();
  if (!sec?.totp_secret) return c.json({ error: 'totp_not_setup' }, 400);
  if (!(await verifyTotpCode(sec.totp_secret, String(body.code ?? '')))) {
    return c.json({ error: 'invalid_otp' }, 403);
  }
  if (sec.totp_enabled !== 1) {
    await c.env.DB.prepare(
      `UPDATE admin_security SET totp_enabled=1, updated_at=datetime('now') WHERE user_id = ?`,
    ).bind(a.id).run();
    await audit(c, 'admin.security.totp_enable', 'admin_security', a.id);
  } else {
    await audit(c, 'admin.security.totp_login', 'admin_security', a.id);
  }
  const ver = c.get('user').ver ?? 0;
  const token = await signOtpToken(a.id, ver, c.env.JWT_SECRET);
  setCookie(c, OTP_COOKIE, token, {
    httpOnly: true, secure: true, sameSite: 'Lax', path: '/', maxAge: 1800,
  });
  return c.json({ ok: true, otp_valid_seconds: 1800 });
});

adminApp.post('/security/totp/disable', async (c) => {
  const denied = requireSuper(c);
  if (denied) return denied;
  const a = c.get('admin');
  let body: { code?: string };
  try { body = await c.req.json(); } catch { return c.json({ error: 'invalid_json' }, 400); }
  const sec = await c.env.DB.prepare('SELECT totp_secret FROM admin_security WHERE user_id = ?')
    .bind(a.id).first<{ totp_secret: string | null }>();
  if (!sec?.totp_secret) return c.json({ error: 'totp_not_setup' }, 400);
  if (!(await verifyTotpCode(sec.totp_secret, String(body.code ?? '')))) {
    return c.json({ error: 'invalid_otp' }, 403);
  }
  await c.env.DB.prepare(
    `UPDATE admin_security SET totp_enabled=0, totp_secret=NULL, updated_at=datetime('now') WHERE user_id = ?`,
  ).bind(a.id).run();
  deleteCookie(c, OTP_COOKIE, { path: '/', secure: true, sameSite: 'Lax' });
  await audit(c, 'admin.security.totp_disable', 'admin_security', a.id);
  return c.json({ ok: true });
});

/* ================================================================
 * P2-3：数据导出（统一 JSON，前端转 CSV；单次上限 5000 行）
 * ================================================================ */
const EXPORT_SQL: Record<string, string> = {
  users: 'SELECT id, email, nickname, display_name, role, status, created_at, last_login_at FROM users ORDER BY created_at DESC',
  foods: 'SELECT id, name, name_en, category, source, status, created_at, reviewed_at FROM foods ORDER BY created_at DESC',
  subscriptions: 'SELECT id, user_id, plan_code, started_at, expires_at, status FROM subscriptions ORDER BY created_at DESC',
  payments: 'SELECT id, user_id, plan_code, amount_cents, currency, provider, status, paid_at, created_at FROM payments ORDER BY created_at DESC',
  diaries: 'SELECT id, user_id, content, record_date, is_public, status, created_at FROM diary_texts ORDER BY created_at DESC',
  audit: 'SELECT id, actor_id, action, target_type, target_id, detail, created_at FROM admin_audit_log ORDER BY created_at DESC',
  identity_types: 'SELECT code, label, description, sort_order, created_at FROM identity_types ORDER BY sort_order',
  care_relationships: 'SELECT id, caregiver_id, client_id, status, started_at, ended_at FROM care_relationships ORDER BY created_at DESC',
};

adminApp.get('/export', async (c) => {
  const kind = c.req.query('kind') ?? '';
  const sql = EXPORT_SQL[kind];
  if (!sql) return c.json({ error: 'invalid_kind', allowed: Object.keys(EXPORT_SQL) }, 400);
  const limit = safeLimit(c.req.query('limit'), 1000, 5000);
  const rows = await c.env.DB.prepare(`${sql} LIMIT ?`).bind(limit).all<Record<string, any>>();
  const items = rows.results ?? [];
  const columns = items.length ? Object.keys(items[0]) : [];
  await audit(c, 'admin.export', kind, '', { rows: items.length, limit });
  return c.json({ kind, columns, rows: items, count: items.length, limit });
});

export { adminApp };
