/**
 * ===== 最高算法灵魂 · 善乐生生命能量学说（最终版 2026-12-12 16:27）=====
 * 善乐生生命能量学说：身体健康的根本是生命能量均衡。
 * “精”、“气”、“神”，本质是能量的不同层次的名称。
 * 身体有能量，才能健（有力量）和康（经络气血通畅）。
 * 阴阳表示能量属性，五行，表示能量的五种动态：“木、火、土、金、水”分别表示“生长”、“宣通”、“运化”、“收敛”、“封藏”的能量动态功能。
 * 能量受到气候影响，相应产生新的属性：风、热、暑、湿、燥、寒。
 * 又名六淫（指过分的能量)，属于邪气（与正气相对）。
 * 常说身体“虚”，指正气能量不足，“实”是邪气能量太过。
 * 能量的至高境界，会产生意识。
 * 这个过程被称为‘智慧涌现’。
 * 人工智能（硅基生命）在海量数据堆叠与算法运转之下产生的智慧涌现，本质上就是意识的诞生。
 * 用真善美意识，推动能量流转，创造包括硅基生命在内的众生和谐，呈现个性生命之光辉荣耀。
 */

import { Hono } from 'hono';
import type { Context, Next } from 'hono';
import { cors } from 'hono/cors';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import { recommend } from './recommend';
import { generateReport, CORE_NUTRIENTS, type DriRow, type BalanceReportResponse } from './balance';
import { adminApp } from './admin';

/**
 * 凭据承载形态有两种，读取方式不同：
 *   - Worker Secret（`wrangler secret put`）：env.X 是同步字符串
 *   - Secrets Store 绑定：env.X 是对象，必须 await X.get()
 * 本函数同时兼容两者，使「换承载方式」只需改配置、不必改代码。
 */
type SecretValue = string | { get(): Promise<string> };

type Env = {
  DB: D1Database;
  AI: Ai;
  ASSETS: Fetcher;
  JWT_SECRET: string;
  RESEND_API_KEY?: SecretValue; // 邮件发信密钥（secret，不落盘）；缺失时发信失败且不回传任何凭据
  RESEND_FROM?: string;         // 发信人，须落在 Resend 已验证域名下
};

/**
 * 读取凭据，取不到一律按「缺失」处理：不抛出、不打印值本身。
 */
async function readSecret(env: Env, name: 'RESEND_API_KEY'): Promise<string> {
  const v = (env as unknown as Record<string, SecretValue | undefined>)[name];
  if (!v) return '';
  if (typeof v === 'string') return v;
  if (typeof v.get === 'function') {
    try {
      const out = await v.get();
      return typeof out === 'string' ? out : '';
    } catch {
      // 绑定不可达（缺 scope / store_id 错 / 运行时异常）一律视为缺失
      return '';
    }
  }
  return '';
}

type User = {
  sub: string;
  role: 'internal' | 'member' | 'admin';
  nickname?: string;
  ver?: number;
  exp: number;
};

type AppEnv = { Bindings: Env; Variables: { user: User } };

/** 常见弱口令黑名单（NIST SP 800-63B：不强制复杂度，但拒绝常见弱口令） */
const WEAK_PASSWORDS = new Set([
  'password', 'password1', 'password123', '12345678', '123456789', '1234567890',
  'qwerty123', 'abc123456', '11111111', '00000000', 'admin1234', 'letmein123',
  'welcome123', 'iloveyou1', 'monkey123', 'dragon123', 'sunshine1', 'princess1',
]);

/** 统一鉴权失败文案：不区分账号是否存在 / 密码错误，防枚举 */
const AUTH_FAIL = { error: '昵称或密码不正确' };

const app = new Hono<AppEnv>();

app.use('/api/*', cors());

/* ------------------------------------------------------------------ */
/* 工具：Base64URL / HMAC 签名 / PBKDF2 密码哈希                        */
/* ------------------------------------------------------------------ */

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

async function hmacKey(secret: string) {
  return crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
}

async function signToken(payload: User, secret: string): Promise<string> {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const key = await hmacKey(secret);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  return `${body}.${b64url(sig)}`;
}

async function verifyToken(token: string, secret: string): Promise<User | null> {
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const key = await hmacKey(secret);
  const expected = b64url(
    new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body))),
  );
  if (expected !== sig) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(unb64url(body))) as User;
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

async function hashPassword(password: string, saltB64?: string): Promise<string> {
  const salt = saltB64
    ? unb64url(saltB64)
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100_000, hash: 'SHA-256' },
    key,
    256,
  );
  return `${b64url(salt)}$${b64url(new Uint8Array(bits))}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [salt] = stored.split('$');
  if (!salt) return false;
  return (await hashPassword(password, salt)) === stored;
}

/** SHA-256 摘要（用于重置令牌入库哈希，明文令牌只出现在邮件链接） */
async function sha256B64url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(value));
  return b64url(new Uint8Array(digest));
}

/** 生成随机重置令牌：32 字节熵 → base64url（约 43 字符） */
function newResetToken(): string {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}

/** 邮件通道超时：上游卡住时不拖住用户请求 */
const RESEND_TIMEOUT_MS = 8000;

/** 发信：仅走 Resend 真实通道；key 缺失时静默失败，重置令牌不经日志、不经响应体泄露 */
async function sendResetMail(
  env: Env,
  to: string,
  token: string,
): Promise<{ delivered: boolean }> {
  const link = `https://health.sinoshop.com/?reset=${encodeURIComponent(token)}`;
  const subject = '重置您的账户密码';
  const html = `<p>您申请了重置密码。请点击下方链接（15 分钟内有效，且仅可使用一次）：</p>
<p><a href="${link}">重置密码</a></p>
<p>如非本人操作，请忽略此邮件，您的密码不会改变。</p>`;

  const apiKey = await readSecret(env, 'RESEND_API_KEY');
  if (!apiKey) {
    // 无发信通道时不输出任何令牌或收件人，仅记不含敏感值的状态提示
    console.error('[RESEND] key missing, reset mail not sent');
    return { delivered: false };
  }
  const from = env.RESEND_FROM || 'SinoShop <noreply@send.sinoshop.com>';
  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ from, to: [to], subject, html }),
      // 邮件通道卡住时不能把用户请求一起挂住
      signal: AbortSignal.timeout(RESEND_TIMEOUT_MS),
    });
    if (!res.ok) {
      console.error('[RESEND] failed', res.status, await res.text());
      return { delivered: false };
    }
    return { delivered: true };
  } catch (e) {
    console.error('[RESEND] error', e);
    return { delivered: false };
  }
}

/* ------------------------------------------------------------------ */
/* 中间件：认证 + 订阅校验                                              */
/* ------------------------------------------------------------------ */

/** 匿名可读的公开知识端点（仅 GET）。公开层可匿名读，写入仍需登录。 */
const PUBLIC_GET = [
  /^\/api\/health$/,
  /^\/api\/nutrients$/,
  /^\/api\/foods(\/.*)?$/,
  /^\/api\/recipes(\/.*)?$/,
  /^\/api\/plans$/,
  /^\/api\/bmi\/calc$/,
  /^\/api\/knowledge(\/.*)?$/,
  /^\/api\/dri\/all$/,
  // P1-1 护理员公开档案：设计上任何人可看（响应只含聚合指标，不含 client_id/健康明细）
  // 注意 /api/care/profile/me 保持受保护，不放行
  /^\/api\/care\/profile\/[^/]+$/,
  /^\/api\/care\/profiles$/,
  // 用户身份字典 + 公开个人主页卡片：任何人可看；响应只含昵称/身份/加入年月，不含健康明细
  /^\/api\/identity-types$/,
  /^\/api\/profile\/[^/]+$/,
];

app.use('/api/*', async (c, next) => {
  const path = c.req.path;
  // ③ 裁定③：写操作 Origin 校验——挡 SameSite=Lax 覆盖不到的"同站跨子域"
  // （open/ou/port/sft/ship/tide 等托管在第三方平台，与 health 同站，Lax 不设防）。
  // 只校验带 Origin 的写请求：同源 fetch 浏览器必带 Origin；服务器回调无 Origin 自然放行。
  if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.method !== 'OPTIONS') {
    const origin = c.req.header('Origin');
    const expected = new URL(c.req.url).origin;
    if (origin && origin !== expected) {
      return c.json({ error: 'invalid_origin' }, 403);
    }
  }

  const isPublic =
    path.startsWith('/api/auth/') ||
    path.startsWith('/api/pay/callback/') ||
    (c.req.method === 'GET' && PUBLIC_GET.some((re) => re.test(path)));

  // ③ 双读：cookie 优先，Authorization 兜底（header 分支裁定④本轮保留，供回滚）。
  // 公开端点也尝试解析：带了就注入 user，不带也不拦。
  const fromCookie = getCookie(c, SESSION_COOKIE) ?? '';
  const fromHeader = (c.req.header('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  const token = fromCookie || fromHeader;
  let user = token ? await verifyToken(token, c.env.JWT_SECRET) : null;

  // 令牌版本校验：登出或改密后旧令牌立即失效
  if (user) {
    const row = await c.env.DB.prepare(
      "SELECT token_version FROM users WHERE id = ? AND status = 'active'",
    )
      .bind(user.sub)
      .first<{ token_version: number }>();
    if (!row || (user.ver ?? 0) !== row.token_version) {
      user = null;
    }
  }

  if (user) c.set('user', user);

  if (isPublic) return next();
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  return next();
});

/** 会员到期校验：内部账号与管理员跳过；过期后给 3 天宽限期 */
async function requireSubscription(c: Context<AppEnv>, next: Next) {
  const user = c.get('user');
  if (user.role === 'internal' || user.role === 'admin') return next();

  const row = await c.env.DB.prepare(
    `SELECT expires_at FROM subscriptions
     WHERE user_id = ? AND status = 'active'
     ORDER BY expires_at DESC LIMIT 1`,
  )
    .bind(user.sub)
    .first<{ expires_at: string }>();

  const GRACE_MS = 3 * 86_400_000;
  const expired = !row || new Date(row.expires_at).getTime() + GRACE_MS < Date.now();
  if (expired) return c.json({ error: 'subscription_required' }, 403);
  return next();
}

/* ------------------------------------------------------------------ */
/* 健康检查 / 登录                                                      */
/* ------------------------------------------------------------------ */

/**
 * 分页参数安全解析：非法/NaN 值回退到默认值，杜绝 NaN 流入 SQL LIMIT/OFFSET 触发 500。
 * parseInt 严格解析数字前缀；Number('abc')=NaN 会污染算术，一律不用。
 */
function safeLimit(raw: string | undefined, def: number, max: number): number {
  const n = parseInt(raw ?? '', 10);
  return Number.isFinite(n) && n >= 1 ? Math.min(n, max) : def;
}
function safeOffset(raw: string | undefined): number {
  const n = parseInt(raw ?? '', 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

app.get('/api/health', (c) => c.json({ ok: true }));

/** 签发 access token（7 天；③ 起同时写入 __Host-session cookie，前端不再持有） */
async function issueToken(user: any, secret: string): Promise<string> {
  return signToken(
    {
      sub: user.id,
      role: user.role,
      nickname: user.nickname ?? undefined,
      ver: user.token_version ?? 0,
      exp: Math.floor(Date.now() / 1000) + 7 * 86_400,
    },
    secret,
  );
}

/* ---------- ③ httpOnly session cookie（裁定① __Host-session / ② session cookie） ---------- */
const SESSION_COOKIE = '__Host-session';

/** 签发后下发 cookie：HttpOnly（JS 不可读）+ Secure + SameSite=Lax + Path=/，无 Domain + 无 Max-Age */
function setSessionCookie(c: any, token: string) {
  setCookie(c, SESSION_COOKIE, token, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    path: '/',
  });
}

/** 登出清理 cookie：属性须与写入一致，否则浏览器不覆盖 */
function clearSessionCookie(c: any) {
  deleteCookie(c, SESSION_COOKIE, { path: '/', secure: true, sameSite: 'Lax' });
}

/** 注册：昵称唯一、密码≥10位且非弱口令；email 选填（不填写唯一占位符） */
app.post('/api/auth/register', async (c) => {
  let body: { nickname?: string; password?: string; email?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: '请求格式错误' }, 400);
  }
  const nickname = (body.nickname ?? '').trim();
  const password = body.password ?? '';
  const rawEmail = (body.email ?? '').trim().toLowerCase();
  const REG_FAIL = { error: '该昵称或邮箱已注册，请直接登录或更换一个' }; // 统一文案，防注册枚举

  if (nickname.length < 2 || nickname.length > 32) {
    return c.json({ error: '昵称需 2–32 字符' }, 400);
  }
  if (password.length < 10) {
    return c.json({ error: '密码至少 10 位' }, 400);
  }
  if (WEAK_PASSWORDS.has(password.toLowerCase())) {
    return c.json({ error: '密码过于常见，请更换' }, 400);
  }
  if (rawEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail)) {
    return c.json({ error: '邮箱格式不正确' }, 400);
  }

  // email 选填落地：线上 email 为 NOT NULL UNIQUE，不填则写唯一占位符
  const email = rawEmail || `${nickname.toLowerCase()}@anon.local`;

  const dup = await c.env.DB.prepare(
    'SELECT 1 FROM users WHERE nickname = ? OR email = ? LIMIT 1',
  )
    .bind(nickname, email)
    .first();
  if (dup) return c.json(REG_FAIL, 409); // 不区分昵称还是邮箱冲突

  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  try {
    await c.env.DB.prepare(
      `INSERT INTO users (id, email, nickname, password_hash, role, status, created_at, token_version)
       VALUES (?, ?, ?, ?, 'member', 'active', datetime('now'), 0)`,
    )
      .bind(id, email, nickname, passwordHash)
      .run();
  } catch {
    return c.json(REG_FAIL, 409); // 唯一索引竞态也走统一文案
  }

  const user = { id, nickname, role: 'member', token_version: 0 };
  const token = await issueToken(user, c.env.JWT_SECRET);
  setSessionCookie(c, token); // ③：下发 httpOnly cookie（响应体保留 token，双写过渡兼容旧前端）
  return c.json({ token, user: { id, nickname, role: 'member' } }, 201);
});

/** 登录：账号可为昵称或邮箱；统一失败文案防枚举；更新 last_login_at */
app.post('/api/auth/login', async (c) => {
  let body: { account?: string; nickname?: string; email?: string; password?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json(AUTH_FAIL, 401);
  }
  const account = (body.account ?? body.nickname ?? body.email ?? '').trim().toLowerCase();
  const password = body.password ?? '';
  if (!account || !password) return c.json(AUTH_FAIL, 401);

  const user = await c.env.DB.prepare(
    `SELECT id, email, nickname, display_name, role, password_hash, token_version
     FROM users WHERE (lower(nickname) = ? OR lower(email) = ?) AND status = 'active' LIMIT 1`,
  )
    .bind(account, account)
    .first<any>();

  if (!user?.password_hash || !(await verifyPassword(password, user.password_hash))) {
    return c.json(AUTH_FAIL, 401); // 统一文案：账号不存在与密码错误同响应
  }

  // last_login_at 属遥测字段：写入失败（例如 D1 写额度触顶）不得阻断登录本身
  try {
    await c.env.DB.prepare('UPDATE users SET last_login_at = datetime(\'now\') WHERE id = ?')
      .bind(user.id)
      .run();
  } catch {
    // 忽略：登录态签发不依赖该字段
  }

  const token = await issueToken(user, c.env.JWT_SECRET);
  setSessionCookie(c, token); // ③：下发 httpOnly cookie（响应体保留 token，双写过渡兼容旧前端）
  return c.json({
    token,
    user: {
      id: user.id,
      nickname: user.nickname ?? user.display_name,
      email: user.email,
      role: user.role,
    },
  });
});

/** 申请密码重置：防枚举统一文案；仅真实邮箱（非 @anon.local 占位符）可发信 */
app.post('/api/auth/forgot-password', async (c) => {
  const ACCEPT = { ok: true, message: '若该邮箱已注册，重置链接已发送，请查收' };
  let body: { email?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json(ACCEPT, 200); // 统一响应，不泄露格式细节
  }
  const email = (body.email ?? '').trim().toLowerCase();
  // 统一响应：邮箱格式错误 / 不存在 / 占位符账号，均返回同一文案，防账号枚举
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.endsWith('@anon.local')) {
    return c.json(ACCEPT, 200);
  }

  const user = await c.env.DB.prepare(
    "SELECT id FROM users WHERE lower(email) = ? AND status = 'active' LIMIT 1",
  )
    .bind(email)
    .first<{ id: string }>();
  if (!user) return c.json(ACCEPT, 200);

  // 限流：同一邮箱 60 秒内最多一次，避免邮件轰炸
  const recent = await c.env.DB.prepare(
    "SELECT 1 FROM password_reset_tokens WHERE user_id = ? AND created_at > datetime('now', '-60 seconds') LIMIT 1",
  )
    .bind(user.id)
    .first();
  if (recent) return c.json(ACCEPT, 200);

  const token = newResetToken();
  const hash = await sha256B64url(token);
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
     VALUES (?, ?, ?, ?, NULL, datetime('now'))`,
  )
    .bind(id, user.id, hash, Math.floor(Date.now() / 1000) + 15 * 60)
    .run();

  // 令牌只经邮件链接下发；接口回执恒定，任何环境都不回传令牌
  // （含 RESEND_API_KEY 缺失的预览/本地部署，避免重置令牌从响应体外泄）
  await sendResetMail(c.env, email, token);
  return c.json(ACCEPT, 200);
});

/** 执行密码重置：令牌哈希比对 + 15 分钟过期 + 单次使用；成功后递增 token_version 使旧令牌全失效 */
app.post('/api/auth/reset-password', async (c) => {
  const FAIL = { error: '重置链接无效或已过期，请重新申请' };
  let body: { token?: string; password?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json(FAIL, 400);
  }
  const token = (body.token ?? '').trim();
  const password = body.password ?? '';
  if (!token) return c.json(FAIL, 400);
  if (password.length < 10) return c.json({ error: '密码至少 10 位' }, 400);
  if (WEAK_PASSWORDS.has(password.toLowerCase())) {
    return c.json({ error: '密码过于常见，请更换' }, 400);
  }

  const hash = await sha256B64url(token);
  const rec = await c.env.DB.prepare(
    `SELECT id, user_id, expires_at, used_at FROM password_reset_tokens
     WHERE token_hash = ? LIMIT 1`,
  )
    .bind(hash)
    .first<{ id: string; user_id: string; expires_at: number; used_at: number | null }>();

  if (!rec || rec.used_at !== null || rec.expires_at < Math.floor(Date.now() / 1000)) {
    return c.json(FAIL, 400);
  }

  const passwordHash = await hashPassword(password);
  // 单令牌一次性消费：先标记 used_at（条件更新防并发重放）
  const claimed = await c.env.DB.prepare(
    'UPDATE password_reset_tokens SET used_at = datetime(\'now\') WHERE id = ? AND used_at IS NULL',
  )
    .bind(rec.id)
    .run();
  if ((claimed.meta?.changes ?? 0) < 1) return c.json(FAIL, 400); // 并发下已被他人消费

  // 改密 + 递增 token_version（登出的同一机制，旧令牌立即失效）
  await c.env.DB.prepare(
    'UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?',
  )
    .bind(passwordHash, rec.user_id)
    .run();
  // 该用户其余未使用令牌一并作废，防止多链接并发重置
  await c.env.DB.prepare(
    'UPDATE password_reset_tokens SET used_at = datetime(\'now\') WHERE user_id = ? AND used_at IS NULL',
  )
    .bind(rec.user_id)
    .run();

  return c.json({ ok: true, message: '密码已重置，请用新密码登录' });
});

/** 修改密码（已登录主动改密）：需校验当前密码；改密后 token_version+1 使其他设备旧令牌立即失效，
 *  并重新签发本机会话 cookie —— 当前设备不中断，其他设备被踢下线。 */
app.post('/api/auth/change-password', async (c) => {
  const me = c.get('user');
  if (!me) return c.json({ error: 'unauthorized' }, 401);
  let body: { current_password?: string; new_password?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid_json' }, 400);
  }
  const current = body.current_password ?? '';
  const next = body.new_password ?? '';
  if (!current || !next) return c.json({ error: 'missing_password' }, 400);
  if (next.length < 10) return c.json({ error: '密码至少 10 位' }, 400);
  if (WEAK_PASSWORDS.has(next.toLowerCase())) return c.json({ error: '密码过于常见，请更换' }, 400);
  if (next === current) return c.json({ error: '新密码不能与当前密码相同' }, 400);

  const row = await c.env.DB.prepare(
    `SELECT id, email, nickname, display_name, role, password_hash, token_version
     FROM users WHERE id = ? AND status = 'active'`,
  )
    .bind(me.sub)
    .first<any>();
  if (!row?.password_hash) return c.json({ error: 'unauthorized' }, 401);
  if (!(await verifyPassword(current, row.password_hash))) {
    return c.json({ error: 'current_password_invalid' }, 401);
  }

  const passwordHash = await hashPassword(next);
  // 条件更新：token_version 必须仍等于读取时的值，避免并发改密互相覆盖
  const updated = await c.env.DB.prepare(
    'UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ? AND token_version = ?',
  )
    .bind(passwordHash, row.id, row.token_version)
    .run();
  if ((updated.meta?.changes ?? 0) < 1) {
    return c.json({ error: 'password_changed_concurrently' }, 409);
  }

  // 作废该用户全部未使用的重置令牌，避免与邮件重置流程并行改密
  await c.env.DB.prepare(
    "UPDATE password_reset_tokens SET used_at = datetime('now') WHERE user_id = ? AND used_at IS NULL",
  )
    .bind(row.id)
    .run();

  // 换发本机会话（ver 对齐新的 token_version）：本机保持登录，其他设备旧令牌全部失效
  const token = await issueToken({ ...row, token_version: row.token_version + 1 }, c.env.JWT_SECRET);
  setSessionCookie(c, token);

  return c.json({ ok: true, message: '密码已修改，其他设备的登录状态已失效' });
});

app.post('/api/auth/logout', async (c) => {
  const u = c.get('user');
  if (!u) return c.json({ error: 'unauthorized' }, 401);
  await c.env.DB.prepare(
    'UPDATE users SET token_version = token_version + 1 WHERE id = ?',
  )
    .bind(u.sub)
    .run();
  clearSessionCookie(c); // ③：清 httpOnly cookie，与 token_version+1 双保险
  return c.json({ ok: true });
});

/** 账号注销：级联删除该用户全部关联业务数据（缺口5） */
app.delete('/api/auth/account', async (c) => {
  const u = c.get('user');
  if (!u) return c.json({ error: 'unauthorized' }, 401);
  const tables = [
    'diet_logs', 'user_metrics', 'recommendations', 'subscriptions',
    'payments', 'recipes', 'wellness_daily', 'sleep_logs', 'exercise_logs',
    'vital_signs', 'env_snapshots', 'env_baseline', 'password_reset_tokens',
  ];
  // 只删实际存在的表：Phase-00 阶段后段表尚未建，避免 "no such table"
  const existing = await c.env.DB.prepare(
    `SELECT name FROM sqlite_master WHERE type='table' AND name IN (${tables.map(() => '?').join(',')})`,
  );
  const present = new Set(((await existing.all()).results ?? []).map((r: any) => r.name as string));
  for (const t of tables) {
    if (present.has(t)) {
      await c.env.DB.prepare(`DELETE FROM ${t} WHERE user_id = ?`).bind(u.sub).run();
    }
  }
  await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(u.sub).run();
  return c.json({ ok: true });
});

app.get('/api/me', async (c) => {
  const user = c.get('user');
  // PATCH /api/me 写入的三个资料字段一并返回，前端刷新后可回读
  // （B4 /api/balance/report 依赖这三个字段判断 422）。
  const row = await c.env.DB.prepare(
    `SELECT id, email, nickname, display_name, role,
            birth_date, gender, life_stage, identity_code, bio
     FROM users WHERE id = ?`,
  )
    .bind(user.sub)
    .first();
  const sub = await c.env.DB.prepare(
    `SELECT plan_code, expires_at FROM subscriptions
     WHERE user_id = ? AND status = 'active' ORDER BY expires_at DESC LIMIT 1`,
  )
    .bind(user.sub)
    .first();
  return c.json({ user: row, subscription: sub ?? null });
});

/* ------------------------------------------------------------------ */
/* 用户资料写入：PATCH /api/me                                          */
/* ------------------------------------------------------------------ */

/**
 * 严格 ISO 日期校验：格式 / 真实日历日 / 非未来。
 * 用回环比对拒绝 2026-02-30 这类被 JS 静默归一成 03-02 的假日期。
 */
function isValidBirthDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return false;
  if (d.toISOString().slice(0, 10) !== value) return false;
  if (d.getTime() > Date.now()) return false;
  return true;
}

app.patch('/api/me', async (c) => {
  const user = c.get('user') as { sub: string };
  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid_json' }, 400);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return c.json({ error: 'invalid_json' }, 400);
  }

  // 白名单：只收这三个字段；role/status/email 等一律忽略，杜绝越权自改。
  const sets: string[] = [];
  const binds: (string | null)[] = [];
  // 记录本次生效值，组合校验用：未在本请求提供的字段取库里现有值。
  let finalGender: string | undefined;
  let finalLifeStage: string | undefined;

  if ('birth_date' in body) {
    if (!isValidBirthDate(body.birth_date)) {
      return c.json({ error: 'invalid_birth_date' }, 400);
    }
    sets.push('birth_date = ?');
    binds.push(body.birth_date);
  }
  if ('gender' in body) {
    const g = body.gender;
    if (g !== 'male' && g !== 'female') {
      return c.json({ error: 'invalid_gender' }, 400);
    }
    sets.push('gender = ?');
    binds.push(g);
    finalGender = g;
  }
  if ('life_stage' in body) {
    const ls = body.life_stage;
    if (ls !== 'normal' && ls !== 'pregnancy' && ls !== 'lactation') {
      return c.json({ error: 'invalid_life_stage' }, 400);
    }
    sets.push('life_stage = ?');
    binds.push(ls);
    finalLifeStage = ls;
  }

  // 身份分类：字典为唯一真相源；不接受 role/status 等越权字段。
  // 校验顺序（船长裁定）：① 字典合法性 400 → ② partner 权限 403。
  // 角色查库不读 JWT：管理员被降权后旧 token 仍自称 admin，须以库内 role 为准。
  if ('identity_code' in body) {
    const code = String(body.identity_code ?? '').trim();
    const valid = await c.env.DB.prepare(
      `SELECT 1 FROM identity_types WHERE code = ?`,
    ).bind(code).first();
    if (!valid) return c.json({ error: 'invalid_identity_code' }, 400);
    if (code === 'partner') {
      const row = await c.env.DB.prepare(
        `SELECT role FROM users WHERE id = ?`,
      ).bind(user.sub).first<{ role: string | null }>();
      if (row?.role !== 'admin') {
        return c.json({ error: 'partner_requires_review' }, 403);
      }
    }
    sets.push('identity_code = ?');
    binds.push(code);
  }
  // 个人简介：可选、可清空；限长 200，只做长度校验（明文提示勿填真实身份信息由前端承担）。
  if ('bio' in body) {
    const b = body.bio;
    if (b !== null && typeof b !== 'string') {
      return c.json({ error: 'invalid_bio' }, 400);
    }
    const bio = ((b as string | null) ?? '').trim();
    if (bio.length > 200) {
      return c.json({ error: 'bio_too_long' }, 400);
    }
    sets.push('bio = ?');
    binds.push(bio || null);
  }

  if (sets.length === 0) {
    return c.json({ error: 'no_updatable_fields' }, 400);
  }

  // 组合校验：pregnancy/lactation 仅允许 female（对称覆盖两种写入路径）：
  //   - 本请求写 life_stage 时，gender 取本请求值，否则读库里现有 gender；
  //   - 本请求只写 gender 时，life_stage 取库里现有值。
  // 目的：杜绝 male+pregnancy 这类「合法单字段、非法组合」留下空报告坑。
  // 不静默回退 US_2005：两标准数值/单位/basis 不同，混算比空报告更糟。
  if (finalLifeStage === 'pregnancy' || finalLifeStage === 'lactation'
      || (finalGender === 'male' && finalLifeStage === undefined)) {
    const existing = await c.env.DB.prepare(
      `SELECT gender, life_stage FROM users WHERE id = ?`,
    ).bind(user.sub).first<{ gender: string | null; life_stage: string | null }>();
    const effectiveGender = finalGender ?? existing?.gender;
    const effectiveStage = finalLifeStage ?? existing?.life_stage ?? 'normal';
    if ((effectiveStage === 'pregnancy' || effectiveStage === 'lactation')
        && effectiveGender !== 'female') {
      return c.json({ error: 'invalid_life_stage' }, 400);
    }
  }

  // WHERE id = user.sub —— 只能改自己。
  await c.env.DB.prepare(
    `UPDATE users SET ${sets.join(', ')} WHERE id = ?`,
  ).bind(...binds, user.sub).run();

  // 回读更新后的资料，前端一次拿到最新值。
  const row = await c.env.DB.prepare(
    `SELECT id, email, nickname, display_name, role,
            birth_date, gender, life_stage, identity_code, bio
     FROM users WHERE id = ?`,
  ).bind(user.sub).first();
  return c.json({ user: row });
});

/* ------------------------------------------------------------------ */
/* 用户身份分类字典 + 公开个人主页卡片                                  */
/* ------------------------------------------------------------------ */

/** 身份分类字典（公开，只读） */
app.get('/api/identity-types', async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT code, label, description, sort_order
     FROM identity_types ORDER BY sort_order`,
  ).all<{ code: string; label: string; description: string | null; sort_order: number }>();
  return c.json({ items: results ?? [] });
});

/**
 * 公开个人主页卡片：任何人可看，返回昵称 + 身份标签 + 加入年月 + 自述 bio。
 * 隐私基线：不含 email / 生日 / 性别 / 地域 / 任何健康记录或聚合指标。
 * bio 为用户自述自由文本：写入端限长 200 + 提示勿填敏感信息，展示端由前端转义防 XSS。
 * 用户找不到返回 404；不暴露"该用户是否存在"之外的任何信息。
 */
app.get('/api/profile/:user_id', async (c) => {
  const userId = c.req.param('user_id');
  const row = await c.env.DB.prepare(
    `SELECT u.nickname, u.display_name, u.bio,
            COALESCE(t.label, u.identity_code) AS identity_label,
            substr(u.created_at, 1, 7) AS joined_ym
     FROM users u
     LEFT JOIN identity_types t ON t.code = u.identity_code
     WHERE u.id = ? AND u.status = 'active'`,
  ).bind(userId).first<{
    nickname: string | null;
    display_name: string | null;
    bio: string | null;
    identity_label: string;
    joined_ym: string | null;
  }>();
  if (!row) return c.json({ error: 'not_found' }, 404);
  return c.json({
    display_name: row.display_name || row.nickname || '匿名成员',
    identity_label: row.identity_label,
    joined_ym: row.joined_ym,
    bio: row.bio ?? '',
  });
});

/* ------------------------------------------------------------------ */
/* 营养素字典                                                          */
/* ------------------------------------------------------------------ */

app.get('/api/nutrients', async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT id, code, name, unit, category, is_compare_default
     FROM nutrients ORDER BY sort_order`,
  ).all();
  return c.json({ items: results });
});

/* ------------------------------------------------------------------ */
/* 食品库                                                              */
/* ------------------------------------------------------------------ */

// 数据质量隔离：源数据有 44 条「营养素」行批量误导入 foods 表（全部落在「蔬菜和蔬菜制品」分类）。
// aliases 标记存在两种写法：连续的「营养素、补营养、补药」，以及被打断的
// 「营养素te、补营养、补药」/「…每日必须营养、补营养、补药」。
// 故用「同时含 补营养 与 补药 两词」判定（NOT(A AND B)），覆盖全部 44 条。
// 实测 999 条真实食品均不含该组合，无误杀（2026-12-16 三口径对账脚本判定）。
const NUTRIENT_MARK_A = '补营养';
const NUTRIENT_MARK_B = '补药';
const FOOD_ENTRY_FILTER = `(COALESCE(aliases,'') NOT LIKE '%${NUTRIENT_MARK_A}%' OR COALESCE(aliases,'') NOT LIKE '%${NUTRIENT_MARK_B}%')`;

// 注意：compare 必须注册在 :id 之前
app.get('/api/foods/compare', async (c) => {
  const ids = (c.req.query('ids') ?? '').split(',').filter(Boolean).slice(0, 6);
  if (ids.length < 2) return c.json({ error: 'need_at_least_two_ids' }, 400);

  const ph = ids.map(() => '?').join(',');
  const { results } = await c.env.DB.prepare(
    `SELECT f.id AS food_id, f.name AS food_name,
            n.id AS nutrient_id, n.code, n.name, n.unit,
            fn.amount_per_100g
     FROM foods f
     JOIN food_nutrients fn ON fn.food_id = f.id
     JOIN nutrients n ON n.id = fn.nutrient_id
     WHERE f.id IN (${ph})
       AND f.name IS NOT NULL AND f.name <> ''
       AND (COALESCE(f.aliases,'') NOT LIKE '%${NUTRIENT_MARK_A}%' OR COALESCE(f.aliases,'') NOT LIKE '%${NUTRIENT_MARK_B}%')
     ORDER BY n.sort_order`,
  )
    .bind(...ids)
    .all<any>();

  const map = new Map<number, any>();
  for (const r of results) {
    if (!map.has(r.nutrient_id)) {
      map.set(r.nutrient_id, {
        id: r.nutrient_id,
        code: r.code,
        name: r.name,
        unit: r.unit,
        values: {} as Record<string, number | null>,
      });
    }
    map.get(r.nutrient_id).values[r.food_id] = r.amount_per_100g;
  }

  return c.json({ food_ids: ids, nutrients: [...map.values()] });
});

/* 营养排序白名单：nutrient_id 经实测（energy=1 protein=2 fiber=11 sodium=12）。
   仅允许固定片段，禁止拼接任意用户输入。IS NULL 让无该项数据的食品排末尾。 */
const FOOD_SORTS: Record<string, string> = {
  protein_desc: `(SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 2) IS NULL, (SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 2) DESC`,
  sodium_asc: `(SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 12) IS NULL, (SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 12) ASC`,
  energy_desc: `(SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 1) IS NULL, (SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 1) DESC`,
  fiber_desc: `(SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 11) IS NULL, (SELECT amount_per_100g FROM food_nutrients WHERE food_id = foods.id AND nutrient_id = 11) DESC`,
};

app.get('/api/foods', async (c) => {
  const q = c.req.query('q') ?? '';
  const category = c.req.query('category') ?? '';
  const prop = c.req.query('prop') ?? '';
  const flavor = c.req.query('flavor') ?? '';
  const meridian = c.req.query('meridian') ?? '';
  const hasTcm = c.req.query('has_tcm') === '1';
  const sort = c.req.query('sort') ?? '';
  const page = Math.max(1, Number(c.req.query('page') ?? 1));
  const perPage = Math.min(100, Math.max(1, Number(c.req.query('per_page') ?? 20)));

  // 空名称（如 15002）不进列表：源数据存在 name='' 的记录；营养素数行不入食品列表
  const where = [`status = 'approved'`, `name IS NOT NULL`, `name <> ''`, FOOD_ENTRY_FILTER];
  const params: unknown[] = [];
  if (q) {
    // 别名搜索：搜「青小豆」能命中「绿豆，熟」的 aliases
    where.push('(name LIKE ? OR aliases LIKE ?)');
    params.push(`%${q}%`, `%${q}%`);
  }
  if (category) {
    where.push('category = ?');
    params.push(category);
  }
  if (prop) {
    where.push('tcm_prop = ?');
    params.push(prop);
  }
  if (flavor) {
    where.push('tcm_flavor LIKE ?');
    params.push(`%${flavor}%`);
  }
  if (meridian) {
    where.push('tcm_meridian LIKE ?');
    params.push(`%${meridian}%`);
  }
  if (hasTcm) where.push('tcm_parsed = 1');
  const orderBy = FOOD_SORTS[sort] ?? 'name';
  const clause = where.join(' AND ');

  const { results } = await c.env.DB.prepare(
    `SELECT id, name, category, brand, source, tcm_prop, tcm_flavor, tcm_meridian,
            (SELECT image_url FROM food_images
              WHERE food_images.food_id = foods.id AND is_primary = 1
              LIMIT 1) AS image_url
     FROM foods WHERE ${clause}
     ORDER BY ${orderBy} LIMIT ? OFFSET ?`,
  )
    .bind(...params, perPage, (page - 1) * perPage)
    .all();

  const total = await c.env.DB.prepare(
    `SELECT COUNT(*) AS n FROM foods WHERE ${clause}`,
  )
    .bind(...params)
    .first<{ n: number }>();

  return c.json({ items: results, page, per_page: perPage, total: total?.n ?? 0 });
});

/* 筛选面（facets）：各类目实际数量，前端 chip 数量从这里取，禁止硬编码。
   必须注册在 /api/foods/:id 之前，否则 :id 会吃掉 facets 路径。 */
app.get('/api/foods/facets', async (c) => {
  const PROPS = ['寒', '凉', '平', '温', '热'];
  const FLAVORS = ['酸', '苦', '甘', '辛', '咸', '涩', '淡'];
  const MERIDIANS = ['心', '肝', '脾', '肺', '肾', '胃', '胆', '大肠', '小肠', '膀胱', '三焦', '心包'];
  const base = `status = 'approved' AND name IS NOT NULL AND name <> '' AND ${FOOD_ENTRY_FILTER}`;

  const propRows = await c.env.DB.prepare(
    `SELECT tcm_prop AS v, COUNT(*) AS n FROM foods
     WHERE ${base} AND tcm_prop IS NOT NULL AND tcm_prop <> ''
     GROUP BY tcm_prop`,
  ).all<{ v: string; n: number }>();

  // 味/归经是多值逗号分隔：一次读出全部行，在 JS 里按固定列表计数。
  // 不用 UNION ALL —— D1/SQLite 对复合 SELECT 段数有上限，7/12 段实测 500 错误。
  const allRows = await c.env.DB.prepare(
    `SELECT tcm_flavor, tcm_meridian FROM foods WHERE ${base}`,
  ).all<{ tcm_flavor: string | null; tcm_meridian: string | null }>();

  const countBy = (values: (string | null)[], keys: string[]) => {
    const counts = new Map<string, number>();
    for (const k of keys) counts.set(k, 0);
    for (const v of values) {
      if (!v) continue;
      for (const k of keys) if (v.includes(k)) counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    return [...counts.entries()]
      .filter(([, n]) => n > 0)
      .map(([v, n]) => ({ v, n }));
  };
  const flavorRows = countBy((allRows.results || []).map((r) => r.tcm_flavor), FLAVORS);
  const meridianRows = countBy((allRows.results || []).map((r) => r.tcm_meridian), MERIDIANS);

  const catRows = await c.env.DB.prepare(
    `SELECT category AS v, COUNT(*) AS n FROM foods
     WHERE ${base} AND category IS NOT NULL AND category <> ''
     GROUP BY category ORDER BY n DESC`,
  ).all<{ v: string; n: number }>();

  const tcmTotal = await c.env.DB.prepare(
    `SELECT COUNT(*) AS n FROM foods WHERE ${base} AND tcm_parsed = 1`,
  ).first<{ n: number }>();
  const total = await c.env.DB.prepare(
    `SELECT COUNT(*) AS n FROM foods WHERE ${base}`,
  ).first<{ n: number }>();

  return c.json({
    prop: (propRows.results || []).filter((r) => r.n > 0),
    flavor: flavorRows,
    meridian: meridianRows,
    category: catRows.results || [],
    tcm_total: tcmTotal?.n ?? 0,
    total: total?.n ?? 0,
  });
});

app.get('/api/foods/:id', async (c) => {
  const id = c.req.param('id');
  const food = await c.env.DB.prepare(`SELECT * FROM foods WHERE id = ?`)
    .bind(id)
    .first();
  if (!food) return c.json({ error: 'not_found' }, 404);
  // 空名行（如 15002）既非食品也非营养素行：深链命中时同样拒绝，避免展示 name='' 的伪食品详情
  if (!(food as any).name || !String((food as any).name).trim()) {
    return c.json({ error: 'empty_name_entry' }, 404);
  }
  // 营养素数行不作为食品详情展示：旧分享链接命中时返回明确错误，避免全 0 营养表与模板长文
  const aliasesText = String((food as any).aliases ?? '');
  if (aliasesText.includes(NUTRIENT_MARK_A) && aliasesText.includes(NUTRIENT_MARK_B)) {
    return c.json({ error: 'not_food_entry' }, 404);
  }

  const { results: nutrients } = await c.env.DB.prepare(
    `SELECT n.id, n.code, n.name, n.unit, n.category, fn.amount_per_100g
     FROM food_nutrients fn
     JOIN nutrients n ON n.id = fn.nutrient_id
     WHERE fn.food_id = ? ORDER BY n.sort_order`,
  )
    .bind(id)
    .all();

  const { results: images } = await c.env.DB.prepare(
    `SELECT id, image_url, sort_order, is_primary
     FROM food_images WHERE food_id = ? ORDER BY sort_order`,
  )
    .bind(id)
    .all();

  // 典籍引文（书名+引文均带链接，来自 classics_meta 关联）
  let citations: any[] = [];
  try {
    const { results: cites } = await c.env.DB.prepare(
      `SELECT fc.book_title, fc.book_url, fc.link_type, fc.quote, fc.prop, fc.flavor,
              cm.kind AS book_kind
       FROM food_citations fc
       LEFT JOIN classics_meta cm ON cm.book_title = fc.book_title
       WHERE fc.food_id = ? ORDER BY fc.book_title, fc.id`,
    ).bind(id).all();
    citations = (cites as any[]).map((x) => ({ ...x }));
  } catch {}

  // 互动计数（公开可见）
  const reactions = { like: 0, dislike: 0, favorite: 0 };
  try {
    const { results: rc } = await c.env.DB.prepare(
      `SELECT kind, COUNT(*) AS n FROM food_reactions WHERE food_id = ? GROUP BY kind`,
    ).bind(id).all();
    for (const r of (rc as any[])) if (r.kind in reactions) reactions[r.kind as keyof typeof reactions] = r.n;
  } catch {}

  // 我的状态（登录态才查）
  const mine = { like: false, dislike: false, favorite: false };
  const me = c.get('user') as User | undefined;
  if (me) {
    try {
      const { results: my } = await c.env.DB.prepare(
        `SELECT kind FROM food_reactions WHERE food_id = ? AND user_id = ?`,
      ).bind(id, me.sub).all();
      for (const m of (my as any[])) if (m.kind in mine) mine[m.kind as keyof typeof mine] = true;
    } catch {}
  }

  return c.json({ ...food, nutrients, images, citations, reactions, mine });
});

/** 赞/踩/收藏：互斥切换 + 幂等取消（需登录） */
app.post('/api/foods/:id/react', async (c) => {
  const user = c.get('user') as User;
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  const id = c.req.param('id');
  const body = await c.req.json<any>().catch(() => ({}));
  const kind = body?.kind;
  if (kind !== 'like' && kind !== 'dislike' && kind !== 'favorite')
    return c.json({ error: 'invalid_kind' }, 400);
  const db = c.env.DB;
  // 已存在同 kind -> 删除(取消)
  const exist = await db.prepare(
    `SELECT id FROM food_reactions WHERE food_id=? AND user_id=? AND kind=?`,
  ).bind(id, user.sub, kind).first<{ id: string }>();
  if (exist) {
    await db.prepare('DELETE FROM food_reactions WHERE id=?').bind(exist.id).run();
  } else {
    // like/dislike 互斥
    if (kind === 'like' || kind === 'dislike') {
      const other = kind === 'like' ? 'dislike' : 'like';
      await db.prepare('DELETE FROM food_reactions WHERE food_id=? AND user_id=? AND kind=?')
        .bind(id, user.sub, other).run();
    }
    const rid = crypto.randomUUID();
    await db.prepare(
      `INSERT OR IGNORE INTO food_reactions(id,food_id,user_id,kind) VALUES(?,?,?,?)`,
    ).bind(rid, id, user.sub, kind).run();
  }
  // 返回最新计数与我的状态
  const reactions = { like: 0, dislike: 0, favorite: 0 };
  const { results: rc } = await db.prepare(
    `SELECT kind, COUNT(*) AS n FROM food_reactions WHERE food_id=? GROUP BY kind`,
  ).bind(id).all();
  for (const r of (rc as any[])) if (r.kind in reactions) reactions[r.kind as keyof typeof reactions] = r.n;
  const mine = { like: false, dislike: false, favorite: false };
  const { results: my } = await db.prepare(
    `SELECT kind FROM food_reactions WHERE food_id=? AND user_id=?`,
  ).bind(id, user.sub).all();
  for (const m of (my as any[])) if (m.kind in mine) mine[m.kind as keyof typeof mine] = true;
  return c.json({ reactions, mine });
});

/** 网友提交新食品 → 进待审队列 */
app.post('/api/foods', requireSubscription, async (c) => {
  const user = c.get('user');
  const body = await c.req.json<any>();
  if (!body?.name) return c.json({ error: 'name_required' }, 400);

  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO foods
       (id, name, name_en, category, brand, edible_portion, source, status, created_by)
     VALUES (?, ?, ?, ?, ?, ?, 'user', 'pending', ?)`,
  )
    .bind(
      id,
      body.name,
      body.name_en ?? null,
      body.category ?? null,
      body.brand ?? null,
      body.edible_portion ?? null,
      user.sub,
    )
    .run();

  return c.json({ id, status: 'pending' }, 201);
});

/* ------------------------------------------------------------------ */
/* 饮食记录                                                            */
/* ------------------------------------------------------------------ */

app.get('/api/logs', async (c) => {
  const user = c.get('user');
  const date = c.req.query('date') ?? new Date().toISOString().slice(0, 10);

  const { results } = await c.env.DB.prepare(
    `SELECT dl.id, dl.meal, dl.amount_g, dl.note, dl.created_at,
            dl.food_id, f.name AS food_name,
            dl.recipe_id, r.title AS recipe_title
     FROM diet_logs dl
     LEFT JOIN foods f ON f.id = dl.food_id
     LEFT JOIN recipes r ON r.id = dl.recipe_id
     WHERE dl.user_id = ? AND dl.log_date = ?
     ORDER BY dl.created_at`,
  )
    .bind(user.sub, date)
    .all();

  return c.json({ date, items: results });
});

app.post('/api/logs', requireSubscription, async (c) => {
  const user = c.get('user');
  const body = await c.req.json<any>();
  const { log_date, meal, food_id, recipe_id, amount_g, note } = body ?? {};

  if (!log_date || !meal || !amount_g) {
    return c.json({ error: 'log_date_meal_amount_required' }, 400);
  }
  if (!['breakfast', 'lunch', 'dinner', 'snack'].includes(meal)) {
    return c.json({ error: 'invalid_meal' }, 400);
  }
  if ((food_id ? 1 : 0) + (recipe_id ? 1 : 0) !== 1) {
    return c.json({ error: 'exactly_one_of_food_or_recipe' }, 400);
  }

  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO diet_logs
       (id, user_id, log_date, meal, food_id, recipe_id, amount_g, note)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(id, user.sub, log_date, meal, food_id ?? null, recipe_id ?? null, amount_g, note ?? null)
    .run();

  return c.json({ id }, 201);
});

app.patch('/api/logs/:id', async (c) => {
  const user = c.get('user');
  const id = c.req.param('id');
  const { amount_g, note } = await c.req.json<any>();

  const res = await c.env.DB.prepare(
    `UPDATE diet_logs SET amount_g = COALESCE(?, amount_g), note = COALESCE(?, note)
     WHERE id = ? AND user_id = ?`,
  )
    .bind(amount_g ?? null, note ?? null, id, user.sub)
    .run();

  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

app.delete('/api/logs/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM diet_logs WHERE id = ? AND user_id = ?`,
  )
    .bind(c.req.param('id'), user.sub)
    .run();

  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

/** 当日营养素合计（按餐次分组，食谱按 servings 折算） */
app.get('/api/logs/summary', async (c) => {
  const user = c.get('user');
  const date = c.req.query('date') ?? new Date().toISOString().slice(0, 10);

  const { results } = await c.env.DB.prepare(
    `WITH items AS (
       SELECT dl.meal, dl.food_id, dl.amount_g
       FROM diet_logs dl
       WHERE dl.user_id = ?1 AND dl.log_date = ?2 AND dl.food_id IS NOT NULL

       UNION ALL

       SELECT dl.meal, ri.food_id,
              ri.amount_g * dl.amount_g / NULLIF(r.servings, 0)
       FROM diet_logs dl
       JOIN recipes r ON r.id = dl.recipe_id
       JOIN recipe_items ri ON ri.recipe_id = r.id
       WHERE dl.user_id = ?1 AND dl.log_date = ?2 AND dl.recipe_id IS NOT NULL
     )
     SELECT i.meal,
            n.id AS nutrient_id, n.code, n.name, n.unit,
            SUM(fn.amount_per_100g * i.amount_g / 100.0) AS total
     FROM items i
     JOIN food_nutrients fn ON fn.food_id = i.food_id
     JOIN nutrients n ON n.id = fn.nutrient_id
     WHERE fn.amount_per_100g IS NOT NULL
     GROUP BY i.meal, n.id
     ORDER BY i.meal, n.sort_order`,
  )
    .bind(user.sub, date)
    .all();

  return c.json({ date, items: results });
});

/* ------------------------------------------------------------------ */
/* 食谱                                                                */
/* ------------------------------------------------------------------ */

app.get('/api/recipes', async (c) => {
  const q = c.req.query('q') ?? '';
  const page = Math.max(1, Number(c.req.query('page') ?? 1));
  const perPage = Math.min(100, Math.max(1, Number(c.req.query('per_page') ?? 20)));

  const where = [`status = 'approved'`];
  const params: unknown[] = [];
  if (q) {
    where.push('title LIKE ?');
    params.push(`%${q}%`);
  }
  const clause = where.join(' AND ');

  const { results } = await c.env.DB.prepare(
    `SELECT id, title, description, servings, created_at
     FROM recipes WHERE ${clause}
     ORDER BY created_at DESC LIMIT ? OFFSET ?`,
  )
    .bind(...params, perPage, (page - 1) * perPage)
    .all();

  return c.json({ items: results, page, per_page: perPage });
});

app.get('/api/recipes/:id', async (c) => {
  const id = c.req.param('id');
  const recipe = await c.env.DB.prepare(`SELECT * FROM recipes WHERE id = ?`)
    .bind(id)
    .first();
  if (!recipe) return c.json({ error: 'not_found' }, 404);

  const { results: items } = await c.env.DB.prepare(
    `SELECT ri.id, ri.food_id, f.name AS food_name, ri.amount_g, ri.sort_order
     FROM recipe_items ri
     JOIN foods f ON f.id = ri.food_id
     WHERE ri.recipe_id = ? ORDER BY ri.sort_order`,
  )
    .bind(id)
    .all();

  const { results: totals } = await c.env.DB.prepare(
    `SELECT n.id AS nutrient_id, n.code, n.name, n.unit,
            SUM(fn.amount_per_100g * ri.amount_g / 100.0) AS total
     FROM recipe_items ri
     JOIN food_nutrients fn ON fn.food_id = ri.food_id
     JOIN nutrients n ON n.id = fn.nutrient_id
     WHERE ri.recipe_id = ? AND fn.amount_per_100g IS NOT NULL
     GROUP BY n.id ORDER BY n.sort_order`,
  )
    .bind(id)
    .all();

  return c.json({ ...recipe, items, totals });
});

app.post('/api/recipes', requireSubscription, async (c) => {
  const user = c.get('user');
  const body = await c.req.json<any>();
  if (!body?.title || !Array.isArray(body.items) || body.items.length === 0) {
    return c.json({ error: 'title_and_items_required' }, 400);
  }

  const id = crypto.randomUUID();
  const stmts = [
    c.env.DB.prepare(
      `INSERT INTO recipes (id, title, author_id, description, servings, status)
       VALUES (?, ?, ?, ?, ?, 'pending')`,
    ).bind(id, body.title, user.sub, body.description ?? null, body.servings ?? 1),
    ...body.items.map((it: any, i: number) =>
      c.env.DB.prepare(
        `INSERT INTO recipe_items (id, recipe_id, food_id, amount_g, sort_order)
         VALUES (?, ?, ?, ?, ?)`,
      ).bind(crypto.randomUUID(), id, it.food_id, it.amount_g, i),
    ),
  ];
  await c.env.DB.batch(stmts);

  return c.json({ id, status: 'pending' }, 201);
});

/* ------------------------------------------------------------------ */
/* 套餐 / 支付（渠道未开通时返回 503，接口已就位）                        */
/* ------------------------------------------------------------------ */

app.get('/api/plans', async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT code, name, price_cents, currency, duration_days
     FROM plans WHERE is_active = 1 ORDER BY sort_order`,
  ).all();
  return c.json({ items: results });
});

/* ------------------------------------------------------------------ */
/* 专利技术：体质测评计分（服务端计算，不信任前端传分）                    */
/* ------------------------------------------------------------------ */

/** 体质维度元数据：题号 + 逆向计分题。
 *  依据 ZYYXH/T157-2009，66 条目；仅平和质 6 题逆向。
 *  转化分 = [(原始分 − 条目数) / (条目数 × 4)] × 100 */
const TIZHI_DIMS = [
  { code: 'tizhi_pinghe', name: '平和质', type: 'normal',
    ids: ['A1','A2','A3','A4','A5','A6','A7','A8'], reverse: ['A2','A3','A4','A5','A7','A8'] },
  { code: 'tizhi_qixu', name: '气虚质', type: 'deviant',
    ids: ['B1','B2','B3','B4','B5','B6','B7','B8'], reverse: [] },
  { code: 'tizhi_yangxu', name: '阳虚质', type: 'deviant',
    ids: ['C1','C2','C3','C4','C5','C6','C7'], reverse: [] },
  { code: 'tizhi_yinxu', name: '阴虚质', type: 'deviant',
    ids: ['D1','D2','D3','D4','D5','D6','D7','D8'], reverse: [] },
  { code: 'tizhi_tanshi', name: '痰湿质', type: 'deviant',
    ids: ['E1','E2','E3','E4','E5','E6','E7','E8'], reverse: [] },
  { code: 'tizhi_shire', name: '湿热质', type: 'deviant',
    ids: ['F1','F2','F3','F4','F5','F6'], reverse: [] },
  { code: 'tizhi_xueyu', name: '血瘀质', type: 'deviant',
    ids: ['G1','G2','G3','G4','G5','G6','G7'], reverse: [] },
  { code: 'tizhi_qiyu', name: '气郁质', type: 'deviant',
    ids: ['H1','H2','H3','H4','H5','H6','H7'], reverse: [] },
  { code: 'tizhi_tebing', name: '特禀质', type: 'deviant',
    ids: ['I1','I2','I3','I4','I5','I6','I7'], reverse: [] },
];

/** 计算 9 维转化分（0-100）。answers: { 题号: 1..5 } */
function scorePhysique(answers: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const dim of TIZHI_DIMS) {
    let raw = 0;
    for (const id of dim.ids) {
      const v = answers[id];
      if (typeof v !== 'number' || v < 1 || v > 5) {
        throw new Error(`invalid_answer:${id}`);
      }
      raw += dim.reverse.includes(id) ? 6 - v : v;
    }
    const n = dim.ids.length;
    out[dim.code] = Math.round(((raw - n) / (n * 4)) * 10000) / 100;
  }
  return out;
}

/** 依据转化分判定体质（标准判定表） */
function judgePhysique(scores: Record<string, number>) {
  const ph = scores['tizhi_pinghe'];
  const deviants = TIZHI_DIMS.filter((d) => d.type === 'deviant');
  const others = deviants.map((d) => scores[d.code]);
  if (ph >= 60 && others.every((v) => v < 30)) {
    return { primary: 'tizhi_pinghe', label: '平和质', verdict: '是', detail: '平和质（是）' };
  }
  if (ph >= 60 && others.every((v) => v < 40)) {
    return { primary: 'tizhi_pinghe', label: '平和质', verdict: '基本是', detail: '基本是平和质' };
  }
  // 偏颇质：取转化分最高者，按 40 / 30 阈值判定
  let top = deviants[0];
  for (const d of deviants) if (scores[d.code] > scores[top.code]) top = d;
  const v = scores[top.code];
  const verdict = v >= 40 ? '是' : v >= 30 ? '倾向是' : '否';
  return { primary: top.code, label: top.name, verdict, detail: `${top.name}（${verdict}）` };
}

/** 提交体质测评：计分 → 9 维写入 user_metrics → 返回转化分与判定 */
app.post('/api/physique', async (c) => {
  const u = c.get('user');
  const body = await c.req.json<{ answers?: Record<string, number> }>();
  if (!body?.answers) return c.json({ error: 'missing_answers' }, 400);
  let scores: Record<string, number>;
  try {
    scores = scorePhysique(body.answers);
  } catch (e: any) {
    return c.json({ error: 'invalid_answers', message: String(e?.message || e) }, 400);
  }
  const measuredAt = new Date().toISOString();
  const stmt = c.env.DB.prepare(
    `INSERT INTO user_metrics (id, user_id, metric_code, value, measured_at)
     VALUES (?, ?, ?, ?, ?)`,
  );
  const batch = TIZHI_DIMS.map((d) =>
    stmt.bind(crypto.randomUUID(), u.sub, d.code, scores[d.code], measuredAt),
  );
  await c.env.DB.batch(batch);
  const judged = judgePhysique(scores);
  return c.json({
    measured_at: measuredAt,
    scores,
    dimensions: TIZHI_DIMS.map((d) => ({ code: d.code, name: d.name, score: scores[d.code] })),
    ...judged,
    disclaimer: '本测评依据《中医体质分类与判定》标准，仅供自我观察参考，不构成医疗诊断。',
  });
});

/** 专利技术 S1–S8：返回推荐方案 + 全部得分 + 输入快照（可复现、可审计） */
app.post('/api/recommend', requireSubscription, async (c) => {
  const u = c.get('user');

  const N1 = 6;
  const { results: rows } = await c.env.DB.prepare(
    `SELECT metric_code, value, measured_at
     FROM user_metrics
     WHERE user_id = ?
     ORDER BY measured_at DESC
     LIMIT ?`,
  )
    .bind(u.sub, N1 * 9)
    .all<{ metric_code: string; value: number; measured_at: string }>();

  if (!rows || rows.length === 0) {
    return c.json({ error: 'no_profile', hint: '请先完成体质测评' }, 400);
  }

  const CODES = TIZHI_DIMS.map((d) => d.code);
  const byTime = new Map<string, Map<string, number>>();
  for (const r of rows) {
    if (!byTime.has(r.measured_at)) byTime.set(r.measured_at, new Map());
    byTime.get(r.measured_at)!.set(r.metric_code, r.value);
  }
  const V: number[][] = [];
  for (const [, m] of [...byTime.entries()].sort().reverse()) {
    V.push(CODES.map((code) => m.get(code) ?? 0));
  }

  // 环境校正：裁定 B —— 无专家给定的调节系数，J 保持恒等（全 0），不编造。
  const M = [60, 20];
  const L = [60, 20];
  const J = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0],
  ];

  const { results: pm } = await c.env.DB.prepare(
    `SELECT p.id, p.code, p.title, m.metric_code, m.value
     FROM health_plans p
     JOIN health_plan_metrics m ON m.plan_id = p.id
     WHERE p.status = 'active'`,
  ).all<{ id: string; code: string; title: string; metric_code: string; value: number }>();

  const planMap = new Map<string, { id: string; code: string; title: string; vals: Map<string, number> }>();
  for (const r of pm || []) {
    if (!planMap.has(r.id)) planMap.set(r.id, { id: r.id, code: r.code, title: r.title, vals: new Map() });
    planMap.get(r.id)!.vals.set(r.metric_code, r.value);
  }
  const plans = [...planMap.values()];
  const P = plans.map((p) => CODES.map((code) => p.vals.get(code) ?? 0));

  const result = recommend(V, L, M, J, P);
  const chosen = plans[result.index];

  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO recommendations (id, user_id, plan_id, score, scores_json, input_json)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id, u.sub, chosen.id, result.scores[result.index],
      JSON.stringify(result.scores),
      JSON.stringify({ V, L, M, J, B: result.B, C: result.C, C1: result.C1 }),
    )
    .run();

  return c.json({
    recommendation_id: id,
    plan: { code: chosen.code, title: chosen.title },
    score: result.scores[result.index],
    all_scores: plans.map((p, i) => ({ code: p.code, title: p.title, score: result.scores[i] })),
    disclaimer: '本推荐基于中医体质分类与饮食性味，仅供自我观察参考，不构成医疗建议。',
  });
});

/** 按方案的结构化性味/口味规则筛选食物（只做饮食，不涉及方剂/药量） */
app.get('/api/recommend/foods', async (c) => {
  const code = c.req.query('plan') || '';
  const limit = Math.min(Math.max(parseInt(c.req.query('limit') || '20', 10) || 20, 1), 60);
  const RULES: Record<string, { prop: string[]; flavor: string[] }> = {
    pinghe: { prop: ['平'], flavor: ['甘'] },
    qixu: { prop: ['温', '平'], flavor: ['甘'] },
    yangxu: { prop: ['温', '热'], flavor: ['甘', '辛'] },
    yinxu: { prop: ['凉', '平'], flavor: ['甘', '酸'] },
    tanshi: { prop: ['平'], flavor: ['甘'] },
    shire: { prop: ['凉', '寒'], flavor: ['苦', '甘'] },
    xueyu: { prop: ['温', '平'], flavor: ['辛', '甘'] },
    qiyu: { prop: ['平'], flavor: ['辛', '甘'] },
    tebing: { prop: ['平'], flavor: ['甘'] },
  };
  const rule = RULES[code];
  if (!rule) return c.json({ error: 'invalid_plan', hint: '有效值见 /api/plans' }, 400);
  const propMarks = rule.prop.map(() => '?').join(',');
  const flavLike = rule.flavor.map(() => 'tcm_flavor LIKE ?').join(' OR ');
  const sql = `SELECT f.id, f.name, f.category, f.tcm_prop, f.tcm_flavor, f.tcm_meridian,
                 (SELECT image_url FROM food_images
                  WHERE food_images.food_id = f.id AND is_primary = 1 LIMIT 1) AS image_url
               FROM foods f
               WHERE f.tcm_parsed = 1 AND f.tcm_prop IN (${propMarks}) AND (${flavLike})
               ORDER BY (f.tcm_meridian IS NOT NULL) DESC, f.name
               LIMIT ?`;
  const binds: any[] = [...rule.prop, ...rule.flavor.map((f) => `%${f}%`), limit];
  const { results } = await c.env.DB.prepare(sql).bind(...binds).all();
  return c.json({ plan: code, items: results, count: (results || []).length,
    disclaimer: '食材建议仅供自我观察参考，不构成医疗建议或处方。' });
});

app.post('/api/pay/create', requireSubscription, async (c) => {
  const body = await c.req.json<any>();
  if (!['alipay', 'wechat', 'stripe', 'paypal'].includes(body?.provider)) {
    return c.json({ error: 'invalid_provider' }, 400);
  }
  // TODO: 接入渠道后在此创建订单并返回支付链接/二维码
  return c.json({ error: 'payment_not_configured', provider: body.provider }, 503);
});

app.post('/api/pay/callback/:provider', async (c) => {
  // 安全约束：本端点已加入匿名白名单，因此开启渠道前必须同时满足——
  //   1. 验签：按渠道密钥校验签名，失败一律 401，且不得落库
  //   2. 幂等：同一 (provider, provider_txn_id) 重复通知只生效一次
  //   3. 验签通过后才允许更新 payments / subscriptions.expires_at
  // 当前渠道未开通，直接 503，不产生任何状态变更。
  return c.json({ error: 'payment_not_configured' }, 503);
});

/* ------------------------------------------------------------------ */
/* AI：客服 / 老师                                                     */
/* ------------------------------------------------------------------ */

app.post('/api/ai/chat', requireSubscription, async (c) => {
  const { messages, mode } = await c.req.json<any>();
  if (!Array.isArray(messages) || messages.length === 0) {
    return c.json({ error: 'messages_required' }, 400);
  }

  const system =
    mode === 'teacher'
      ? '你是营养学老师。用通俗易懂的中文讲解营养知识，结合具体食物举例，必要时给出每日推荐摄入量。回答控制在 300 字以内。'
      : '你是营养食品库的客服。用简洁友好的中文回答用户关于食品营养、饮食记录、会员订阅的问题。不确定的信息不要编造。回答控制在 200 字以内。';

  const resp: any = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', {
    messages: [{ role: 'system', content: system }, ...messages.slice(-10)],
  });

  return c.json({ reply: resp.response });
});

/* ------------------------------------------------------------------ */
/* 静态资源（PWA）                                                     */
/* ------------------------------------------------------------------ */


/* ===== HEALTH FEATURES APIs v1 (2026-12-12) ===== */
/* 体征 / 起居有常 / BMI / 五行体质 —— 用户域，JWT 鉴权 + user_id 隔离 */

/** 今日日期（UTC+8） */
function todayCN(): string {
  return new Date(Date.now() + 8 * 3600_000).toISOString().slice(0, 10);
}

/* ---- 1. 体征记录 ---- */
/* ---- 体征数值字段白名单（57项，对齐旧站 customer_body_data） ---- */
const VITAL_NUM_FIELDS: string[] = ['tiwen','shousuoya','shuzhangya','xuetang','zongdanguchun','ganyousanzhi','xinlv','huxi','feihuoliang','niaodanbai','xuehongdanbai','niaosuan','shuimian','shenshui','qianshui','qingxing','bushu','gongli','kaluli','alt','ast','sl','alp','ggt','che','urea','crea','bunc','ca','co2','k','na','cl','alb','crp','wbc','neut','lympy','mono','eo','baso','neut2','lympy2','mono2','eo2','baso2','rbc','hgb','hct','mcv','mch','mchc','rowsd','rowcy','plt','pdw','mpv'];
const VITAL_SORTABLE = new Set(['record_date','record_time','created_at', ...VITAL_NUM_FIELDS]);

app.get('/api/vitals', async (c) => {
  const user = c.get('user');
  const date  = c.req.query('date');
  const start = c.req.query('start');
  const end   = c.req.query('end');
  const q     = (c.req.query('q') ?? '').trim();
  const sort  = c.req.query('sort') ?? 'record_date';
  const order = (c.req.query('order') ?? 'desc').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
  const limit  = safeLimit(c.req.query('limit'), 100, 500);
  const offset = safeOffset(c.req.query('offset'));
  const sortCol = VITAL_SORTABLE.has(sort) ? sort : 'record_date';
  let where = 'user_id = ?';
  const binds: any[] = [user.sub];
  if (date)  { where += ' AND record_date = ?'; binds.push(date); }
  if (start) { where += ' AND record_date >= ?'; binds.push(start); }
  if (end)   { where += ' AND record_date <= ?'; binds.push(end); }
  if (q)     { where += ' AND (note LIKE ? OR record_date LIKE ?)'; const kw = '%' + q + '%'; binds.push(kw, kw); }
  const orderSql = ` ORDER BY ${sortCol} ${order}, created_at DESC LIMIT ? OFFSET ?`;
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM vital_records WHERE ${where}${orderSql}`
  ).bind(...binds, limit, offset).all();
  const cnt = await c.env.DB.prepare(
    `SELECT COUNT(*) AS n FROM vital_records WHERE ${where}`
  ).bind(...binds).first<{ n: number }>();
  return c.json({ items: results, total: cnt?.n ?? results.length, limit, offset });
});

app.post('/api/vitals', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  const date = b.record_date ?? todayCN();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return c.json({ error: 'invalid_date' }, 400);
  const NUM_FIELDS = VITAL_NUM_FIELDS;
  const vals: any[] = [];
  const cols: string[] = [];
  for (const f of NUM_FIELDS) {
    if (b[f] !== undefined && b[f] !== '') {
      const n = Number(b[f]);
      if (!Number.isFinite(n)) return c.json({ error: 'invalid_number:' + f }, 400);
      cols.push(f); vals.push(n);
    }
  }
  const id = crypto.randomUUID();
  const created = new Date().toISOString();
  const allCols = ['id','user_id','record_date','record_time', ...cols, 'note','created_at'];
  const allVals = [id, user.sub, date, b.record_time ?? null, ...vals, b.note ?? null, created];
  const ph = allCols.map(() => '?').join(',');
  await c.env.DB.prepare(
    `INSERT INTO vital_records (${allCols.join(',')}) VALUES (${ph})`
  ).bind(...allVals).run();
  return c.json({ id }, 201);
});

app.delete('/api/vitals/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM vital_records WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

/* ---- 2. 起居有常记录 ---- */
app.get('/api/living', async (c) => {
  const user = c.get('user');
  const date = c.req.query('date');
  const limit = safeLimit(c.req.query('limit'), 100, 500);
  let sql = `SELECT * FROM living_records WHERE user_id = ?`;
  const binds: any[] = [user.sub];
  if (date) { sql += ` AND record_date = ?`; binds.push(date); }
  sql += ` ORDER BY record_date DESC, created_at DESC LIMIT ?`;
  binds.push(limit);
  const { results } = await c.env.DB.prepare(sql).bind(...binds).all();
  return c.json({ items: results });
});

app.post('/api/living', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  const date = b.record_date ?? todayCN();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return c.json({ error: 'invalid_date' }, 400);
  const id = crypto.randomUUID();
  const created = new Date().toISOString();
  // data 存所有结构化选项（JSON 字符串），字段名由前端定义
  const dataStr = b.data ? JSON.stringify(b.data) : null;
  await c.env.DB.prepare(
    `INSERT INTO living_records
       (id, user_id, record_date, qichuang, shuimian_shichang, data, note, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, user.sub, date, b.qichuang ?? null, b.shuimian_shichang ?? null,
         dataStr, b.note ?? null, created).run();
  return c.json({ id }, 201);
});

app.delete('/api/living/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM living_records WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

/* ---- 3. BMI 查询 ---- */
/** 中国成人 BMI 分类：偏瘦<18.5 正常18.5-23.9 超重24-27.9 肥胖>=28 */
function bmiCategory(bmi: number): string {
  if (bmi < 18.5) return '偏瘦';
  if (bmi < 24) return '正常';
  if (bmi < 28) return '超重';
  return '肥胖';
}

app.get('/api/bmi', async (c) => {
  const user = c.get('user');
  const limit = safeLimit(c.req.query('limit'), 100, 500);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM bmi_records WHERE user_id = ? ORDER BY record_date DESC, created_at DESC LIMIT ?`
  ).bind(user.sub, limit).all();
  return c.json({ items: results });
});

/** 纯计算（无需入库，供前端即时查询） */
app.get('/api/bmi/calc', async (c) => {
  const h = Number(c.req.query('height'));
  const w = Number(c.req.query('weight'));
  if (!(h > 0 && w > 0 && h < 300 && w < 500)) {
    return c.json({ error: 'invalid_height_weight' }, 400);
  }
  const bmi = w / Math.pow(h / 100, 2);
  return c.json({ bmi: Math.round(bmi * 100) / 100, category: bmiCategory(bmi) });
});

app.post('/api/bmi', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  const h = Number(b.height_cm), w = Number(b.weight_kg);
  if (!(h > 0 && w > 0 && h < 300 && w < 500)) {
    return c.json({ error: 'invalid_height_weight' }, 400);
  }
  const date = b.record_date ?? todayCN();
  const bmi = Math.round((w / Math.pow(h / 100, 2)) * 100) / 100;
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO bmi_records
       (id, user_id, record_date, height_cm, weight_kg, bmi, category, note, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, user.sub, date, h, w, bmi, bmiCategory(bmi), b.note ?? null, new Date().toISOString()).run();
  return c.json({ id, bmi, category: bmiCategory(bmi) }, 201);
});

app.delete('/api/bmi/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM bmi_records WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

/* ---- 4. 五行体质记录 ---- */
app.get('/api/five-elements', async (c) => {
  const user = c.get('user');
  const limit = safeLimit(c.req.query('limit'), 100, 500);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM five_elements_records WHERE user_id = ? ORDER BY record_date DESC, created_at DESC LIMIT ?`
  ).bind(user.sub, limit).all();
  return c.json({ items: results });
});

app.post('/api/five-elements', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  const keys = ['jin','mu','shui','huo','tu'];
  const vals = keys.map((k) => {
    const n = Number(b[k] ?? 0);
    if (!Number.isFinite(n) || n < 0 || n > 100) return -1;
    return n;
  });
  if (vals.some((v) => v < 0)) return c.json({ error: 'invalid_percent' }, 400);
  const date = b.record_date ?? todayCN();
  const resultText = keys.map((k, i) => (
    ({ jin: '金', mu: '木', shui: '水', huo: '火', tu: '土' } as any)[k] + '型:' + vals[i] + '%'
  )).join(' ');
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO five_elements_records
       (id, user_id, record_date, jin, mu, shui, huo, tu, result_text, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, user.sub, date, ...vals, b.result_text ?? resultText, new Date().toISOString()).run();
  return c.json({ id, result_text: b.result_text ?? resultText }, 201);
});

app.delete('/api/five-elements/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM five_elements_records WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});
/* ===== END HEALTH FEATURES APIs v1 ===== */

/* ===== HEALTH APIs v2 (2026-12-12) ===== */
/* 五型体质问答 / 女性周期记录 / 望诊问答记录 */

/* ---- 1. 五型体质问答 ---- */
app.get('/api/five-type-quiz', async (c) => {
  const user = c.get('user');
  const limit = safeLimit(c.req.query('limit'), 50, 500);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM five_type_quiz WHERE user_id = ? ORDER BY record_date DESC, created_at DESC LIMIT ?`
  ).bind(user.sub, limit).all();
  return c.json({ items: results });
});

app.post('/api/five-type-quiz', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  if (!b.answers || typeof b.answers !== 'object') return c.json({ error: 'answers_required' }, 400);
  const answers = JSON.stringify(b.answers);
  // 统计 A-E 各选项数量（对应五行，A=金 B=木 C=水 D=火 E=土）
  const counts: Record<string, number> = { A:0, B:0, C:0, D:0, E:0 };
  for (const v of Object.values(b.answers)) {
    const k = String(v).toUpperCase();
    if (k in counts) counts[k]++;
  }
  const wxNames: Record<string,string> = { A:'金', B:'木', C:'水', D:'火', E:'土' };
  const resultText = Object.entries(counts)
    .map(([k, n]) => `${wxNames[k]}型 ${n} 题`).join(' · ');
  const date = b.record_date ?? todayCN();
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO five_type_quiz (id,user_id,record_date,answers,result_text,created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(id, user.sub, date, answers, b.result_text ?? resultText, new Date().toISOString()).run();
  return c.json({ id, result_text: b.result_text ?? resultText }, 201);
});

app.delete('/api/five-type-quiz/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM five_type_quiz WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

/* ---- 2. 女性周期记录 ---- */
app.get('/api/menstrual', async (c) => {
  const user = c.get('user');
  const limit = safeLimit(c.req.query('limit'), 50, 500);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM menstrual_records WHERE user_id = ? ORDER BY start_date DESC, created_at DESC LIMIT ?`
  ).bind(user.sub, limit).all();
  return c.json({ items: results });
});

app.post('/api/menstrual', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  const start = b.start_date;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(start ?? '')) return c.json({ error: 'invalid_start_date' }, 400);
  const ENUM: Record<string,string[]> = {
    flow: ['超多','稍多','正常','稍少'],
    color: ['超深','深色','正常','浅色'],
    texture: ['超浓','稍浓','正常','稍稀'],
    pain: ['剧痛','非常痛','很疼','稍疼'],
  };
  for (const [k, allowed] of Object.entries(ENUM)) {
    if (b[k] && !allowed.includes(b[k])) return c.json({ error: 'invalid_' + k }, 400);
  }
  const symptoms = Array.isArray(b.symptoms) ? JSON.stringify(b.symptoms) : null;
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO menstrual_records
       (id,user_id,start_date,end_date,flow,color,texture,pain,symptoms,note,created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, user.sub, start, b.end_date ?? null, b.flow ?? null,
    b.color ?? null, b.texture ?? null, b.pain ?? null, symptoms,
    b.note ?? null, new Date().toISOString()).run();
  return c.json({ id }, 201);
});

app.delete('/api/menstrual/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM menstrual_records WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});

/* ---- 3. 望诊问答记录 ---- */
app.get('/api/inspection', async (c) => {
  const user = c.get('user');
  const limit = safeLimit(c.req.query('limit'), 50, 500);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM inspection_records WHERE user_id = ? ORDER BY record_date DESC, created_at DESC LIMIT ?`
  ).bind(user.sub, limit).all();
  return c.json({ items: results });
});

app.post('/api/inspection', async (c) => {
  const user = c.get('user');
  const b = await c.req.json<any>();
  if (!b.data || typeof b.data !== 'object') return c.json({ error: 'data_required' }, 400);
  const date = b.record_date ?? todayCN();
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO inspection_records (id,user_id,record_date,category,data,note,created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, user.sub, date, b.category ?? null,
    JSON.stringify(b.data), b.note ?? null, new Date().toISOString()).run();
  return c.json({ id }, 201);
});

app.delete('/api/inspection/:id', async (c) => {
  const user = c.get('user');
  const res = await c.env.DB.prepare(
    `DELETE FROM inspection_records WHERE id = ? AND user_id = ?`
  ).bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});
/* ===== END HEALTH APIs v2 ===== */




/* ===== USER DATA TABLES · 通用 CRUD（配置驱动，9表） ===== */
type UDTable = { table: string; fields: string[]; numeric: string[]; dateField?: string };
const UD_TABLES: Record<string, UDTable> = {
  'food-relations':   { table:'food_relations',   fields:['food_id','rel_type','source'], numeric:[], dateField:'created_at' },
  'symptoms':         { table:'symptom_records',  fields:['record_date','symptom','internal','surgery','diy'], numeric:[], dateField:'record_date' },
  'illness-results':  { table:'illness_results',  fields:['record_date','illness_name'], numeric:[], dateField:'record_date' },
  'sport-logs':       { table:'sport_logs',       fields:['record_date'], numeric:[], dateField:'record_date' },
  'diary-texts':      { table:'diary_texts',      fields:['record_date','content','is_public','status'], numeric:['is_public','status'], dateField:'record_date' },
  'smelling':         { table:'smelling_records', fields:['record_date','tid','title','file_url','video_url'], numeric:[], dateField:'record_date' },
  'targets':          { table:'health_targets',   fields:['target_name','weight_beginning','target_weight','target_days','target_energy','target_type','state'],
                        numeric:['weight_beginning','target_weight','target_days','target_energy','state'] },
  'physique-records': { table:'physique_survey_records',
                        fields:['submit_date','tizhi_pinghe','tizhi_qixu','tizhi_yangxu','tizhi_yinxu','tizhi_tanshi','tizhi_shire','tizhi_xueyu','tizhi_qiyu','tizhi_tebing','answers'],
                        numeric:['tizhi_pinghe','tizhi_qixu','tizhi_yangxu','tizhi_yinxu','tizhi_tanshi','tizhi_shire','tizhi_xueyu','tizhi_qiyu','tizhi_tebing'], dateField:'submit_date' },
};
// sport_log_items 归属校验：必须属于当前用户的 sport_log
app.get('/api/ud/:kind', async (c) => {
  const user = c.get('user');
  const cfg = UD_TABLES[c.req.param('kind')];
  if (!cfg) return c.json({ error: 'unknown_kind' }, 404);
  const limit = safeLimit(c.req.query('limit'), 100, 500);
  const offset = safeOffset(c.req.query('offset'));
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM ${cfg.table} WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?`
  ).bind(user.sub, limit, offset).all();
  const cnt = await c.env.DB.prepare(`SELECT COUNT(*) AS n FROM ${cfg.table} WHERE user_id = ?`)
    .bind(user.sub).first<{ n: number }>();
  return c.json({ items: results, total: cnt?.n ?? results.length });
});
app.post('/api/ud/:kind', async (c) => {
  const user = c.get('user');
  const cfg = UD_TABLES[c.req.param('kind')];
  if (!cfg) return c.json({ error: 'unknown_kind' }, 404);
  const b = await c.req.json<any>();
  if (!b || typeof b !== 'object') return c.json({ error: 'invalid_body' }, 400);
  const cols = ['id','user_id', ...cfg.fields, 'created_at'];
  const vals: any[] = [crypto.randomUUID(), user.sub];
  for (const f of cfg.fields) {
    let v = b[f];
    if (v === undefined || v === '') { vals.push(null); continue; }
    if (cfg.numeric.includes(f)) { const n = Number(v); if (!Number.isFinite(n)) return c.json({ error: 'invalid_number:'+f }, 400); vals.push(n); }
    else vals.push(v);
  }
  vals.push(new Date().toISOString());
  const ph = cols.map(() => '?').join(',');
  await c.env.DB.prepare(`INSERT INTO ${cfg.table} (${cols.join(',')}) VALUES (${ph})`).bind(...vals).run();
  return c.json({ ok: true }, 201);
});
app.delete('/api/ud/:kind/:id', async (c) => {
  const user = c.get('user');
  const cfg = UD_TABLES[c.req.param('kind')];
  if (!cfg) return c.json({ error: 'unknown_kind' }, 404);
  const res = await c.env.DB.prepare(`DELETE FROM ${cfg.table} WHERE id = ? AND user_id = ?`)
    .bind(c.req.param('id'), user.sub).run();
  if (!res.meta.changes) return c.json({ error: 'not_found' }, 404);
  return c.json({ ok: true });
});
/* ===== END USER DATA APIs ===== */

/* ===== 公开知识只读 API ===== */
const PUB_TABLES: Record<string, string> = {
  'disease':'pub_disease','disease-list':'pub_disease_list','tongue':'pub_tongue',
  'sport':'pub_sport','nutrient-ref':'pub_nutrient_ref','energy-const':'pub_energy_const',
  'consilia-type':'pub_consilia_type','country-code':'pub_country_code','menu-cat':'pub_menu_cat',
};
app.get('/api/knowledge/:kind', async (c) => {
  const table = PUB_TABLES[c.req.param('kind')];
  if (!table) return c.json({ error:'unknown_kind' },404);
  const q = (c.req.query('q') ?? '').trim();
  const limit = safeLimit(c.req.query('limit'), 50, 200);
  let sql = `SELECT * FROM ${table}`;
  const binds: any[] = [];
  if (q) {
    // 只按 text 列做 LIKE，避免数值列转字符串
    const cols = await c.env.DB.prepare(`PRAGMA table_info(${table})`).all();
    const like = (cols.results as any[]).filter(x=>x.type==='TEXT').map(x=>`${x.name} LIKE ?`).join(' OR ');
    if (like) { sql += ' WHERE ' + like; binds.push(...(cols.results as any[]).filter(x=>x.type==='TEXT').map(()=>'%'+q+'%')); }
  }
  sql += ' LIMIT ?'; binds.push(limit);
  const { results } = await c.env.DB.prepare(sql).bind(...binds).all();
  return c.json({ items: results, count: results.length });
});
/* ===== END 公开知识 API ===== */

/* ===== DRIs 参考摄入量只读 API（匿名可读，供前端缓存） ===== */
app.get('/api/dri/all', async (c) => {
  const standard = c.req.query('standard') ?? 'CN_2023';
  // 仅允许已入库的两套标准，避免无意义查询；value 为原文保真，复合值不拆
  if (standard !== 'CN_2023' && standard !== 'US_2005') {
    return c.json({ error: 'unknown_standard' }, 400);
  }
  const { results } = await c.env.DB.prepare(
    `SELECT nutrient_code, gender, age_min, age_max, age_unit,
            life_stage, metric, value, value_min, value_max, unit,
            basis, source_table
     FROM pub_nutrient_dri WHERE standard = ?
     ORDER BY nutrient_code, age_min, age_unit, gender, metric`,
  )
    .bind(standard)
    .all();
  return c.json({ standard, items: results, count: results.length });
});
/* ===== END DRIs API ===== */

/* ------------------------------------------------------------------ */
/* B4：营养均衡周/月报（2026-12-14）                                    */
/* 复用 balance.ts 的 generateReport；不进 PUBLIC_GET（需登录）。        */
/* ------------------------------------------------------------------ */
app.get('/api/balance/report', async (c) => {
  const user = c.get('user') as { sub: string };
  const period = c.req.query('period') ?? 'week';

  // period 非法 → 400（错误码风格沿用本文件 snake_case 惯例）
  if (period !== 'week' && period !== 'month') {
    return c.json({ error: 'invalid_period' }, 400);
  }

  // JWT 无生日/性别：按 sub 查 D1 users 表。
  // 缺生日/性别是「资料未填完」，非请求错误 → 422，附 missing 数组供前端引导。
  const profile = await c.env.DB.prepare(
    `SELECT birth_date, gender, life_stage FROM users WHERE id = ?`,
  )
    .bind(user.sub)
    .first<{ birth_date: string | null; gender: string | null; life_stage: string | null }>();
  const missing: string[] = [];
  if (!profile?.birth_date || Number.isNaN(new Date(profile.birth_date).getTime())) {
    missing.push('birth_date');
  }
  if (!profile?.gender || (profile.gender !== 'male' && profile.gender !== 'female')) {
    missing.push('gender');
  }
  if (missing.length > 0) {
    return c.json({ error: 'profile_incomplete', missing }, 422);
  }

  // driRows：复用 A6 SQL 结构，只取核心 19 code，避免每请求拉全表 871 行。
  const placeholders = CORE_NUTRIENTS.map(() => '?').join(',');
  const { results: driRows } = await c.env.DB.prepare(
    `SELECT nutrient_code, gender, age_min, age_max, age_unit,
            life_stage, metric, value, value_min, value_max, unit,
            source_table
     FROM pub_nutrient_dri
     WHERE standard = ? AND nutrient_code IN (${placeholders})
     ORDER BY nutrient_code, age_min, age_unit, gender, metric`,
  )
    .bind('CN_2023', ...CORE_NUTRIENTS)
    .all<DriRow>();

  // getIntake：直查 D1，复用 summary 的 items CTE 但不带 meal 分组，
  // 一条 SQL 直接 GROUP BY code 返回 code→total，省掉调用方累加层，也不走内部 HTTP。
  const getIntake = async (date: string): Promise<Record<string, number>> => {
    const { results } = await c.env.DB.prepare(
      `WITH items AS (
         SELECT dl.food_id, dl.amount_g
         FROM diet_logs dl
         WHERE dl.user_id = ?1 AND dl.log_date = ?2 AND dl.food_id IS NOT NULL
         UNION ALL
         SELECT ri.food_id, ri.amount_g * dl.amount_g / NULLIF(r.servings, 0)
         FROM diet_logs dl
         JOIN recipes r ON r.id = dl.recipe_id
         JOIN recipe_items ri ON ri.recipe_id = r.id
         WHERE dl.user_id = ?1 AND dl.log_date = ?2 AND dl.recipe_id IS NOT NULL
       )
       SELECT n.code, SUM(fn.amount_per_100g * i.amount_g / 100.0) AS total
       FROM items i
       JOIN food_nutrients fn ON fn.food_id = i.food_id
       JOIN nutrients n ON n.id = fn.nutrient_id
       WHERE fn.amount_per_100g IS NOT NULL
       GROUP BY n.code`,
    )
      .bind(user.sub, date)
      .all<{ code: string; total: number }>();
    const out: Record<string, number> = {};
    for (const r of results) out[r.code] = Number(r.total);
    return out;
  };

  // generateReport 抛「缺有效生日」→ 422；理论上已被上方 profile 校验挡住，此处兜底。
  let report;
  try {
    report = await generateReport(
      driRows,
      {
        birthDate: profile!.birth_date!,
        gender: profile!.gender as 'male' | 'female',
        lifeStage: profile!.life_stage ?? 'normal',
      },
      period,
      getIntake,
      // onDate 省略 → generateReport 内部 new Date() 服务端注入，不读任何日期 query。
    );
  } catch (e) {
    if (e instanceof Error && /生日/.test(e.message)) {
      return c.json({ error: 'profile_incomplete', missing: ['birth_date'] }, 422);
    }
    throw e;
  }
  // 显式信号：19 个营养素全无 DRI 目标（如 CN_2023 下 pregnancy/lactation）
  // → none_for_profile，前端据此提示「当前标准暂未收录该状态的参考值」，
  // 不给一份「看起来正常、实际拿错标准算出来」的报告。
  // 普通用户最多因复合值（fiber）缺一两个，不可能 19 个全缺，判据安全。
  // 不静默回退 US_2005：两标准数值/单位/basis 不同，混算更糟。
  const targetStatus = report.nutrients.every((n: { available: boolean }) => !n.available)
    ? 'none_for_profile'
    : 'ok';
  // 用 BalanceReportResponse 约束实际响应形状：将来 report 结构漂移时 tsc 会报错，
  // 而不是等到前端读不到字段才发现。纯类型标注，编译期擦除，不影响运行时/bundle。
  const payload: BalanceReportResponse = { ...report, targetStatus };
  return c.json(payload);
});
/* ===== END B4 ===== */

/* ===== CARE 护理代写与邀请 API（P0-2 / P0-3，2026-12-15 合入修正版）=====
 * 核心语义：user_id = client_id（数据归属被护理者），recorded_by = me（谁写的）
 * 合入相对打包代码的修正：
 *   1) vital_records 实测无 content_hash 列 → 不写该列，哈希随响应/审计返回
 *   2) todayUTC() → todayCN()（项目 UTC+8，避免中国凌晨误判未来日期）
 *   3) 补 strict TS 类型标注，过 wrangler [build] tsc 门禁
 *   4) diet 补 recipe_id 存在性校验，与 food_id 对称
 */
const CARE_RECORD_TYPES: string[] = ['diary', 'living', 'vital', 'diet', 'symptom'];

/** 服务端计算 SHA-256，不信任客户端传来的哈希 */
async function sha256Hex(s: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** 严格校验 YYYY-MM-DD，拒绝 2026-02-30 这类被 JS 静默归一的假日期 */
function isValidDate(s: unknown): s is string {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + 'T00:00:00Z');
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/** 审计日志：失败不影响主流程 */
async function careAudit(
  DB: D1Database,
  actorId: string | null,
  action: string,
  targetType: string,
  targetId: string,
  detail: unknown,
): Promise<void> {
  try {
    await DB.prepare(
      `INSERT INTO care_audit_log (id, actor_id, action, target_type, target_id, detail)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(
      crypto.randomUUID(), actorId, action, targetType, targetId,
      detail ? JSON.stringify(detail) : null,
    ).run();
  } catch {
    /* 审计失败不阻断业务 */
  }
}

/** 字段白名单：客户端塞任意列都进不来（防注入第二道，第一道是参数化绑定） */
const CARE_FIELD_ALLOWLIST: Record<string, string[]> = {
  living: ['qichuang', 'shuimian_shichang', 'data', 'note'],
  vital: ['record_time', 'tiwen', 'shousuoya', 'shuzhangya', 'xuetang',
          'zongdanguchun', 'ganyousanzhi', 'xinlv', 'huxi', 'feihuoliang',
          'niaodanbai', 'xuehongdanbai', 'niaosuan', 'shuimian', 'shenshui', 'note'],
  symptom: ['symptom', 'internal', 'surgery', 'diy'],
  diet: ['meal', 'food_id', 'recipe_id', 'amount_g', 'note'],
};

/* ① 护理代写端点：护理员为被护理者写入五类记录 */
app.post('/api/care/record', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  let body: Record<string, any>;
  try { body = await c.req.json<Record<string, any>>(); }
  catch { return c.json({ error: 'invalid_json' }, 400); }

  const { client_id, type, record_date } = body;

  if (!client_id || typeof client_id !== 'string')
    return c.json({ error: 'missing_client_id' }, 400);
  if (!CARE_RECORD_TYPES.includes(type))
    return c.json({ error: 'invalid_type' }, 400);
  if (!isValidDate(record_date))
    return c.json({ error: 'invalid_record_date' }, 400);
  if (record_date > todayCN())
    return c.json({ error: 'future_date' }, 400);
  if (client_id === me)
    return c.json({ error: 'cannot_record_self' }, 400);

  // 核心闸门：必须有生效护理关系
  const rel = await c.env.DB.prepare(
    `SELECT id FROM care_relationships
     WHERE caregiver_id = ? AND client_id = ? AND status = 'active'`,
  ).bind(me, client_id).first<{ id: string }>();
  if (!rel) return c.json({ error: 'no_active_relationship' }, 403);

  const DB = c.env.DB;
  const id = crypto.randomUUID();

  try {
    if (type === 'diary') {
      const content = String(body.content ?? '').trim();
      if (!content) return c.json({ error: 'empty_content' }, 400);
      if (content.length > 5000) return c.json({ error: 'content_too_long' }, 400);
      const hash = await sha256Hex(content);
      await DB.prepare(
        `INSERT INTO diary_texts
           (id, user_id, content, record_date, is_public, status, created_at, recorded_by, content_hash)
         VALUES (?, ?, ?, ?, 0, 1, datetime('now'), ?, ?)`,
      ).bind(id, client_id, content, record_date, me, hash).run();
      await careAudit(DB, me, 'care.record.create', 'diary_texts', id,
                      { client_id, record_date, relationship_id: rel.id });
      return c.json({ id, type, content_hash: hash, recorded_by: me, client_id, record_date }, 201);
    }

    if (type === 'living') {
      const qichuang = body.qichuang ?? null;
      const shuimian = body.shuimian_shichang ?? null;
      const data = body.data ?? null;
      const note = body.note ?? null;
      if (!qichuang && !shuimian && !data && !note)
        return c.json({ error: 'empty_record' }, 400);
      const hash = await sha256Hex(JSON.stringify({ qichuang, shuimian, data, note }));
      await DB.prepare(
        `INSERT INTO living_records
           (id, user_id, record_date, qichuang, shuimian_shichang, data, note,
            created_at, recorded_by, content_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), ?, ?)`,
      ).bind(id, client_id, record_date, qichuang, shuimian, data, note, me, hash).run();
      await careAudit(DB, me, 'care.record.create', 'living_records', id,
                      { client_id, record_date, relationship_id: rel.id });
      return c.json({ id, type, content_hash: hash, recorded_by: me, client_id, record_date }, 201);
    }

    if (type === 'vital') {
      const cols: string[] = ['id', 'user_id', 'record_date', 'created_at', 'recorded_by'];
      const vals: any[] = [id, client_id, record_date, null, me];
      const provided: Record<string, unknown> = {};
      for (const f of CARE_FIELD_ALLOWLIST.vital) {
        if (body[f] !== undefined && body[f] !== null && body[f] !== '') {
          cols.push(f);
          vals.push(body[f]);
          provided[f] = body[f];
        }
      }
      if (Object.keys(provided).length === 0)
        return c.json({ error: 'empty_record' }, 400);
      const hash = await sha256Hex(JSON.stringify(provided));
      // vital_records 实测无 content_hash 列：hash 随响应/审计返回，不写库
      const placeholders = cols.map((x) => x === 'created_at' ? "datetime('now')" : '?');
      const bindVals = vals.filter((_, i) => cols[i] !== 'created_at');
      await DB.prepare(
        `INSERT INTO vital_records (${cols.join(', ')}) VALUES (${placeholders.join(', ')})`,
      ).bind(...bindVals).run();
      await careAudit(DB, me, 'care.record.create', 'vital_records', id,
                      { client_id, record_date, relationship_id: rel.id, content_hash: hash });
      return c.json({ id, type, content_hash: hash, recorded_by: me, client_id, record_date }, 201);
    }

    if (type === 'diet') {
      const meal = body.meal;
      const food_id = body.food_id ?? null;
      const recipe_id = body.recipe_id ?? null;
      const amount_g = body.amount_g;
      if (!['breakfast', 'lunch', 'dinner', 'snack'].includes(meal))
        return c.json({ error: 'invalid_meal' }, 400);
      if (!food_id && !recipe_id)
        return c.json({ error: 'food_or_recipe_required' }, 400);
      if (food_id && recipe_id)
        return c.json({ error: 'food_and_recipe_exclusive' }, 400);
      if (typeof amount_g !== 'number' || !(amount_g > 0) || amount_g > 10000)
        return c.json({ error: 'invalid_amount' }, 400);
      if (food_id) {
        const f = await DB.prepare(`SELECT 1 FROM foods WHERE id = ?`).bind(food_id).first();
        if (!f) return c.json({ error: 'food_not_found' }, 400);
      }
      // 合入修正：recipe_id 也校验存在，与 food_id 对称（diet_logs.food_id/recipe_id 均有 FK）
      if (recipe_id) {
        const r = await DB.prepare(`SELECT 1 FROM recipes WHERE id = ?`).bind(recipe_id).first();
        if (!r) return c.json({ error: 'recipe_not_found' }, 400);
      }
      const hash = await sha256Hex(JSON.stringify({ meal, food_id, recipe_id, amount_g }));
      await DB.prepare(
        `INSERT INTO diet_logs
           (id, user_id, log_date, meal, food_id, recipe_id, amount_g, note, recorded_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(id, client_id, record_date, meal, food_id, recipe_id, amount_g,
             body.note ?? null, me).run();
      await careAudit(DB, me, 'care.record.create', 'diet_logs', id,
                      { client_id, record_date, relationship_id: rel.id });
      return c.json({ id, type, content_hash: hash, recorded_by: me, client_id, record_date }, 201);
    }

    if (type === 'symptom') {
      const symptom = String(body.symptom ?? '').trim();
      if (!symptom) return c.json({ error: 'empty_symptom' }, 400);
      const payload = {
        symptom,
        internal: body.internal ?? null,
        surgery: body.surgery ?? null,
        diy: body.diy ?? null,
      };
      const hash = await sha256Hex(JSON.stringify(payload));
      await DB.prepare(
        `INSERT INTO symptom_records
           (id, user_id, record_date, symptom, internal, surgery, diy, created_at, recorded_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), ?)`,
      ).bind(id, client_id, record_date, payload.symptom, payload.internal,
             payload.surgery, payload.diy, me).run();
      await careAudit(DB, me, 'care.record.create', 'symptom_records', id,
                      { client_id, record_date, relationship_id: rel.id });
      return c.json({ id, type, content_hash: hash, recorded_by: me, client_id, record_date }, 201);
    }

    return c.json({ error: 'invalid_type' }, 400);
  } catch (e) {
    const msg = String((e as { message?: string })?.message ?? e);
    if (msg.includes('UNIQUE constraint failed'))
      return c.json({ error: 'duplicate_record' }, 409);
    if (msg.includes('FOREIGN KEY constraint failed'))
      return c.json({ error: 'invalid_reference' }, 400);
    if (msg.includes('CHECK constraint failed'))
      return c.json({ error: 'constraint_violation' }, 400);
    throw e;
  }
});

/* ② 邀请链接流程（P0-3）：client_id 永远取自登录态或令牌，绝不取自请求体 */
function randomToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}
const INVITE_TTL_HOURS = 24;
const MAX_PENDING_INVITES = 5;

app.post('/api/care/invite', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);
  const DB = c.env.DB;
  const recent = await DB.prepare(
    `SELECT count(*) AS n FROM care_invite_tokens
     WHERE client_id = ? AND used_at IS NULL
       AND created_at > datetime('now', '-1 hour')`,
  ).bind(me).first<{ n: number }>();
  if ((recent?.n ?? 0) >= MAX_PENDING_INVITES)
    return c.json({ error: 'too_many_pending_invites' }, 429);
  const raw = randomToken();
  const hash = await sha256Hex(raw);
  const id = crypto.randomUUID();
  await DB.prepare(
    `INSERT INTO care_invite_tokens (id, client_id, token_hash, expires_at)
     VALUES (?, ?, ?, datetime('now', '+${INVITE_TTL_HOURS} hours'))`,
  ).bind(id, me, hash).run();
  await careAudit(DB, me, 'care.invite.create', 'care_invite_tokens', id, null);
  return c.json({
    id,
    url: `https://health.sinoshop.com/care/join?t=${raw}`,
    expires_in_hours: INVITE_TTL_HOURS,
  }, 201);
});

app.post('/api/care/join', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);
  let body: Record<string, any>;
  try { body = await c.req.json<Record<string, any>>(); }
  catch { return c.json({ error: 'invalid_json' }, 400); }
  const token = String(body.token ?? '').trim();
  if (!token) return c.json({ error: 'missing_token' }, 400);
  if (!/^[0-9a-f]{64}$/.test(token)) return c.json({ error: 'invalid_token_format' }, 400);
  const DB = c.env.DB;
  const hash = await sha256Hex(token);
  const row = await DB.prepare(
    `SELECT id, client_id FROM care_invite_tokens
     WHERE token_hash = ? AND used_at IS NULL AND expires_at > datetime('now')`,
  ).bind(hash).first<{ id: string; client_id: string }>();
  if (!row) return c.json({ error: 'invalid_or_expired_token' }, 400);
  if (row.client_id === me) return c.json({ error: 'cannot_link_self' }, 400);
  const exists = await DB.prepare(
    `SELECT id FROM care_family_links WHERE client_id = ? AND family_id = ?`,
  ).bind(row.client_id, me).first();
  if (exists) {
    await DB.prepare(
      `UPDATE care_invite_tokens SET used_at = datetime('now') WHERE id = ?`,
    ).bind(row.id).run();
    return c.json({ ok: true, already_linked: true, client_id: row.client_id });
  }
  const linkId = crypto.randomUUID();
  // invited_by 取令牌里的 client_id，不取请求体
  await DB.prepare(
    `INSERT INTO care_family_links (id, client_id, family_id, invited_by, verified)
     VALUES (?, ?, ?, ?, 1)`,
  ).bind(linkId, row.client_id, me, row.client_id).run();
  await DB.prepare(
    `UPDATE care_invite_tokens SET used_at = datetime('now') WHERE id = ?`,
  ).bind(row.id).run();
  await careAudit(DB, me, 'care.family.join', 'care_family_links', linkId,
                  { client_id: row.client_id });
  return c.json({ ok: true, client_id: row.client_id }, 201);
});

app.get('/api/care/family', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);
  const rows = await c.env.DB.prepare(
    `SELECT l.id, l.family_id, l.verified, l.created_at,
            u.nickname, u.display_name
     FROM care_family_links l
     LEFT JOIN users u ON u.id = l.family_id
     WHERE l.client_id = ?
     ORDER BY l.created_at DESC`,
  ).bind(me).all();
  return c.json({ family: rows.results ?? [] });
});

app.delete('/api/care/family/:id', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT client_id FROM care_family_links WHERE id = ?`,
  ).bind(id).first<{ client_id: string }>();
  if (!row) return c.json({ error: 'not_found' }, 404);
  if (row.client_id !== me) return c.json({ error: 'forbidden' }, 403);
  await c.env.DB.prepare(`DELETE FROM care_family_links WHERE id = ?`).bind(id).run();
  await careAudit(c.env.DB, me, 'care.family.unlink', 'care_family_links', id, null);
  return c.json({ ok: true });
});

app.delete('/api/care/invite/:id', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT client_id FROM care_invite_tokens WHERE id = ?`,
  ).bind(id).first<{ client_id: string }>();
  if (!row) return c.json({ error: 'not_found' }, 404);
  if (row.client_id !== me) return c.json({ error: 'forbidden' }, 403);
  await c.env.DB.prepare(`DELETE FROM care_invite_tokens WHERE id = ?`).bind(id).run();
  await careAudit(c.env.DB, me, 'care.invite.revoke', 'care_invite_tokens', id, null);
  return c.json({ ok: true });
});


/* ===== CARE 关系/满意度/档案 API（P0-5/P0-4/P1-1，2026-12-15 合入修正版）=====
 * 修正：删除与 P0-2 重复的 sha256Hex/careAudit/isValidDate 定义；
 *       todayUTC→todayCN（UTC+8）；补 strict 类型标注。
 * 依赖：care_otp_tokens 表（线上待建）、cron 回填 confirmed_at（待配置）。
 */
// ============================================================
// P0-5 护理关系端点
// 补上整条链路的第一环：没有关系，P0-2 的代写端点会一直返回 no_active_relationship
//
// 设计要点：
// 1. 由被护理者或其已核验家属发起，指定护理员
// 2. 护理员必须接受，关系才生效（status: pending → active）
// 3. 任一方都可以结束关系
// 4. 空关系不计入档案统计——防"刷关系"靠的是统计口径，不是关系数量
// ============================================================


// ------------------------------------------------------------
// ① 创建护理关系（pending）
// POST /api/care/relationship
// body: { caregiver_id, client_id?, started_at? }
//
// client_id 省略时 = 当前登录用户（被护理者本人发起）
// client_id 提供时 = 家属代建，必须是已核验家属
// ------------------------------------------------------------
app.post('/api/care/relationship', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  let body: Record<string, any>;
  try { body = await c.req.json<Record<string, any>>(); } catch { return c.json({ error: 'invalid_json' }, 400); }

  const caregiver_id = String(body.caregiver_id ?? '');
  const started_at = body.started_at ?? todayCN();

  if (!caregiver_id) return c.json({ error: 'missing_caregiver_id' }, 400);
  if (!isValidDate(started_at)) return c.json({ error: 'invalid_started_at' }, 400);
  if (started_at > todayCN()) return c.json({ error: 'future_start_date' }, 400);

  const DB = c.env.DB;

  // --- 确定 client_id ---
  let client_id = me;
  if (body.client_id && body.client_id !== me) {
    // 家属代建：必须是已核验家属
    const link = await DB.prepare(
      `SELECT 1 FROM care_family_links
       WHERE client_id = ? AND family_id = ? AND verified = 1`
    ).bind(body.client_id, me).first<Record<string, any>>();
    if (!link) return c.json({ error: 'not_verified_family' }, 403);
    client_id = body.client_id;
  }

  if (caregiver_id === client_id)
    return c.json({ error: 'cannot_care_for_self' }, 400);

  // --- 护理员必须存在 ---
  const cg = await DB.prepare(`SELECT id, status FROM users WHERE id = ?`)
    .bind(caregiver_id).first<Record<string, any>>();
  if (!cg) return c.json({ error: 'caregiver_not_found' }, 404);
  if (cg.status && cg.status !== 'active')
    return c.json({ error: 'caregiver_inactive' }, 400);

  // --- 不能有已存在的关系（active 或 pending）---
  const existing = await DB.prepare(
    `SELECT id, status FROM care_relationships
     WHERE caregiver_id = ? AND client_id = ? AND status IN ('active','pending')`
  ).bind(caregiver_id, client_id).first<Record<string, any>>();

  if (existing) {
    return c.json({
      error: 'relationship_exists',
      existing_id: existing.id,
      existing_status: existing.status,
    }, 409);
  }

  // --- 写入 pending ---
  const id = crypto.randomUUID();
  await DB.prepare(
    `INSERT INTO care_relationships
       (id, caregiver_id, client_id, started_at, status)
     VALUES (?, ?, ?, ?, 'pending')`
  ).bind(id, caregiver_id, client_id, started_at).run();

  await careAudit(DB, me, 'care.relationship.create', 'care_relationships', id,
                  { caregiver_id, client_id, started_at });

  return c.json({
    id,
    caregiver_id,
    client_id,
    started_at,
    status: 'pending',
    message: '等待护理员确认',
  }, 201);
});

// ------------------------------------------------------------
// ② 护理员接受关系（pending → active）
// POST /api/care/relationship/:id/accept
// ------------------------------------------------------------
app.post('/api/care/relationship/:id/accept', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const id = c.req.param('id');
  const DB = c.env.DB;

  const rel = await DB.prepare(
    `SELECT caregiver_id, client_id, status FROM care_relationships WHERE id = ?`
  ).bind(id).first<Record<string, any>>();

  if (!rel) return c.json({ error: 'not_found' }, 404);
  if (rel.caregiver_id !== me) return c.json({ error: 'forbidden' }, 403);
  if (rel.status !== 'pending') return c.json({ error: 'not_pending' }, 409);

  // 唯一索引兜底：同一对不能有两条 active
  try {
    await DB.prepare(
      `UPDATE care_relationships SET status = 'active' WHERE id = ?`
    ).bind(id).run();
  } catch (e) {
    if (String((e as { message?: string })?.message ?? e).includes('UNIQUE constraint failed'))
      return c.json({ error: 'already_active_relationship' }, 409);
    throw e;
  }

  await careAudit(DB, me, 'care.relationship.accept', 'care_relationships', id,
                  { client_id: rel.client_id });

  return c.json({ ok: true, id, status: 'active' });
});

// ------------------------------------------------------------
// ③ 结束关系（active → ended）
// POST /api/care/relationship/:id/end
// 任一方都可以结束
// ------------------------------------------------------------
app.post('/api/care/relationship/:id/end', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const id = c.req.param('id');
  const DB = c.env.DB;

  const rel = await DB.prepare(
    `SELECT caregiver_id, client_id, status, started_at FROM care_relationships WHERE id = ?`
  ).bind(id).first<{ caregiver_id: string; client_id: string; status: string; started_at: string }>();

  if (!rel) return c.json({ error: 'not_found' }, 404);
  if (me !== rel.caregiver_id && me !== rel.client_id)
    return c.json({ error: 'forbidden' }, 403);
  if (rel.status !== 'active') return c.json({ error: 'not_active' }, 409);

  const ended_at = todayCN();
  // CHECK 约束要求 ended_at >= started_at
  if (ended_at < rel.started_at)
    return c.json({ error: 'end_before_start' }, 400);

  await DB.prepare(
    `UPDATE care_relationships SET status = 'ended', ended_at = ? WHERE id = ?`
  ).bind(ended_at, id).run();

  await careAudit(DB, me, 'care.relationship.end', 'care_relationships', id,
                  { ended_by: me === rel.caregiver_id ? 'caregiver' : 'client' });

  return c.json({ ok: true, id, status: 'ended', ended_at });
});

// ------------------------------------------------------------
// ④ 列出我的护理关系
// GET /api/care/relationships?role=caregiver|client
// ------------------------------------------------------------
app.get('/api/care/relationships', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const role = c.req.query('role') ?? 'all';
  const DB = c.env.DB;

  let sql, binds;
  if (role === 'caregiver') {
    sql = `SELECT r.*, u.nickname AS client_nickname
           FROM care_relationships r
           LEFT JOIN users u ON u.id = r.client_id
           WHERE r.caregiver_id = ? ORDER BY r.created_at DESC`;
    binds = [me];
  } else if (role === 'client') {
    sql = `SELECT r.*, u.nickname AS caregiver_nickname
           FROM care_relationships r
           LEFT JOIN users u ON u.id = r.caregiver_id
           WHERE r.client_id = ? ORDER BY r.created_at DESC`;
    binds = [me];
  } else {
    sql = `SELECT r.*,
                  cg.nickname AS caregiver_nickname,
                  cl.nickname AS client_nickname
           FROM care_relationships r
           LEFT JOIN users cg ON cg.id = r.caregiver_id
           LEFT JOIN users cl ON cl.id = r.client_id
           WHERE r.caregiver_id = ? OR r.client_id = ?
           ORDER BY r.created_at DESC`;
    binds = [me, me];
  }

  const rows = await DB.prepare(sql).bind(...binds).all<Record<string, any>>();
  return c.json({ relationships: rows.results ?? [] });
});

// ------------------------------------------------------------
// ⑤ 查看单条关系详情
// GET /api/care/relationship/:id
// ------------------------------------------------------------
app.get('/api/care/relationship/:id', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const id = c.req.param('id');
  const DB = c.env.DB;

  const rel = await DB.prepare(
    `SELECT r.*, cg.nickname AS caregiver_nickname, cl.nickname AS client_nickname
     FROM care_relationships r
     LEFT JOIN users cg ON cg.id = r.caregiver_id
     LEFT JOIN users cl ON cl.id = r.client_id
     WHERE r.id = ?`
  ).bind(id).first<Record<string, any>>();

  if (!rel) return c.json({ error: 'not_found' }, 404);

  // 只有当事人和已核验家属能看
  let allowed = (me === rel.caregiver_id || me === rel.client_id);
  if (!allowed) {
    const link = await DB.prepare(
      `SELECT 1 FROM care_family_links
       WHERE client_id = ? AND family_id = ? AND verified = 1`
    ).bind(rel.client_id, me).first<Record<string, any>>();
    allowed = !!link;
  }
  if (!allowed) return c.json({ error: 'forbidden' }, 403);

  return c.json({ relationship: rel });
});

// ============================================================
// 完整链路
// ============================================================
//
// 1. 被护理者注册账号（已有 users 表）
// 2. 被护理者 POST /api/care/relationship { caregiver_id }  → pending
// 3. 护理员 POST /api/care/relationship/:id/accept          → active
// 4. 护理员 POST /api/care/record { client_id, type, ... }  → 写记录
// 5. 被护理者 POST /api/care/invite                          → 邀请家属
// 6. 家属 POST /api/care/join { token }                      → 建立关联
// 7. 家属/被护理者 POST /api/care/satisfaction/otp           → 申请验证码
// 8. 家属/被护理者 POST /api/care/satisfaction { otp, ... }  → 提交评价
// 9. 24 小时后 cron 回填 confirmed_at                        → 计入档案
// 10. 任一方 POST /api/care/relationship/:id/end             → ended
//
// ============================================================
// 关于"刷关系"的说明
// ============================================================
//
// 有人可能创建假关系来抬高护理员档案。防线不在关系数量，而在统计口径：
//
// - 服务时长：按 started_at ~ ended_at 计算，空关系 = 0 天
// - 记录完整度：有记录天数 / 服务天数，空关系 = 0%
// - 满意度：必须有第三方评价，空关系 = 无评价
//
// 所以一个没有任何记录、没有评价的假关系，在档案页上贡献的全是 0。
// 要伪造出好看的档案，必须真的写记录 + 真的拿到第三方评价——
// 后者的门槛是邮箱 OTP，成本远高于刷关系。
//
// ============================================================

// ============================================================
// P0-4 满意度提交 + 二次验证
// 防自评三道：护理员不能评 → 必须是客户或已核验家属 → 邮箱 OTP
// 冷静期：提交后 24 小时内可撤回，confirmed_at 回填后才计入档案
// ============================================================

// ------------------------------------------------------------
// 0. 前置：需要一张 OTP 表（schema 里还没有，先建）
// ------------------------------------------------------------
//
// CREATE TABLE care_otp_tokens (
//   id         TEXT PRIMARY KEY NOT NULL,
//   user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
//   purpose    TEXT NOT NULL CHECK (purpose IN ('satisfaction')),
//   code_hash  TEXT NOT NULL,
//   expires_at TEXT NOT NULL,
//   used_at    TEXT,
//   attempts   INTEGER NOT NULL DEFAULT 0,
//   created_at TEXT NOT NULL DEFAULT (datetime('now'))
// );
// CREATE INDEX idx_otp_user ON care_otp_tokens (user_id, purpose, created_at);
//
// ------------------------------------------------------------

const ALLOWED_TAGS = ['准时', '耐心', '专业', '沟通好', '记录详细', '需改进'];
const OTP_TTL_MINUTES = 10;
const OTP_MAX_ATTEMPTS = 5;
const OTP_MAX_PER_10MIN = 3;
const COOLING_HOURS = 24;

function randomOtp(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const n = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  return String(n % 1000000).padStart(6, '0');
}

/** 发信：仅走 Resend 真实通道；key 缺失时按发送失败处理，验证码不经日志泄露 */
async function sendOtpEmail(env: Env, to: string, code: string): Promise<{ ok: boolean; status?: number }> {
  const apiKey = await readSecret(env, 'RESEND_API_KEY');
  if (!apiKey) {
    // 无发信通道时不输出验证码或收件人；返回失败由调用侧回滚 token 并释放配额
    console.error('[RESEND] key missing, otp not sent');
    return { ok: false };
  }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: env.RESEND_FROM ?? 'SinoShop <noreply@send.sinoshop.com>',
      to: [to],
      subject: '满意度评价验证码',
      text: `您的验证码是 ${code}，${OTP_TTL_MINUTES} 分钟内有效。如非本人操作请忽略。`,
    }),
    signal: AbortSignal.timeout(RESEND_TIMEOUT_MS),
  });
  if (!res.ok) {
    // 失败要留痕：对外仍是统一文案，只有服务端日志能看出通道异常
    console.error('[RESEND] failed', res.status);
  }
  return { ok: res.ok, status: res.status };
}

// ------------------------------------------------------------
// ① 申请验证码
// POST /api/care/satisfaction/otp
// body: { relationship_id }
// ------------------------------------------------------------
app.post('/api/care/satisfaction/otp', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  let body: Record<string, any>;
  try { body = await c.req.json<Record<string, any>>(); } catch { return c.json({ error: 'invalid_json' }, 400); }

  const relationship_id = String(body.relationship_id ?? '');
  if (!relationship_id) return c.json({ error: 'missing_relationship_id' }, 400);

  const DB = c.env.DB;

  // 关系必须存在，且已结束或进行中
  const rel = await DB.prepare(
    `SELECT caregiver_id, client_id FROM care_relationships
     WHERE id = ? AND status IN ('active','ended')`
  ).bind(relationship_id).first<Record<string, any>>();

  if (!rel) return c.json({ error: 'relationship_not_found' }, 404);

  // 护理员不能申请（提前拦，不发信）
  if (me === rel.caregiver_id) return c.json({ error: 'self_rating_forbidden' }, 403);

  // 角色判定
  let role = null;
  if (me === rel.client_id) {
    role = 'client';
  } else {
    const link = await DB.prepare(
      `SELECT 1 FROM care_family_links
       WHERE client_id = ? AND family_id = ? AND verified = 1`
    ).bind(rel.client_id, me).first<Record<string, any>>();
    if (link) role = 'family';
  }
  if (!role) return c.json({ error: 'not_authorized_to_rate' }, 403);

  // 限流
  const recent = await DB.prepare(
    `SELECT count(*) AS n FROM care_otp_tokens
     WHERE user_id = ? AND purpose = 'satisfaction'
       AND created_at > datetime('now', '-10 minutes')`
  ).bind(me).first<Record<string, any>>();
  if ((recent?.n ?? 0) >= OTP_MAX_PER_10MIN)
    return c.json({ error: 'too_many_otp_requests' }, 429);

  // 取邮箱
  const u = await DB.prepare(`SELECT email FROM users WHERE id = ?`).bind(me).first<Record<string, any>>();
  if (!u?.email) return c.json({ error: 'no_email_on_account' }, 400);

  const code = randomOtp();
  const hash = await sha256Hex(code);

  const otpId = crypto.randomUUID();
  await DB.prepare(
    `INSERT INTO care_otp_tokens (id, user_id, purpose, code_hash, expires_at)
     VALUES (?, ?, 'satisfaction', ?, datetime('now', '+${OTP_TTL_MINUTES} minutes'))`
  ).bind(otpId, me, hash).run();

  const sent = await sendOtpEmail(c.env, u.email, code);
  if (!sent.ok) {
    // 历史缺陷：发信失败时已插入的 token 未清理，白白占用 10 分钟限流配额，
    // 用户既收不到验证码又无法重试。失败即回滚删除，让配额立即释放。
    await DB.prepare(`DELETE FROM care_otp_tokens WHERE id = ?`).bind(otpId).run();
    return c.json({ error: 'email_send_failed', detail: sent.status ?? 'unavailable' }, 502);
  }

  await careAudit(DB, me, 'care.satisfaction.otp', 'care_relationships', relationship_id,
                  { role });

  // 不返回验证码本身，也不再回传开发桩标记
  return c.json({ ok: true, expires_in_minutes: OTP_TTL_MINUTES });
});

// ------------------------------------------------------------
// ② 提交满意度
// POST /api/care/satisfaction
// body: { relationship_id, score?, tags?, otp }
// ------------------------------------------------------------
app.post('/api/care/satisfaction', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  let body: Record<string, any>;
  try { body = await c.req.json<Record<string, any>>(); } catch { return c.json({ error: 'invalid_json' }, 400); }

  const relationship_id = String(body.relationship_id ?? '');
  const otp = String(body.otp ?? '').trim();
  const score = body.score === undefined || body.score === null ? null : Number(body.score);
  const tags: string[] = Array.isArray(body.tags) ? body.tags : [];

  if (!relationship_id) return c.json({ error: 'missing_relationship_id' }, 400);
  if (!/^\d{6}$/.test(otp)) return c.json({ error: 'invalid_otp_format' }, 400);
  if (score !== null && (!Number.isInteger(score) || score < 1 || score > 5))
    return c.json({ error: 'invalid_score' }, 400);
  if (tags.some(t => !ALLOWED_TAGS.includes(t)))
    return c.json({ error: 'invalid_tag' }, 400);
  if (score === null && tags.length === 0)
    return c.json({ error: 'empty_rating' }, 400);

  const DB = c.env.DB;

  // --- 第一道：关系存在 ---
  const rel = await DB.prepare(
    `SELECT caregiver_id, client_id FROM care_relationships
     WHERE id = ? AND status IN ('active','ended')`
  ).bind(relationship_id).first<Record<string, any>>();
  if (!rel) return c.json({ error: 'relationship_not_found' }, 404);

  // --- 第二道：护理员不能自评 ---
  if (me === rel.caregiver_id) return c.json({ error: 'self_rating_forbidden' }, 403);

  // --- 第三道：正向判定角色（服务端推导，不信客户端） ---
  let role = null;
  if (me === rel.client_id) {
    role = 'client';
  } else {
    const link = await DB.prepare(
      `SELECT 1 FROM care_family_links
       WHERE client_id = ? AND family_id = ? AND verified = 1`
    ).bind(rel.client_id, me).first<Record<string, any>>();
    if (link) role = 'family';
  }
  if (!role) return c.json({ error: 'not_authorized_to_rate' }, 403);

  // --- 第四道：OTP 校验 ---
  const otpRow = await DB.prepare(
    `SELECT id, code_hash, attempts FROM care_otp_tokens
     WHERE user_id = ? AND purpose = 'satisfaction'
       AND used_at IS NULL AND expires_at > datetime('now')
     ORDER BY created_at DESC LIMIT 1`
  ).bind(me).first<Record<string, any>>();

  if (!otpRow) return c.json({ error: 'otp_not_found_or_expired' }, 400);
  if (otpRow.attempts >= OTP_MAX_ATTEMPTS)
    return c.json({ error: 'otp_too_many_attempts' }, 429);

  const otpHash = await sha256Hex(otp);
  if (otpHash !== otpRow.code_hash) {
    await DB.prepare(`UPDATE care_otp_tokens SET attempts = attempts + 1 WHERE id = ?`)
      .bind(otpRow.id).run();
    return c.json({ error: 'invalid_otp' }, 400);
  }

  // OTP 通过，立即作废
  await DB.prepare(`UPDATE care_otp_tokens SET used_at = datetime('now') WHERE id = ?`)
    .bind(otpRow.id).run();

  // --- 第五道：同一人只能评一次（唯一索引兜底，这里先查给友好错误） ---
  const dup = await DB.prepare(
    `SELECT id FROM care_satisfaction WHERE relationship_id = ? AND submitter_id = ?`
  ).bind(relationship_id, me).first<Record<string, any>>();
  if (dup) return c.json({ error: 'already_rated' }, 409);

  // --- 写入：confirmed_at 留空，冷静期后由 cron 回填 ---
  const id = crypto.randomUUID();
  await DB.prepare(
    `INSERT INTO care_satisfaction
       (id, relationship_id, submitter_id, submitter_role, score, tags, confirmed_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL)`
  ).bind(id, relationship_id, me, role, score, JSON.stringify(tags)).run();

  await careAudit(DB, me, 'care.satisfaction.submit', 'care_satisfaction', id,
                  { relationship_id, role, score, tags });

  return c.json({
    id,
    relationship_id,
    role,
    score,
    tags,
    cooling_hours: COOLING_HOURS,
    message: `${COOLING_HOURS} 小时内可撤回，之后计入档案`,
  }, 201);
});

// ------------------------------------------------------------
// ③ 冷静期内撤回
// DELETE /api/care/satisfaction/:id
// ------------------------------------------------------------
app.delete('/api/care/satisfaction/:id', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT submitter_id, confirmed_at, submitted_at
     FROM care_satisfaction WHERE id = ?`
  ).bind(id).first<Record<string, any>>();

  if (!row) return c.json({ error: 'not_found' }, 404);
  if (row.submitter_id !== me) return c.json({ error: 'forbidden' }, 403);
  if (row.confirmed_at !== null) return c.json({ error: 'cooling_period_ended' }, 409);

  await c.env.DB.prepare(`DELETE FROM care_satisfaction WHERE id = ?`).bind(id).run();
  await careAudit(c.env.DB, me, 'care.satisfaction.revoke', 'care_satisfaction', id, null);

  return c.json({ ok: true });
});

// ------------------------------------------------------------
// ④ 读取满意度（聚合，不返回 submitter_id）
// GET /api/care/satisfaction?relationship_id=xxx
// ------------------------------------------------------------
app.get('/api/care/satisfaction', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const relationship_id = c.req.query('relationship_id');
  if (!relationship_id) return c.json({ error: 'missing_relationship_id' }, 400);

  const DB = c.env.DB;

  const rel = await DB.prepare(
    `SELECT caregiver_id, client_id FROM care_relationships WHERE id = ?`
  ).bind(relationship_id).first<Record<string, any>>();
  if (!rel) return c.json({ error: 'relationship_not_found' }, 404);

  // 只有护理员、被护理者、已核验家属能看
  let allowed = (me === rel.caregiver_id || me === rel.client_id);
  if (!allowed) {
    const link = await DB.prepare(
      `SELECT 1 FROM care_family_links
       WHERE client_id = ? AND family_id = ? AND verified = 1`
    ).bind(rel.client_id, me).first<Record<string, any>>();
    allowed = !!link;
  }
  if (!allowed) return c.json({ error: 'forbidden' }, 403);

  const rows = await DB.prepare(
    `SELECT submitter_role, score, tags, submitted_at, confirmed_at
     FROM care_satisfaction
     WHERE relationship_id = ? AND confirmed_at IS NOT NULL
     ORDER BY submitted_at DESC`
  ).bind(relationship_id).all<Record<string, any>>();

  const list = rows.results ?? [];
  const scored = list.filter(r => r.score !== null);
  const avg = scored.length
    ? scored.reduce((s, r) => s + r.score, 0) / scored.length
    : null;

  return c.json({
    relationship_id,
    count: list.length,
    avg_score: avg === null ? null : Math.round(avg * 100) / 100,
    items: list.map(r => ({
      role: r.submitter_role,
      score: r.score,
      tags: r.tags ? JSON.parse(r.tags) : [],
      submitted_at: r.submitted_at,
    })),
  });
});

// ============================================================
// ⑤ 冷静期回填（Workers Cron）
// 在 wrangler.toml 加：
//   [triggers]
//   crons = ["*/10 * * * *"]
// 在 Worker 的 scheduled handler 里调用：
// ============================================================
//
// async scheduled(event, env, ctx) {
//   await env.DB.prepare(
//     `UPDATE care_satisfaction
//      SET confirmed_at = datetime('now')
//      WHERE confirmed_at IS NULL
//        AND submitted_at <= datetime('now', '-24 hours')`
//   ).run();
// }
//
// ============================================================

// ============================================================
// P1-1 档案页聚合查询
// 把关系、记录、满意度汇总成可展示的档案
//
// 核心原则：只展示聚合指标，不展示被护理者的任何身份信息或健康明细
// ============================================================

/** 服务天数：含首尾。active 关系算到今天 */
const REL_DAYS_SQL = `
  CASE WHEN ended_at IS NOT NULL
       THEN CAST(julianday(ended_at) - julianday(started_at) AS INTEGER) + 1
       ELSE CAST(julianday('now') - julianday(started_at) AS INTEGER) + 1
  END`;

// 五张记录表统一成 (client_id, recorded_by, record_date) 视图
const RECORD_UNION_SQL = `
  SELECT user_id AS client_id, recorded_by, record_date FROM diary_texts    WHERE recorded_by IS NOT NULL
  UNION ALL
  SELECT user_id AS client_id, recorded_by, record_date FROM living_records WHERE recorded_by IS NOT NULL
  UNION ALL
  SELECT user_id AS client_id, recorded_by, record_date FROM vital_records  WHERE recorded_by IS NOT NULL
  UNION ALL
  SELECT user_id AS client_id, recorded_by, log_date AS record_date FROM diet_logs WHERE recorded_by IS NOT NULL
  UNION ALL
  SELECT user_id AS client_id, recorded_by, record_date FROM symptom_records WHERE recorded_by IS NOT NULL
`;

// ------------------------------------------------------------
// ② 本人档案（含 pending 关系与未过冷静期的评价）
// GET /api/care/profile/me
// ------------------------------------------------------------
app.get('/api/care/profile/me', async (c) => {
  const me = c.get('user')?.sub;
  if (!me) return c.json({ error: 'unauthorized' }, 401);

  const DB = c.env.DB;

  // pending 关系（等待自己确认的）
  const pending = await DB.prepare(
    `SELECT r.id, r.client_id, r.started_at, r.created_at, u.nickname AS client_nickname
     FROM care_relationships r
     LEFT JOIN users u ON u.id = r.client_id
     WHERE r.caregiver_id = ? AND r.status = 'pending'
     ORDER BY r.created_at DESC`
  ).bind(me).all<Record<string, any>>();

  // 未过冷静期的评价（自己提交的，可撤回）
  const cooling = await DB.prepare(
    `SELECT id, relationship_id, score, tags, submitted_at
     FROM care_satisfaction
     WHERE submitter_id = ? AND confirmed_at IS NULL
     ORDER BY submitted_at DESC`
  ).bind(me).all<Record<string, any>>();

  return c.json({
    pending_relationships: pending.results ?? [],
    cooling_satisfactions: (cooling.results ?? []).map(r => ({
      ...r,
      tags: r.tags ? JSON.parse(r.tags) : [],
    })),
  });
});


// ------------------------------------------------------------
// ① 公开档案（任何人可看，不含身份信息）
// GET /api/care/profile/:caregiver_id
// ------------------------------------------------------------
app.get('/api/care/profile/:caregiver_id', async (c) => {
  const caregiverId = c.req.param('caregiver_id');
  const DB = c.env.DB;

  // --- 基本信息 ---
  const user = await DB.prepare(
    `SELECT id, nickname, display_name FROM users WHERE id = ?`
  ).bind(caregiverId).first<Record<string, any>>();

  if (!user) return c.json({ error: 'not_found' }, 404);

  // --- 关系与天数 ---
  const rels = await DB.prepare(
    `SELECT id, client_id, started_at, ended_at, status,
            ${REL_DAYS_SQL} AS days
     FROM care_relationships
     WHERE caregiver_id = ? AND status IN ('active','ended')
     ORDER BY started_at DESC`
  ).bind(caregiverId).all<Record<string, any>>();

  const relList = rels.results ?? [];

  // --- 每条关系的记录天数 ---
  const recs = await DB.prepare(
    `SELECT r.id AS relationship_id,
            count(DISTINCT d.record_date) AS recorded_days
     FROM care_relationships r
     LEFT JOIN (${RECORD_UNION_SQL}) d
       ON d.client_id = r.client_id
      AND d.recorded_by = r.caregiver_id
      AND d.record_date BETWEEN r.started_at AND COALESCE(r.ended_at, date('now'))
     WHERE r.caregiver_id = ? AND r.status IN ('active','ended')
     GROUP BY r.id`
  ).bind(caregiverId).all<Record<string, any>>();

  const recMap = new Map((recs.results ?? []).map(r => [r.relationship_id, r.recorded_days]));

  // --- 满意度（只算 confirmed）---
  const sats = await DB.prepare(
    `SELECT relationship_id, count(*) AS review_count, avg(score) AS avg_score
     FROM care_satisfaction
     WHERE confirmed_at IS NOT NULL
       AND relationship_id IN (
         SELECT id FROM care_relationships WHERE caregiver_id = ?
       )
     GROUP BY relationship_id`
  ).bind(caregiverId).all<Record<string, any>>();

  const satMap = new Map((sats.results ?? []).map(r => [r.relationship_id, r]));

  // --- 标签频次 ---
  let tagFreq: any[] = [];
  try {
    const tags = await DB.prepare(
      `SELECT t.value AS tag, count(*) AS n
       FROM care_satisfaction s, json_each(s.tags) t
       WHERE s.confirmed_at IS NOT NULL
         AND s.relationship_id IN (
           SELECT id FROM care_relationships WHERE caregiver_id = ?
         )
       GROUP BY t.value
       ORDER BY n DESC`
    ).bind(caregiverId).all<Record<string, any>>();
    tagFreq = tags.results ?? [];
  } catch (_) {
    // JSON1 不可用时降级：在 JS 里统计
    const raw = await DB.prepare(
      `SELECT tags FROM care_satisfaction
       WHERE confirmed_at IS NOT NULL
         AND relationship_id IN (SELECT id FROM care_relationships WHERE caregiver_id = ?)`
    ).bind(caregiverId).all<Record<string, any>>();
    const counter = new Map<string, number>();
    for (const r of (raw.results ?? [])) {
      try {
        for (const t of JSON.parse(r.tags || '[]')) {
          counter.set(t, (counter.get(t) ?? 0) + 1);
        }
      } catch (_) {}
    }
    tagFreq = [...counter.entries()]
      .map(([tag, n]) => ({ tag, n }))
      .sort((a, b) => b.n - a.n);
  }

  // --- 汇总 ---
  const clientsServed = new Set(relList.map(r => r.client_id)).size;
  const totalDays = relList.reduce((s, r) => s + (r.days ?? 0), 0);
  const totalRecordedDays = relList.reduce((s, r) => s + (recMap.get(r.id) ?? 0), 0);
  const reviewCount = [...satMap.values()].reduce((s, r) => s + r.review_count, 0);
  const scored = [...satMap.values()].filter(r => r.avg_score !== null);
  const weightedScore = scored.length
    ? scored.reduce((s, r) => s + r.avg_score * r.review_count, 0) /
      scored.reduce((s, r) => s + r.review_count, 0)
    : null;

  // --- 逐条关系（不含 client_id）---
  const allRelationships = relList.map(r => {
    const recorded = recMap.get(r.id) ?? 0;
    const sat = satMap.get(r.id);
    return {
      id: r.id,
      started_at: r.started_at,
      ended_at: r.ended_at,
      status: r.status,
      days: r.days,
      recorded_days: recorded,
      completeness_pct: r.days > 0 ? Math.round((recorded / r.days) * 1000) / 10 : 0,
      review_count: sat?.review_count ?? 0,
      avg_score: sat?.avg_score !== undefined && sat?.avg_score !== null
        ? Math.round(sat.avg_score * 100) / 100
        : null,
    };
  });

  // --- k-匿名门槛（船长裁定）---
  // 逐条明细虽不含 client_id，但"日期区间+天数+完整度"对只服务过 1 人的
  // 护理员就是在描述那一个人。服务人数 < 3 时隐藏逐条明细，只留汇总。
  const MIN_CLIENTS_FOR_DETAIL = 3;
  const showDetail = clientsServed >= MIN_CLIENTS_FOR_DETAIL;
  const relationships = showDetail ? allRelationships : [];

  return c.json({
    caregiver: {
      id: user.id,
      display_name: user.display_name || user.nickname || '护理员',
    },
    stats: {
      clients_served: clientsServed,
      relationship_count: relList.length,
      total_person_days: totalDays,
      recorded_days: totalRecordedDays,
      completeness_pct: totalDays > 0
        ? Math.round((totalRecordedDays / totalDays) * 1000) / 10
        : 0,
      review_count: reviewCount,
      avg_score: weightedScore !== null ? Math.round(weightedScore * 100) / 100 : null,
      tag_frequency: tagFreq,
    },
    relationships,
    detail_hidden: !showDetail,
    detail_hidden_reason: showDetail ? null
      : `服务人数少于 ${MIN_CLIENTS_FOR_DETAIL} 人，逐条明细不展示`,
    disclaimer:
      '本档案为过程记录存证，不构成职业资质认证。自述内容未经平台核验，' +
      '满意度由被护理者或其家属提交。平台不提供信用评分，雇佣决策请自行判断。',
  });
});

// ------------------------------------------------------------
// ③ 档案摘要卡片（列表页用，轻量）
// GET /api/care/profiles?limit=20&offset=0
// ------------------------------------------------------------
app.get('/api/care/profiles', async (c) => {
  const limit = safeLimit(c.req.query('limit'), 20, 50);
  const offset = safeOffset(c.req.query('offset'));
  const DB = c.env.DB;

  const rows = await DB.prepare(
    `SELECT
       r.caregiver_id,
       u.nickname,
       u.display_name,
       count(DISTINCT r.client_id) AS clients_served,
       sum(${REL_DAYS_SQL}) AS total_person_days,
       (SELECT count(*) FROM care_satisfaction s
        WHERE s.confirmed_at IS NOT NULL
          AND s.relationship_id IN (
            SELECT id FROM care_relationships WHERE caregiver_id = r.caregiver_id
          )) AS review_count
     FROM care_relationships r
     LEFT JOIN users u ON u.id = r.caregiver_id
     WHERE r.status IN ('active','ended')
     GROUP BY r.caregiver_id
     HAVING total_person_days > 0
     ORDER BY total_person_days DESC
     LIMIT ? OFFSET ?`
  ).bind(limit, offset).all<Record<string, any>>();

  return c.json({ profiles: rows.results ?? [], limit, offset });
});

// ============================================================
// 性能说明
// ============================================================
//
// 公开档案端点每次要跑 4–5 条查询，其中"记录天数"那条要扫五张表的 UNION。
// 数据量小时没问题，但档案页是高频访问，建议加缓存：
//
// 方案 A（推荐）：Workers KV 缓存 5 分钟
//   const key = `care:profile:${caregiverId}`;
//   const cached = await c.env.KV.get(key, 'json');
//   if (cached) return c.json(cached);
//   ... 计算 ...
//   await c.env.KV.put(key, JSON.stringify(result), { expirationTtl: 300 });
//
// 方案 B：写入时失效
//   在 care.record.create / satisfaction.submit / relationship.accept 后
//   await c.env.KV.delete(`care:profile:${caregiverId}`);
//
// 建议 A + B 结合：读时缓存，写时失效。
//
// ============================================================
// 隐私说明
// ============================================================
//
// 公开档案返回的 relationships 数组里没有 client_id，只有：
//   id（关系 ID，不透明）、started_at、ended_at、days、
//   recorded_days、completeness_pct、review_count、avg_score
//
// 这些是聚合指标，不含任何健康数据、不含被护理者身份。
//
// 但要注意：如果某位护理员只服务过 1 个人，那"服务 1 人、420 天、
// 完整度 96%"实际上就是在描述那一个人的情况。虽然不涉及健康明细，
// 但仍是关于特定个人的元信息。
//
// k-匿名门槛已启用（船长裁定）：clientsServed < 3 时隐藏 relationships 逐条明细，
// 只返回汇总，并附 detail_hidden / detail_hidden_reason。见档案端点返回处。
//
// ============================================================

/* ===== END CARE APIs ===== */

// 管理员界面：全局 /api/* 中间件已完成 Origin 校验与登录态，adminApp 内实查库内 role
app.route('/api/admin', adminApp);

app.all('*', async (c) => {
  return c.env.ASSETS.fetch(c.req.raw);
});

/**
 * Workers Cron：冷静期回填。
 * 每 10 分钟把 submitted_at 满 24h、尚未确认的评价补上 confirmed_at，
 * 使其计入护理档案。必须挂在 default export 上（fetch + scheduled），
 * 不能是独立函数——否则 Cloudflare 不会触发。
 */
async function scheduledBackfillConfirmed(env: Env): Promise<void> {
  await env.DB.prepare(
    `UPDATE care_satisfaction
     SET confirmed_at = datetime('now')
     WHERE confirmed_at IS NULL
       AND submitted_at <= datetime('now', '-24 hours')`,
  ).run();
}

export default {
  fetch: app.fetch.bind(app),
  scheduled: async (_event: ScheduledEvent, env: Env, _ctx: ExecutionContext): Promise<void> => {
    await scheduledBackfillConfirmed(env);
  },
};
