
function normalizeRuleUrl(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    if (parsed.hostname.toLowerCase() === "rules.mystnn.cc") {
      parsed.hostname = "rules.mystnn.ccwu.cc";
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

const headers = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store"
};

const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...headers, ...extra }
  });

const randomToken = (bytes = 32) => {
  const data = new Uint8Array(bytes);
  crypto.getRandomValues(data);
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
};

const sha256 = async value => {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash), b =>
    b.toString(16).padStart(2, "0")
  ).join("");
};

const cookieValue = (request, name) => {
  const item = (request.headers.get("Cookie") || "")
    .split(";")
    .map(v => v.trim())
    .find(v => v.startsWith(name + "="));

  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
};

const cookie = (name, value, maxAge) =>
  `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;

const validEmail = email =>
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;

const passwordValid = password =>
  typeof password === "string" && password.length >= 10 && password.length <= 128;

const hexToBytes = hex => {
  const result = new Uint8Array(hex.length / 2);
  for (let i = 0; i < result.length; i++) {
    result[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return result;
};

const bytesToHex = bytes =>
  Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");

const PASSWORD_HASH_ITERATIONS = 100000;

async function hashPassword(password) {
  const iterations = PASSWORD_HASH_ITERATIONS;
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${iterations}$${bytesToHex(salt)}$${bytesToHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const parts = String(stored || "").split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;

    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) {
      return false;
    }

    const salt = hexToBytes(parts[2]);
    const expected = hexToBytes(parts[3]);

    if (salt.length !== 16 || expected.length !== 32) return false;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations,
        hash: "SHA-256"
      },
      key,
      256
    );

    const actual = new Uint8Array(bits);
    let difference = 0;

    for (let i = 0; i < expected.length; i++) {
      difference |= actual[i] ^ expected[i];
    }

    return difference === 0;
  } catch {
    return false;
  }
}

async function initDB(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS daily_usage (
      usage_date TEXT NOT NULL,
      identity_hash TEXT NOT NULL,
      count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (usage_date, identity_hash)
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS user_settings (
      user_id TEXT PRIMARY KEY,
      settings TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS email_verification_codes (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS user_sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `).run();
}

async function verifyEmailCode(db, email, code) {
  const record = await db.prepare(`
    SELECT * FROM email_verification_codes
    WHERE email = ?
      AND datetime(expires_at) > datetime('now')
    ORDER BY created_at DESC
    LIMIT 1
  `).bind(email).first();

  if (!record || record.attempts >= 5) {
    return { ok: false, error: "验证码无效或已过期" };
  }

  const codeHash = await sha256(email + ":" + code);

  if (codeHash !== record.code_hash) {
    await db.prepare(`
      UPDATE email_verification_codes
      SET attempts = attempts + 1
      WHERE id = ?
    `).bind(record.id).run();

    return { ok: false, error: "验证码错误" };
  }

  return { ok: true };
}

async function createSession(db, userId, now, remember = true) {
  const token = randomToken(32);
  const tokenHash = await sha256(token);
  const maxAge = remember ? 7776000 : 2592000;
  const days = remember ? 90 : 30;

  await db.prepare(`
    INSERT INTO user_sessions
    (id, user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, ?, datetime('now', ?), ?)
  `).bind(
    crypto.randomUUID(),
    userId,
    tokenHash,
    `+${days} days`,
    now
  ).run();

  return { token, maxAge };
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\/?/, "").replace(/\/$/, "");
  const method = request.method;
  const now = new Date().toISOString();
  const today = now.slice(0, 10);

  if (!env.DB) {
    return json({ error: "Database binding DB is missing" }, 503);
  }

  if (method !== "GET" && method !== "HEAD") {
    const origin = request.headers.get("Origin");
    if (!origin || origin !== url.origin) {
      return json({ error: "Invalid request origin" }, 403);
    }
  }

  try {
    await initDB(env.DB);

    let guestId = cookieValue(request, "acl_guest");
    const newGuestCookie = !guestId;

    if (!guestId) guestId = randomToken(24);

    const sessionToken = cookieValue(request, "acl_session");
    let user = null;

    if (sessionToken) {
      const tokenHash = await sha256(sessionToken);

      const session = await env.DB.prepare(`
        SELECT users.id, users.email, users.status
        FROM user_sessions
        JOIN users ON users.id = user_sessions.user_id
        WHERE user_sessions.token_hash = ?
          AND datetime(user_sessions.expires_at) > datetime('now')
      `).bind(tokenHash).first();

      if (session && session.status !== "disabled") {
        user = session;
      }
    }

    const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
    const isAdmin = !!(
      user &&
      adminEmail &&
      String(user.email || "").trim().toLowerCase() === adminEmail
    );

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const identity = user
      ? "user:" + user.id
      : "guest:" + await sha256(ip + ":" + guestId);

    const limit = user ? 100 : 5;

    const extraCookie = newGuestCookie
      ? { "set-cookie": cookie("acl_guest", guestId, 31536000) }
      : {};

    const getUsage = async () => {
      const row = await env.DB.prepare(`
        SELECT count FROM daily_usage
        WHERE usage_date = ? AND identity_hash = ?
      `).bind(today, identity).first();

      const used = row ? row.count : 0;

      return {
        used,
        limit,
        remaining: Math.max(0, limit - used)
      };
    };

    // 管理员：用户列表及转换次数
    if (path === "admin/users" && method === "GET") {
      if (!user) return json({ error: "请先登录" }, 401);
      if (!isAdmin) return json({ error: "无管理员权限" }, 403);

      const result = await env.DB.prepare(`
        SELECT
          users.id,
          users.email,
          users.status,
          users.created_at,
          users.last_login_at,
          COUNT(conversion_logs.id) AS conversion_count
        FROM users
        LEFT JOIN conversion_logs
          ON conversion_logs.user_id = users.id
        GROUP BY
          users.id,
          users.email,
          users.status,
          users.created_at,
          users.last_login_at
        ORDER BY users.created_at DESC
      `).all();

      return json({
        success: true,
        users: result.results || []
      });
    }

    // 管理员：启用或禁用用户
    const statusMatch = path.match(/^admin\/users\/([^/]+)\/status$/);

    if (statusMatch && method === "POST") {
      if (!user) return json({ error: "请先登录" }, 401);
      if (!isAdmin) return json({ error: "无管理员权限" }, 403);

      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "请求内容格式错误" }, 400);
      }

      const status = body.status;
      if (status !== "active" && status !== "disabled") {
        return json({ error: "用户状态无效" }, 400);
      }

      let targetId;
      try {
        targetId = decodeURIComponent(statusMatch[1]);
      } catch {
        return json({ error: "用户ID无效" }, 400);
      }

      const target = await env.DB.prepare(`
        SELECT id, email, status FROM users WHERE id = ?
      `).bind(targetId).first();

      if (!target) return json({ error: "用户不存在" }, 404);

      if (
        String(target.email || "").trim().toLowerCase() === adminEmail &&
        status === "disabled"
      ) {
        return json({ error: "不能禁用管理员账号" }, 403);
      }

      await env.DB.prepare(`
        UPDATE users
        SET status = ?, updated_at = ?
        WHERE id = ?
      `).bind(status, now, targetId).run();

      if (status === "disabled") {
        await env.DB.prepare(`
          DELETE FROM user_sessions WHERE user_id = ?
        `).bind(targetId).run();
      }

      return json({
        success: true,
        id: targetId,
        status
      });
    }

    // 发送邮箱验证码
    if (path === "auth/send-code" && method === "POST") {
      if (!env.BREVO_API_KEY) {
        return json({ error: "Email service is not configured" }, 503);
      }

      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();

      if (!validEmail(email)) {
        return json({ error: "请输入有效邮箱地址" }, 400);
      }

      const recent = await env.DB.prepare(`
        SELECT COUNT(*) AS count
        FROM email_verification_codes
        WHERE email = ?
          AND datetime(created_at) > datetime('now', '-60 seconds')
      `).bind(email).first();

      if (recent.count >= 1) {
        return json({ error: "请稍后再获取验证码" }, 429);
      }

      const daily = await env.DB.prepare(`
        SELECT COUNT(*) AS count
        FROM email_verification_codes
        WHERE email = ? AND date(created_at) = date('now')
      `).bind(email).first();

      if (daily.count >= 5) {
        return json({ error: "该邮箱今天获取验证码次数已达上限" }, 429);
      }

      const code = String(
        crypto.getRandomValues(new Uint32Array(1))[0] % 1000000
      ).padStart(6, "0");

      const codeHash = await sha256(email + ":" + code);

      await env.DB.prepare(`
        DELETE FROM email_verification_codes
        WHERE email = ? AND datetime(expires_at) <= datetime('now')
      `).bind(email).run();

      await env.DB.prepare(`
        INSERT INTO email_verification_codes
        (id, email, code_hash, expires_at, attempts, created_at)
        VALUES (?, ?, ?, datetime('now', '+5 minutes'), 0, ?)
      `).bind(crypto.randomUUID(), email, codeHash, now).run();

      const mail = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          "accept": "application/json",
          "api-key": env.BREVO_API_KEY,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          sender: {
            name: "ACL4SSR Panel",
            email: "no-reply@mail.mystnn.ccwu.cc"
          },
          to: [{ email }],
          subject: "ACL4SSR Panel 登录验证码",
          textContent: `你的验证码是：${code}，5分钟内有效。请勿向任何人透露此验证码。`
        })
      });

      if (!mail.ok) {
        await env.DB.prepare(`
          DELETE FROM email_verification_codes WHERE email = ?
        `).bind(email).run();

        return json({ error: "验证码发送失败，请稍后重试" }, 502);
      }

      return json(
        { success: true, message: "验证码已发送" },
        200,
        extraCookie
      );
    }

    // 注册：邮箱验证码 + 设置密码
    if (path === "auth/register" && method === "POST") {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.code || "").trim();
      const password = body.password;

      if (!validEmail(email) || !/^\d{6}$/.test(code)) {
        return json({ error: "邮箱或验证码格式不正确" }, 400);
      }

      if (!passwordValid(password)) {
        return json({ error: "密码长度须为10至128位" }, 400);
      }

      const checked = await verifyEmailCode(env.DB, email, code);
      if (!checked.ok) {
        return json({ error: checked.error }, 400);
      }

      const existing = await env.DB.prepare(`
        SELECT id, email, status, password_hash
        FROM users WHERE email = ?
      `).bind(email).first();

      if (existing && existing.status === "disabled") {
        return json({ error: "该账户已被停用" }, 403);
      }

      if (existing && existing.password_hash) {
        return json({ error: "该邮箱已经注册，请直接登录或找回密码" }, 409);
      }

      let passwordHash;
      try {
        passwordHash = await hashPassword(password);
      } catch (error) {
        console.error("password hash failed during registration", error);
        return json({ error: "密码处理失败，请稍后重试" }, 503);
      }

      let userId;

      if (existing) {
        userId = existing.id;

        await env.DB.prepare(`
          UPDATE users
          SET password_hash = ?, updated_at = ?
          WHERE id = ?
        `).bind(passwordHash, now, userId).run();
      } else {
        userId = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO users
          (id, email, status, password_hash, created_at, updated_at)
          VALUES (?, ?, 'active', ?, ?, ?)
        `).bind(userId, email, passwordHash, now, now).run();
      }

      await env.DB.prepare(`
        UPDATE users
        SET last_login_at = ?, updated_at = ?
        WHERE id = ?
      `).bind(now, now, userId).run();

      await env.DB.prepare(`
        DELETE FROM email_verification_codes WHERE email = ?
      `).bind(email).run();

      const session = await createSession(env.DB, userId, now, true);

      return json({
        success: true,
        user: { id: userId, email },
        limit: 100
      }, 200, {
        "set-cookie": cookie("acl_session", session.token, session.maxAge)
      });
    }

    // 邮箱 + 密码登录
    if (path === "auth/login" && method === "POST") {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const password = body.password;
      const remember = body.remember !== false;

      if (!validEmail(email) || typeof password !== "string" || !password) {
        return json({ error: "请输入正确的邮箱和密码" }, 400);
      }

      const existing = await env.DB.prepare(`
        SELECT id, email, status, password_hash
        FROM users WHERE email = ?
      `).bind(email).first();

      if (existing && existing.status === "disabled") {
        return json({ error: "该账户已被停用" }, 403);
      }

      if (!existing || !existing.password_hash) {
        return json({ error: "邮箱或密码错误" }, 401);
      }

      const valid = await verifyPassword(password, existing.password_hash);

      if (!valid) {
        return json({ error: "邮箱或密码错误" }, 401);
      }

      await env.DB.prepare(`
        UPDATE users
        SET last_login_at = ?, updated_at = ?
        WHERE id = ?
      `).bind(now, now, existing.id).run();

      const session = await createSession(
        env.DB,
        existing.id,
        now,
        remember
      );

      return json({
        success: true,
        user: {
          id: existing.id,
          email: existing.email
        },
        limit: 100
      }, 200, {
        "set-cookie": cookie(
          "acl_session",
          session.token,
          session.maxAge
        )
      });
    }

    // 忘记密码：邮箱验证码重设
    if (path === "auth/reset-password" && method === "POST") {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.code || "").trim();
      const password = body.password;

      if (!validEmail(email) || !/^\d{6}$/.test(code)) {
        return json({ error: "邮箱或验证码格式不正确" }, 400);
      }

      if (!passwordValid(password)) {
        return json({ error: "新密码长度须为10至128位" }, 400);
      }

      const checked = await verifyEmailCode(env.DB, email, code);
      if (!checked.ok) {
        return json({ error: checked.error }, 400);
      }

      const existing = await env.DB.prepare(`
        SELECT id, status FROM users WHERE email = ?
      `).bind(email).first();

      if (!existing) {
        return json({ error: "该邮箱尚未注册" }, 404);
      }

      if (existing.status === "disabled") {
        return json({ error: "该账户已被停用" }, 403);
      }

      let passwordHash;
      try {
        passwordHash = await hashPassword(password);
      } catch (error) {
        console.error("password hash failed during reset", error);
        return json({ error: "密码处理失败，请稍后重试" }, 503);
      }

      await env.DB.prepare(`
        UPDATE users
        SET password_hash = ?, updated_at = ?
        WHERE id = ?
      `).bind(passwordHash, now, existing.id).run();

      await env.DB.prepare(`
        DELETE FROM user_sessions WHERE user_id = ?
      `).bind(existing.id).run();

      await env.DB.prepare(`
        DELETE FROM email_verification_codes WHERE email = ?
      `).bind(email).run();

      return json({ success: true, message: "密码重设成功，请重新登录" }, 200, {
        "set-cookie": cookie("acl_session", "", 0)
      });
    }

    // 兼容原来的邮箱验证码登录
    if (path === "auth/verify" && method === "POST") {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.code || "").trim();

      if (!validEmail(email) || !/^\d{6}$/.test(code)) {
        return json({ error: "邮箱或验证码格式不正确" }, 400);
      }

      const checked = await verifyEmailCode(env.DB, email, code);
      if (!checked.ok) {
        return json({ error: checked.error }, 400);
      }

      let existing = await env.DB.prepare(`
        SELECT id, email, status FROM users WHERE email = ?
      `).bind(email).first();

      if (existing && existing.status === "disabled") {
        return json({ error: "该账户已被停用" }, 403);
      }

      if (!existing) {
        const userId = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO users (id, email, status, created_at, updated_at)
          VALUES (?, ?, 'active', ?, ?)
        `).bind(userId, email, now, now).run();

        existing = {
          id: userId,
          email,
          status: "active"
        };
      }

      await env.DB.prepare(`
        UPDATE users
        SET last_login_at = ?, updated_at = ?
        WHERE id = ?
      `).bind(now, now, existing.id).run();

      await env.DB.prepare(`
        DELETE FROM email_verification_codes WHERE email = ?
      `).bind(email).run();

      const session = await createSession(
        env.DB,
        existing.id,
        now,
        true
      );

      return json({
        success: true,
        user: {
          id: existing.id,
          email: existing.email
        },
        limit: 100
      }, 200, {
        "set-cookie": cookie(
          "acl_session",
          session.token,
          session.maxAge
        )
      });
    }

    if (path === "auth/me" && method === "GET") {
      return json({
        authenticated: !!user,
        user: user ? { id: user.id, email: user.email } : null,
        usage: await getUsage()
      }, 200, extraCookie);
    }

    if (path === "auth/logout" && method === "POST") {
      if (sessionToken) {
        await env.DB.prepare(`
          DELETE FROM user_sessions WHERE token_hash = ?
        `).bind(await sha256(sessionToken)).run();
      }

      return json({ success: true }, 200, {
        "set-cookie": cookie("acl_session", "", 0)
      });
    }

    if (path === "usage" && method === "GET") {
      return json({
        authenticated: !!user,
        usage: await getUsage()
      }, 200, extraCookie);
    }

    if (path === "usage/consume" && method === "POST") {
      const body = await request.json().catch(() => ({}));

      const result = await env.DB.prepare(`
        INSERT INTO daily_usage (usage_date, identity_hash, count)
        VALUES (?, ?, 1)
        ON CONFLICT(usage_date, identity_hash)
        DO UPDATE SET count = count + 1
        WHERE count < ?
        RETURNING count
      `).bind(today, identity, limit).first();

      if (!result) {
        return json({
          error: user
            ? "今日转换额度已用完"
            : "游客每日可转换5次，请登录获取更高额度",
          usage: await getUsage()
        }, 429, extraCookie);
      }

      await env.DB.prepare(`
        INSERT INTO conversion_logs
        (id, user_id, client_type, template_id, status, created_at)
        VALUES (?, ?, ?, ?, 'success', ?)
      `).bind(
        crypto.randomUUID(),
        user ? user.id : null,
        String(body.client_type || "unknown").slice(0, 40),
        String(body.template_id || "").slice(0, 100),
        now
      ).run();

      return json({
        success: true,
        usage: await getUsage()
      }, 200, extraCookie);
    }

    if (path === "history" && method === "GET") {
      if (!user) return json({ error: "请先登录" }, 401);

      const result = await env.DB.prepare(`
        SELECT id, client_type, template_id, status, created_at
        FROM conversion_logs
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT 100
      `).bind(user.id).all();

      return json({ records: result.results || [] });
    }

    if (path === "settings" && method === "GET") {
      if (!user) return json({ error: "请先登录" }, 401);

      const row = await env.DB.prepare(`
        SELECT settings FROM user_settings WHERE user_id = ?
      `).bind(user.id).first();

      let settings = {};

      try {
        settings = row ? JSON.parse(row.settings) : {};
      } catch {}

      if (typeof settings.defaultConfig === "string" && settings.defaultConfig.trim()) {
        const normalizedDefaultConfig = normalizeRuleUrl(settings.defaultConfig);
        if (normalizedDefaultConfig) {
          settings.defaultConfig = normalizedDefaultConfig;
        }
      }

      return json({ settings });
    }

    if (path === "settings" && method === "PUT") {
      if (!user) return json({ error: "请先登录" }, 401);

      const body = await request.json();

      if (!body.settings || typeof body.settings !== "object" || Array.isArray(body.settings)) {
        return json({ error: "设置内容格式无效" }, 400);
      }

      const normalizedSettings = { ...body.settings };

      if (normalizedSettings.defaultConfig !== undefined) {
        const normalizedDefaultConfig = normalizeRuleUrl(normalizedSettings.defaultConfig);

        if (!normalizedDefaultConfig) {
          return json({ error: "默认规则模板地址无效" }, 400);
        }

        normalizedSettings.defaultConfig = normalizedDefaultConfig;
      }

      const settings = JSON.stringify(normalizedSettings);

      if (settings.length > 10000) {
        return json({ error: "设置内容过大" }, 400);
      }

      await env.DB.prepare(`
        INSERT INTO user_settings (user_id, settings, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(user_id)
        DO UPDATE SET
          settings = excluded.settings,
          updated_at = excluded.updated_at
      `).bind(user.id, settings, now).run();

      return json({ success: true });
    }

    return json({ error: "Not found" }, 404);
  } catch (error) {
    return json({ error: "服务器内部错误" }, 500);
  }
}
