
const ACCESS_TEAM = "misty-heart-6848.cloudflareaccess.com";
const ACCESS_AUD = "fb6f133fa5fa0f8add5aaf7f94441143f309dc2d91e2839282ffef66da3d3fc9";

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

function validateServiceUrl(key, value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== "https:") return null;

    if (key === "rules_base_url") {
      if (parsed.hostname.toLowerCase() !== "rules.mystnn.ccwu.cc") return null;
      parsed.pathname = parsed.pathname.replace(/\/$/, "");
      parsed.search = "";
      parsed.hash = "";
      return parsed.toString().replace(/\/$/, "");
    }

    if (key === "converter_url") {
      if (!["subc.mystnn.ccwu.cc", "subce.mystnn.ccwu.cc"].includes(parsed.hostname.toLowerCase())) return null;
      if (parsed.pathname !== "/sub") return null;
      parsed.search = "";
      parsed.hash = "";
      return parsed.toString();
    }

    return null;
  } catch {
    return null;
  }
}

let accessKeysCache = null;
let accessKeysExpiry = 0;

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, ch => ch.charCodeAt(0));
}

function decodeJwtPart(value) {
  return JSON.parse(new TextDecoder().decode(decodeBase64Url(value)));
}

async function verifyAccessIdentity(request, env) {
  const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
  if (!adminEmail) return null;

  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) return null;

  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const header = decodeJwtPart(parts[0]);
    const claims = decodeJwtPart(parts[1]);

    if (header.alg !== "RS256" || !header.kid) return null;

    const now = Math.floor(Date.now() / 1000);
    const issuer = "https://" + ACCESS_TEAM;
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];

    if (
      claims.iss !== issuer ||
      !audiences.includes(ACCESS_AUD) ||
      !Number.isFinite(claims.exp) ||
      claims.exp <= now ||
      (claims.nbf && claims.nbf > now + 60)
    ) return null;

    if (!accessKeysCache || Date.now() > accessKeysExpiry) {
      const response = await fetch(issuer + "/cdn-cgi/access/certs");
      if (!response.ok) return null;
      accessKeysCache = await response.json();
      accessKeysExpiry = Date.now() + 5 * 60 * 1000;
    }

    const jwk = (accessKeysCache.keys || []).find(key => key.kid === header.kid);
    if (!jwk) {
      accessKeysCache = null;
      return null;
    }

    const publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      decodeBase64Url(parts[2]),
      new TextEncoder().encode(parts[0] + "." + parts[1])
    );

    if (!valid) return null;

    const email = String(claims.email || "").trim().toLowerCase();
    if (email !== adminEmail) return null;

    return { email };
  } catch (error) {
    return null;
  }
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/admin\/api\/?/, "");
  const method = request.method;

  const headers = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  };

  const json = (data, status = 200) =>
    new Response(JSON.stringify(data), { status, headers });

  if (!env.DB) {
    return json({ error: "Database binding DB is missing" }, 503);
  }

  const accessUser = await verifyAccessIdentity(request, env);

  if (!accessUser) {
    return json({
      error: "Cloudflare Access authentication required"
    }, 401);
  }

  try {
    if (method === "GET" && path === "dashboard") {
      const [users, today, total, templates] = await Promise.all([
        env.DB.prepare(
          "SELECT COUNT(*) AS count FROM users"
        ).first(),
        env.DB.prepare(
          "SELECT COUNT(*) AS count FROM conversion_logs WHERE date(created_at)=date('now')"
        ).first(),
        env.DB.prepare(
          "SELECT COUNT(*) AS count FROM conversion_logs"
        ).first(),
        env.DB.prepare(
          "SELECT COUNT(*) AS count FROM rule_templates WHERE enabled=1"
        ).first()
      ]);

      return json({
        users: users.count,
        today: today.count,
        total: total.count,
        templates: templates.count
      });
    }

    // 用户列表：附带最近登录和转换次数
    if (method === "GET" && path === "users") {
      const { results } = await env.DB.prepare(`
        SELECT
          u.id,
          u.email,
          u.status,
          u.created_at,
          u.last_login_at,
          (
            SELECT COUNT(*)
            FROM conversion_logs c
            WHERE c.user_id = u.id
          ) AS conversion_count
        FROM users u
        ORDER BY u.created_at DESC
        LIMIT 200
      `).all();

      return json({ users: results });
    }

    // 启用或禁用用户
    const statusMatch = path.match(/^users\/([^/]+)\/status$/);

    if (method === "POST" && statusMatch) {
      const userId = decodeURIComponent(statusMatch[1]);
      const body = await request.json();
      const status = body.status;

      if (!["active", "disabled"].includes(status)) {
        return json({ error: "Invalid user status" }, 400);
      }

      const result = await env.DB.prepare(`
        UPDATE users
        SET status = ?, updated_at = datetime('now')
        WHERE id = ?
          AND lower(email) != ?
      `).bind(status, userId, accessUser.email).run();

      if (!result.meta || result.meta.changes === 0) {
        return json({
          error: "User not found or administrator account cannot be disabled"
        }, 404);
      }

      return json({ ok: true, id: userId, status });
    }

    // 转换记录
    if (method === "GET" && path === "records") {
      const { results } = await env.DB.prepare(`
        SELECT
          c.id,
          c.user_id,
          u.email,
          c.client_type,
          c.template_id,
          c.status,
          c.created_at
        FROM conversion_logs c
        LEFT JOIN users u ON u.id = c.user_id
        ORDER BY c.created_at DESC
        LIMIT 200
      `).all();

      return json({ records: results });
    }

    // 规则模板列表
    if (method === "GET" && path === "templates") {
      const { results } = await env.DB.prepare(
        "SELECT id,name,url,client_type,enabled,created_at,updated_at FROM rule_templates ORDER BY name"
      ).all();

      return json({ templates: results });
    }

    // 新增或更新规则模板
    if (method === "POST" && path === "templates") {
      const body = await request.json();

      if (!body.name || !body.url) {
        return json({ error: "name and url are required" }, 400);
      }

      const normalizedUrl = normalizeRuleUrl(body.url);
      if (!normalizedUrl) {
        return json({ error: "规则模板地址无效，请填写 http 或 https 地址" }, 400);
      }

      const id = body.id || crypto.randomUUID();

      await env.DB.prepare(
        "INSERT INTO rule_templates (id,name,url,client_type,enabled,updated_at) VALUES (?,?,?,?,?,datetime('now')) ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,client_type=excluded.client_type,enabled=excluded.enabled,updated_at=datetime('now')"
      ).bind(
        id,
        body.name,
        normalizedUrl,
        body.client_type || "clash",
        body.enabled === false ? 0 : 1
      ).run();

      return json({ ok: true, id });
    }

    // 系统设置列表
    if (method === "GET" && path === "settings") {
      const { results } = await env.DB.prepare(
        "SELECT key,value FROM system_settings ORDER BY key"
      ).all();

      return json(
        Object.fromEntries(results.map(row => [row.key, row.value]))
      );
    }

    // 更新系统设置
    if (method === "PUT" && path === "settings") {
      const body = await request.json();
      const allowed = ["converter_url", "rules_base_url"];

      for (const key of allowed) {
        if (body[key] !== undefined) {
          const normalizedValue = validateServiceUrl(key, body[key]);

          if (!normalizedValue) {
            return json({
              error: key === "rules_base_url"
                ? "规则服务地址无效，必须使用 https://rules.mystnn.ccwu.cc"
                : "转换服务地址无效，必须使用 https://subc.mystnn.ccwu.cc/sub 或 https://subce.mystnn.ccwu.cc/sub"
            }, 400);
          }

          await env.DB.prepare(
            "INSERT INTO system_settings (key,value,updated_at) VALUES (?,?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')"
          ).bind(key, normalizedValue).run();
        }
      }

      return json({ ok: true });
    }

    return json({ error: "Not found" }, 404);

  } catch (error) {
    return json({ error: "Internal server error" }, 500);
  }
}
