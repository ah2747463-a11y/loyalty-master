
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
    "access-control-allow-headers": "content-type,authorization"
  }
});

const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
const fromHex = str => new Uint8Array((String(str).match(/.{1,2}/g) || []).map(x => parseInt(x, 16)));

async function passwordHash(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: fromHex(saltHex), iterations: 100000, hash: "SHA-256" }, key, 256);
  return hex(bits);
}

async function tokenHash(token) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(token)));
}

function newToken() {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}

async function body(req) {
  try { return await req.json(); } catch { return {}; }
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || "");
}

function validSlug(slug) {
  return /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(slug || "");
}

function validPhone(phone) {
  return /^[0-9+()\-\s]{8,20}$/.test(phone || "");
}

function todayUTC() {
  return new Date().toISOString().slice(0, 10);
}

function subscriptionActive(b) {
  return b && b.subscription_status === "active" && (!b.paid_until || b.paid_until >= todayUTC());
}

async function getBearer(request) {
  const auth = request.headers.get("authorization") || "";
  return auth.startsWith("Bearer ") ? auth.slice(7) : "";
}

async function getAdmin(request, env) {
  const token = await getBearer(request);
  if (!token) return null;
  const hash = await tokenHash(token);
  return env.DB.prepare(`SELECT a.id, a.email FROM sessions s JOIN admins a ON a.id=s.admin_id WHERE s.token_hash=? AND s.expires_at > datetime('now')`).bind(hash).first();
}

async function getOwner(request, env) {
  const token = await getBearer(request);
  if (!token) return null;
  const hash = await tokenHash(token);

  const row = await env.DB.prepare(`
    SELECT u.id AS user_id, u.email, u.status AS user_status, u.role,
           u.can_manage_customers, u.can_add_stamps, u.can_redeem_rewards,
           u.can_send_whatsapp, u.can_manage_settings, u.can_manage_employees,
           b.id AS business_id, b.name AS business_name, b.slug,
           b.subscription_status, b.paid_until
    FROM business_sessions s
    JOIN business_users u ON u.id=s.user_id
    JOIN businesses b ON b.id=u.business_id
    WHERE s.token_hash=? AND s.expires_at > datetime('now')
  `).bind(hash).first();

  if (!row || row.user_status !== "active" || !subscriptionActive(row)) return null;
  return row;
}

function hasPermission(user, permission) {
  if (!user) return false;
  if (user.role === "owner") return true;
  return Number(user[permission] || 0) === 1;
}

function validImageData(value, maxBytes) {
  if (value == null || value === "") return true;
  if (typeof value !== "string" || !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(value)) return false;
  const base64 = value.slice(value.indexOf(",") + 1);
  return Math.floor(base64.length * 3 / 4) <= maxBytes;
}

async function getBusinessSettings(env, businessId) {
  let settings = await env.DB.prepare("SELECT * FROM business_settings WHERE business_id=?").bind(businessId).first();
  if (!settings) {
    await env.DB.prepare("INSERT OR IGNORE INTO business_settings (business_id) VALUES (?)").bind(businessId).run();
    settings = await env.DB.prepare("SELECT * FROM business_settings WHERE business_id=?").bind(businessId).first();
  }
  return settings;
}

async function getCustomer(request, env) {
  const token = await getBearer(request);
  if (!token) return null;
  const hash = await tokenHash(token);
  return env.DB.prepare(`
    SELECT a.id AS account_id, a.customer_id, a.business_id,
           c.name, c.phone, c.stamps, c.total_visits, c.rewards_redeemed,
           b.name AS business_name, b.slug, b.subscription_status, b.paid_until
    FROM customer_sessions s
    JOIN customer_accounts a ON a.id=s.account_id
    JOIN loyalty_customers c ON c.id=a.customer_id AND c.business_id=a.business_id
    JOIN businesses b ON b.id=a.business_id
    WHERE s.token_hash=? AND s.expires_at > datetime('now')
  `).bind(hash).first().then(row => row && subscriptionActive(row) ? row : null);
}

async function createSession(env, table, ownerColumn, id, token) {
  const digest = await tokenHash(token);
  await env.DB.prepare(`INSERT INTO ${table} (token_hash, ${ownerColumn}, expires_at) VALUES (?, ?, datetime('now', '+12 hours'))`).bind(digest, id).run();
}

async function api(request, env, url) {
  const path = url.pathname;

  if (request.method === "OPTIONS") return new Response(null, {
    status: 204,
    headers: {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization"
    }
  });

  // First-time super-admin setup
  if (path === "/api/setup-status" && request.method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    return json({ setupRequired: !row || row.n === 0 });
  }

  if (path === "/api/setup" && request.method === "POST") {
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    if (count.n > 0) return json({ error: "تم إنشاء المدير الرئيسي بالفعل" }, 409);

    const d = await body(request);
    const email = String(d.email || "").trim().toLowerCase();
    const password = String(d.password || "");

    if (!validEmail(email) || password.length < 12) {
      return json({ error: "أدخل بريداً صحيحاً وكلمة مرور 12 حرفاً على الأقل" }, 400);
    }

    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));

    await env.DB.prepare("INSERT INTO admins (id,email,password_hash,password_salt) VALUES (?,?,?,?)")
      .bind(uid(), email, await passwordHash(password, salt), salt).run();

    return json({ ok: true });
  }

  if (path === "/api/login" && request.method === "POST") {
    const d = await body(request);
    const email = String(d.email || "").trim().toLowerCase();
    const password = String(d.password || "");

    const admin = await env.DB.prepare("SELECT * FROM admins WHERE email=?").bind(email).first();

    if (!admin || await passwordHash(password, admin.password_salt) !== admin.password_hash) {
      return json({ error: "بيانات الدخول غير صحيحة" }, 401);
    }

    const token = newToken();
    await createSession(env, "sessions", "admin_id", admin.id, token);

    return json({ token, email: admin.email });
  }

  // Owner login is separate from super-admin login
  if (path === "/api/owner/login" && request.method === "POST") {
    const d = await body(request);
    const slug = String(d.slug || "").trim().toLowerCase();
    const email = String(d.email || "").trim().toLowerCase();
    const password = String(d.password || "");

    const row = await env.DB.prepare(`
      SELECT u.*, b.name AS business_name, b.slug, b.subscription_status, b.paid_until
      FROM business_users u JOIN businesses b ON b.id=u.business_id
      WHERE b.slug=? AND lower(u.email)=?
    `).bind(slug, email).first();

    if (!row || row.status !== "active" || await passwordHash(password, row.password_salt) !== row.password_hash) {
      return json({ error: "بيانات الدخول غير صحيحة" }, 401);
    }

    if (!subscriptionActive(row)) {
      return json({ error: "اشتراك النشاط غير نشط أو انتهت مدته. تواصل مع الإدارة." }, 403);
    }

    const token = newToken();
    await createSession(env, "business_sessions", "user_id", row.id, token);

    return json({
      token,
      business: { name: row.business_name, slug: row.slug, email: row.email }
    });
  }

  // Public tenant metadata
  const tenantMatch = path.match(/^\/tenant\/([a-z0-9-]+)$/);

  if (tenantMatch && request.method === "GET") {
    const b = await env.DB.prepare("SELECT name,slug,subscription_status,paid_until FROM businesses WHERE slug=?")
      .bind(tenantMatch[1]).first();

    if (!b) return json({ active: false, reason: "not_found" }, 404);

    const active = subscriptionActive(b);

    return json({
      active,
      name: b.name,
      slug: b.slug,
      reason: active ? null : "subscription_inactive"
    });
  }

  const publicSiteMatch = path.match(/^\/api\/site\/([a-z0-9-]+)$/);

  if (publicSiteMatch && request.method === "GET") {
    const b = await env.DB.prepare("SELECT id,name,slug,subscription_status,paid_until FROM businesses WHERE slug=?")
      .bind(publicSiteMatch[1]).first();

    if (!b) return json({ error: "الموقع غير موجود" }, 404);
    const settings = await getBusinessSettings(env, b.id);
    return json({
      name: b.name,
      slug: b.slug,
      active: subscriptionActive(b),
      settings: settings ? {
        stamps_required: settings.stamps_required,
        reward_name: settings.reward_name,
        tagline: settings.tagline,
        primary_color: settings.primary_color,
        background_color: settings.background_color,
        logo_data_url: settings.logo_data_url,
        cover_data_url: settings.cover_data_url
      } : null
    });
  }

  if (!path.startsWith("/api/")) {
    return json({ error: "المسار غير موجود" }, 404);
  }

  // Customer registration and login (each account belongs to one business)
  if (path === "/api/customer/register" && request.method === "POST") {
    const d = await body(request);
    const slug = String(d.slug || "").trim().toLowerCase();
    const name = String(d.name || "").trim();
    const phone = String(d.phone || "").replace(/\s+/g, "");
    const password = String(d.password || "");

    if (!validSlug(slug) || !name || !validPhone(phone) || password.length < 8) {
      return json({ error: "اكتب الاسم ورقم موبايل صحيح وكلمة مرور 8 أحرف على الأقل" }, 400);
    }

    const business = await env.DB.prepare(
      "SELECT id,name,slug,subscription_status,paid_until FROM businesses WHERE slug=?"
    ).bind(slug).first();
    if (!business) return json({ error: "النشاط غير موجود" }, 404);
    if (!subscriptionActive(business)) return json({ error: "برنامج الولاء غير متاح حالياً لهذا النشاط" }, 403);

    let customer = await env.DB.prepare(
      "SELECT id,name,phone FROM loyalty_customers WHERE business_id=? AND phone=?"
    ).bind(business.id, phone).first();

    if (customer) {
      const account = await env.DB.prepare(
        "SELECT id FROM customer_accounts WHERE business_id=? AND customer_id=?"
      ).bind(business.id, customer.id).first();
      if (account) return json({ error: "يوجد حساب بالفعل بهذا الرقم. سجّل الدخول." }, 409);
    } else {
      customer = { id: uid(), name, phone };
      await env.DB.prepare(
        "INSERT INTO loyalty_customers (id,business_id,name,phone) VALUES (?,?,?,?)"
      ).bind(customer.id, business.id, name, phone).run();
    }

    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await passwordHash(password, salt);
    const accountId = uid();
    await env.DB.prepare(`
      INSERT INTO customer_accounts (id,business_id,customer_id,password_hash,password_salt)
      VALUES (?,?,?,?,?)
    `).bind(accountId, business.id, customer.id, hash, salt).run();

    const token = newToken();
    await createSession(env, "customer_sessions", "account_id", accountId, token);
    return json({ token, customer: { name: customer.name || name, phone, stamps: 0, total_visits: 0, rewards_redeemed: 0 }, business: { name: business.name, slug } });
  }

  if (path === "/api/customer/login" && request.method === "POST") {
    const d = await body(request);
    const slug = String(d.slug || "").trim().toLowerCase();
    const phone = String(d.phone || "").replace(/\s+/g, "");
    const password = String(d.password || "");
    const row = await env.DB.prepare(`
      SELECT a.id,a.password_hash,a.password_salt,b.id AS business_id,b.name AS business_name,
             b.slug,b.subscription_status,b.paid_until
      FROM customer_accounts a
      JOIN businesses b ON b.id=a.business_id
      JOIN loyalty_customers c ON c.id=a.customer_id
      WHERE b.slug=? AND c.phone=?
    `).bind(slug, phone).first();
    if (!row || await passwordHash(password, row.password_salt) !== row.password_hash) {
      return json({ error: "رقم الموبايل أو كلمة المرور غير صحيحة" }, 401);
    }
    if (!subscriptionActive(row)) return json({ error: "اشتراك النشاط غير نشط حالياً" }, 403);
    const token = newToken();
    await createSession(env, "customer_sessions", "account_id", row.id, token);
    return json({ token, business: { name: row.business_name, slug: row.slug } });
  }

  if (path === "/api/customer/me" && request.method === "GET") {
    const customer = await getCustomer(request, env);
    if (!customer) return json({ error: "انتهت الجلسة أو الاشتراك غير نشط. سجّل الدخول مرة أخرى." }, 401);
    return json({
      customer: { name: customer.name, phone: customer.phone, stamps: customer.stamps, total_visits: customer.total_visits, rewards_redeemed: customer.rewards_redeemed },
      business: { name: customer.business_name, slug: customer.slug }
    });
  }

  if (path === "/api/customer/logout" && request.method === "POST") {
    const token = await getBearer(request);
    if (token) await env.DB.prepare("DELETE FROM customer_sessions WHERE token_hash=?").bind(await tokenHash(token)).run();
    return json({ ok: true });
  }

  // Owner-only APIs
  if (path.startsWith("/api/owner/")) {
    const owner = await getOwner(request, env);

    if (!owner) {
      return json({ error: "الجلسة انتهت أو اشتراك النشاط غير نشط. سجّل الدخول بعد مراجعة الاشتراك." }, 401);
    }

    if (path === "/api/owner/me" && request.method === "GET") {
      return json({
        business: {
          id: owner.business_id,
          name: owner.business_name,
          slug: owner.slug,
          email: owner.email,
          role: owner.role || "owner",
          permissions: {
            can_manage_customers: hasPermission(owner, "can_manage_customers"),
            can_add_stamps: hasPermission(owner, "can_add_stamps"),
            can_redeem_rewards: hasPermission(owner, "can_redeem_rewards"),
            can_send_whatsapp: hasPermission(owner, "can_send_whatsapp"),
            can_manage_settings: hasPermission(owner, "can_manage_settings"),
            can_manage_employees: hasPermission(owner, "can_manage_employees")
          }
        }
      });
    }

    if (path === "/api/owner/logout" && request.method === "POST") {
      const token = await getBearer(request);
      await env.DB.prepare("DELETE FROM business_sessions WHERE token_hash=?")
        .bind(await tokenHash(token)).run();

      return json({ ok: true });
    }

    if (path === "/api/owner/settings" && request.method === "GET") {
      if (!hasPermission(owner, "can_manage_settings")) return json({ error: "ليس لديك صلاحية إدارة الإعدادات" }, 403);
      return json(await getBusinessSettings(env, owner.business_id));
    }

    if (path === "/api/owner/settings" && request.method === "PUT") {
      if (!hasPermission(owner, "can_manage_settings")) return json({ error: "ليس لديك صلاحية إدارة الإعدادات" }, 403);
      const d = await body(request);
      const stampsRequired = Number(d.stamps_required);
      const rewardName = String(d.reward_name || "هدية").trim().slice(0, 80);
      const tagline = String(d.tagline || "").trim().slice(0, 180);
      const primary = String(d.primary_color || "#16a34a");
      const background = String(d.background_color || "#f8fafc");
      const logo = d.logo_data_url == null ? null : String(d.logo_data_url);
      const cover = d.cover_data_url == null ? null : String(d.cover_data_url);
      if (!Number.isInteger(stampsRequired) || stampsRequired < 1 || stampsRequired > 30) return json({ error: "عدد الأختام يجب أن يكون من 1 إلى 30" }, 400);
      if (!/^#[0-9a-fA-F]{6}$/.test(primary) || !/^#[0-9a-fA-F]{6}$/.test(background)) return json({ error: "صيغة اللون غير صحيحة" }, 400);
      if (!validImageData(logo, 250 * 1024) || !validImageData(cover, 450 * 1024)) return json({ error: "الصورة غير صحيحة أو حجمها أكبر من المسموح. الشعار 250KB والغلاف 450KB كحد أقصى." }, 400);
      await env.DB.prepare(`
        INSERT INTO business_settings (business_id,stamps_required,reward_name,tagline,primary_color,background_color,logo_data_url,cover_data_url,updated_at)
        VALUES (?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
        ON CONFLICT(business_id) DO UPDATE SET
          stamps_required=excluded.stamps_required,reward_name=excluded.reward_name,tagline=excluded.tagline,
          primary_color=excluded.primary_color,background_color=excluded.background_color,
          logo_data_url=excluded.logo_data_url,cover_data_url=excluded.cover_data_url,updated_at=CURRENT_TIMESTAMP
      `).bind(owner.business_id, stampsRequired, rewardName || "هدية", tagline, primary, background, logo, cover).run();
      return json({ ok: true });
    }

    if (path === "/api/owner/employees" && request.method === "GET") {
      if (!hasPermission(owner, "can_manage_employees")) return json({ error: "ليس لديك صلاحية إدارة الموظفين" }, 403);
      const rows = await env.DB.prepare(`
        SELECT id,email,status,role,can_manage_customers,can_add_stamps,can_redeem_rewards,can_send_whatsapp,created_at
        FROM business_users WHERE business_id=? AND role='employee' ORDER BY created_at DESC
      `).bind(owner.business_id).all();
      return json(rows.results || []);
    }

    if (path === "/api/owner/employees" && request.method === "POST") {
      if (!hasPermission(owner, "can_manage_employees")) return json({ error: "ليس لديك صلاحية إدارة الموظفين" }, 403);
      const d = await body(request);
      const email = String(d.email || "").trim().toLowerCase();
      const password = String(d.password || "");
      if (!validEmail(email) || password.length < 8) return json({ error: "أدخل بريداً صحيحاً وكلمة مرور 8 أحرف على الأقل" }, 400);
      const exists = await env.DB.prepare("SELECT id FROM business_users WHERE business_id=? AND lower(email)=?").bind(owner.business_id, email).first();
      if (exists) return json({ error: "البريد مسجل بالفعل لهذا النشاط" }, 409);
      const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
      const hash = await passwordHash(password, salt);
      const id = uid();
      await env.DB.prepare(`
        INSERT INTO business_users (id,business_id,email,password_hash,password_salt,status,role,
          can_manage_customers,can_add_stamps,can_redeem_rewards,can_send_whatsapp,can_manage_settings,can_manage_employees)
        VALUES (?,?,?,?,?,'active','employee',?,?,?,?,0,0)
      `).bind(id, owner.business_id, email, hash, salt,
        d.can_manage_customers === false ? 0 : 1,
        d.can_add_stamps === false ? 0 : 1,
        d.can_redeem_rewards === false ? 0 : 1,
        d.can_send_whatsapp === false ? 0 : 1).run();
      return json({ ok: true, id });
    }

    const employeeMatch = path.match(/^\/api\/owner\/employees\/([a-f0-9-]+)$/);
    if (employeeMatch && request.method === "PUT") {
      if (!hasPermission(owner, "can_manage_employees")) return json({ error: "ليس لديك صلاحية إدارة الموظفين" }, 403);
      const employeeId = employeeMatch[1];
      const d = await body(request);
      const employee = await env.DB.prepare("SELECT id FROM business_users WHERE id=? AND business_id=? AND role='employee'").bind(employeeId, owner.business_id).first();
      if (!employee) return json({ error: "الموظف غير موجود" }, 404);
      const status = d.status === "inactive" ? "inactive" : "active";
      await env.DB.prepare(`UPDATE business_users SET status=?,
        can_manage_customers=?,can_add_stamps=?,can_redeem_rewards=?,can_send_whatsapp=?
        WHERE id=? AND business_id=? AND role='employee'`).bind(
        status, d.can_manage_customers === false ? 0 : 1,
        d.can_add_stamps === false ? 0 : 1,
        d.can_redeem_rewards === false ? 0 : 1,
        d.can_send_whatsapp === false ? 0 : 1,
        employeeId, owner.business_id).run();
      if (status === "inactive") await env.DB.prepare("DELETE FROM business_sessions WHERE user_id=?").bind(employeeId).run();
      return json({ ok: true });
    }

    if (path === "/api/owner/summary" && request.method === "GET") {
      const row = await env.DB.prepare(`
        SELECT COUNT(*) AS customers,
        COALESCE(SUM(total_visits),0) AS visits,
        COALESCE(SUM(rewards_redeemed),0) AS rewards
        FROM loyalty_customers WHERE business_id=?
      `).bind(owner.business_id).first();

      return json({
        customers: row.customers || 0,
        visits: row.visits || 0,
        rewards: row.rewards || 0,
        active: true
      });
    }

    if (path === "/api/owner/customers" && request.method === "GET") {
      if (!hasPermission(owner, "can_manage_customers")) return json({ error: "ليس لديك صلاحية عرض العملاء" }, 403);
      const q = String(url.searchParams.get("q") || "").trim();

      const rows = await env.DB.prepare(`
        SELECT id,name,phone,stamps,total_visits,rewards_redeemed,created_at
        FROM loyalty_customers
        WHERE business_id=?
        AND (?='' OR name LIKE '%'||?||'%' OR phone LIKE '%'||?||'%')
        ORDER BY created_at DESC LIMIT 300
      `).bind(owner.business_id, q, q, q).all();

      return json(rows.results || []);
    }

    if (path === "/api/owner/customers" && request.method === "POST") {
      if (!hasPermission(owner, "can_manage_customers")) return json({ error: "ليس لديك صلاحية إضافة العملاء" }, 403);
      const d = await body(request);
      const name = String(d.name || "").trim();
      const phone = String(d.phone || "").replace(/\s+/g, "");

      if (!name || !validPhone(phone)) {
        return json({ error: "اكتب اسم العميل ورقم موبايل صحيح" }, 400);
      }

      const existing = await env.DB.prepare(
        "SELECT id FROM loyalty_customers WHERE business_id=? AND phone=?"
      ).bind(owner.business_id, phone).first();

      if (existing) return json({ error: "رقم الموبايل مسجل بالفعل" }, 409);

      const id = uid();

      await env.DB.prepare(
        "INSERT INTO loyalty_customers (id,business_id,name,phone) VALUES (?,?,?,?)"
      ).bind(id, owner.business_id, name, phone).run();

      return json({ ok: true, id });
    }

    const customerMatch = path.match(/^\/api\/owner\/customers\/([a-f0-9-]+)\/(stamp|redeem)$/);

    if (customerMatch && request.method === "POST") {
      const [, customerId, action] = customerMatch;

      const customer = await env.DB.prepare(
        "SELECT * FROM loyalty_customers WHERE id=? AND business_id=?"
      ).bind(customerId, owner.business_id).first();

      if (!customer) return json({ error: "العميل غير موجود" }, 404);

      const settings = await getBusinessSettings(env, owner.business_id);
      const requiredStamps = Number(settings?.stamps_required || 5);

      if (action === "stamp") {
        if (!hasPermission(owner, "can_add_stamps")) return json({ error: "ليس لديك صلاحية إضافة الأختام" }, 403);
        if (customer.stamps >= requiredStamps) {
          return json({ error: `العميل أكمل ${requiredStamps} أختام. اصرف الهدية أولاً.` }, 409);
        }

        await env.DB.batch([
          env.DB.prepare(`
            UPDATE loyalty_customers
            SET stamps=stamps+1,total_visits=total_visits+1,updated_at=CURRENT_TIMESTAMP
            WHERE id=? AND business_id=?
          `).bind(customerId, owner.business_id),

          env.DB.prepare(`
            INSERT INTO loyalty_events
            (id,business_id,customer_id,event_type,stamps_change,notes)
            VALUES (?,?,?,'stamp',1,?)
          `).bind(uid(), owner.business_id, customerId, "ختم زيارة")
        ]);

        return json({ ok: true });
      }

      if (action === "redeem") {
        if (!hasPermission(owner, "can_redeem_rewards")) return json({ error: "ليس لديك صلاحية صرف الهدايا" }, 403);
        if (customer.stamps < requiredStamps) {
          return json({ error: `العميل لم يكمل ${requiredStamps} أختام بعد` }, 409);
        }

        await env.DB.batch([
          env.DB.prepare(`
            UPDATE loyalty_customers
            SET stamps=0,rewards_redeemed=rewards_redeemed+1,updated_at=CURRENT_TIMESTAMP
            WHERE id=? AND business_id=?
          `).bind(customerId, owner.business_id),

          env.DB.prepare(`
            INSERT INTO loyalty_events
            (id,business_id,customer_id,event_type,stamps_change,notes)
            VALUES (?,?,?,'redeem',-5,?)
          `).bind(uid(), owner.business_id, customerId, `استبدال هدية بعد ${requiredStamps} أختام`)
        ]);

        return json({ ok: true });
      }
    }

    return json({ error: "المسار غير موجود" }, 404);
  }

  // All remaining API routes require super administrator
  const admin = await getAdmin(request, env);

  if (!admin) {
    return json({ error: "يلزم تسجيل دخول المدير الرئيسي" }, 401);
  }

  if (path === "/api/logout" && request.method === "POST") {
    const token = await getBearer(request);

    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?")
        .bind(await tokenHash(token)).run();
    }

    return json({ ok: true });
  }

  if (path === "/api/summary" && request.method === "GET") {
    const row = await env.DB.prepare(`
      SELECT COUNT(*) AS total,
      SUM(CASE WHEN subscription_status='active'
      AND (paid_until IS NULL OR paid_until>=date('now')) THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN subscription_status!='active'
      OR (paid_until IS NOT NULL AND paid_until<date('now')) THEN 1 ELSE 0 END) AS inactive
      FROM businesses
    `).first();

    const revenue = await env.DB.prepare(`
      SELECT COALESCE(SUM(amount),0) AS total
      FROM payments
      WHERE status='paid'
      AND strftime('%Y-%m',created_at)=strftime('%Y-%m','now')
    `).first();

    return json({
      total: row.total || 0,
      active: row.active || 0,
      inactive: row.inactive || 0,
      revenue: revenue.total || 0
    });
  }

  if (path === "/api/businesses" && request.method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT * FROM businesses ORDER BY created_at DESC"
    ).all();

    return json(rows.results || []);
  }

  if (path === "/api/businesses" && request.method === "POST") {
    const d = await body(request);
    const name = String(d.name || "").trim();
    const slug = String(d.slug || "").trim().toLowerCase();
    const email = String(d.owner_email || "").trim().toLowerCase();
    const price = Number(d.monthly_price);
    const siteMode = d.site_mode === "external" ? "external" : "hosted";
    let siteUrl = String(d.site_url || "").trim();

    if (!name || !validSlug(slug) || !Number.isInteger(price) || price < 0) {
      return json({ error: "تحقق من الاسم والرابط المختصر وسعر الاشتراك" }, 400);
    }

    if (email && !validEmail(email)) {
      return json({ error: "بريد صاحب النشاط غير صحيح" }, 400);
    }

    if (siteMode === "external" && (!siteUrl || !/^https:\/\//i.test(siteUrl))) {
      return json({ error: "أدخل رابط الموقع الخارجي كاملاً ويبدأ بـ https://" }, 400);
    }

    if (siteMode === "hosted") {
      siteUrl = `${url.origin}/site/${slug}`;
    }

    try {
      const id = uid();

      await env.DB.prepare(`
        INSERT INTO businesses (id,name,slug,owner_email,site_url,monthly_price)
        VALUES (?,?,?,?,?,?)
      `).bind(id, name, slug, email || null, siteUrl || null, price).run();

      return json({ ok: true, id, site_url: siteUrl, site_mode: siteMode });
    } catch (e) {
      console.error("ADD_BUSINESS_ERROR", e);
      return json({ error: "تعذر إضافة النشاط. تأكد أن الرابط المختصر غير مستخدم." }, 409);
    }
  }

  const ownerAccountMatch = path.match(/^\/api\/businesses\/([a-f0-9-]+)\/owner-account$/);

  if (ownerAccountMatch && request.method === "POST") {
    const businessId = ownerAccountMatch[1];
    const d = await body(request);
    const email = String(d.email || "").trim().toLowerCase();
    const password = String(d.password || "");

    if (!validEmail(email) || password.length < 12) {
      return json({ error: "أدخل بريداً صحيحاً وكلمة مرور 12 حرفاً على الأقل" }, 400);
    }

    const business = await env.DB.prepare(
      "SELECT id FROM businesses WHERE id=?"
    ).bind(businessId).first();

    if (!business) return json({ error: "النشاط غير موجود" }, 404);

    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await passwordHash(password, salt);

    const existing = await env.DB.prepare(
      "SELECT id FROM business_users WHERE business_id=? AND lower(email)=?"
    ).bind(businessId, email).first();

    if (existing) {
      await env.DB.prepare(`
        UPDATE business_users
        SET password_hash=?,password_salt=?,status='active',role='owner'
        WHERE id=?
      `).bind(hash, salt, existing.id).run();

      return json({ ok: true, updated: true });
    }

    await env.DB.prepare(`
      INSERT INTO business_users (id,business_id,email,password_hash,password_salt,role)
      VALUES (?,?,?,?,?,'owner')
    `).bind(uid(), businessId, email, hash, salt).run();

    return json({ ok: true, created: true });
  }

  const statusMatch = path.match(/^\/api\/businesses\/([a-f0-9-]+)$/);

  if (statusMatch && request.method === "PUT") {
    const id = statusMatch[1];
    const d = await body(request);
    const status = String(d.subscription_status || "");

    if (!["active", "pending", "suspended", "cancelled"].includes(status)) {
      return json({ error: "حالة الاشتراك غير صحيحة" }, 400);
    }

    await env.DB.prepare(`
      UPDATE businesses
      SET subscription_status=?,paid_until=?,updated_at=CURRENT_TIMESTAMP
      WHERE id=?
    `).bind(status, d.paid_until || null, id).run();

    return json({ ok: true });
  }

  const payMatch = path.match(/^\/api\/businesses\/([a-f0-9-]+)\/payments$/);

  if (payMatch && request.method === "POST") {
    const id = payMatch[1];
    const d = await body(request);
    const amount = Number(d.amount);
    const method = String(d.method || "cash");

    if (!Number.isInteger(amount) || amount <= 0 ||
        !["cash", "instapay", "bank", "other"].includes(method)) {
      return json({ error: "تحقق من مبلغ وطريقة الدفع" }, 400);
    }

    const start = String(d.period_start || todayUTC());
    const end = String(d.period_end || "");

    if (!/^\d{4}-\d{2}-\d{2}$/.test(start) ||
        !/^\d{4}-\d{2}-\d{2}$/.test(end) || end < start) {
      return json({ error: "حدد تاريخ بداية ونهاية صحيحين" }, 400);
    }

    const exists = await env.DB.prepare(
      "SELECT id FROM businesses WHERE id=?"
    ).bind(id).first();

    if (!exists) return json({ error: "النشاط غير موجود" }, 404);

    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO payments
        (id,business_id,amount,method,status,period_start,period_end,reference,notes)
        VALUES (?,?,?,?,'paid',?,?,?,?)
      `).bind(uid(), id, amount, method, start, end, String(d.reference || ""), String(d.notes || "")),

      env.DB.prepare(`
        UPDATE businesses
        SET subscription_status='active',paid_until=?,updated_at=CURRENT_TIMESTAMP
        WHERE id=?
      `).bind(end, id)
    ]);

    return json({ ok: true });
  }

  if (path === "/api/payments" && request.method === "GET") {
    const rows = await env.DB.prepare(`
      SELECT p.*,b.name AS business_name,b.slug
      FROM payments p
      JOIN businesses b ON b.id=p.business_id
      ORDER BY p.created_at DESC LIMIT 200
    `).all();

    return json(rows.results || []);
  }

  return json({ error: "المسار غير موجود" }, 404);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      if (url.pathname.startsWith("/api/") ||
          url.pathname.startsWith("/tenant/")) {
        return await api(request, env, url);
      }

      // Customer-facing loyalty website
      const siteMatch = url.pathname.match(/^\/site\/([a-z0-9-]+)\/?$/);
      if (siteMatch) {
        const assetUrl = new URL("/customer.html", url.origin);
        assetUrl.searchParams.set("slug", siteMatch[1]);
        return env.ASSETS.fetch(new Request(assetUrl.toString(), request));
      }

      // Business owner dashboard
      const ownerMatch = url.pathname.match(/^\/owner\/([a-z0-9-]+)\/?$/);
      if (ownerMatch) {
        const assetUrl = new URL("/site.html", url.origin);
        assetUrl.searchParams.set("slug", ownerMatch[1]);
        return env.ASSETS.fetch(new Request(assetUrl.toString(), request));
      }

      return env.ASSETS.fetch(request);

    } catch (e) {
      console.error("LOYALTY_MASTER_API_ERROR", {
        message: e?.message || String(e),
        stack: e?.stack || null,
        path: new URL(request.url).pathname,
        method: request.method
      });

      return json({ error: "حدث خطأ داخلي في الخادم" }, 500);
    }
  }
};
