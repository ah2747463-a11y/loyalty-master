const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
const fromHex = str => new Uint8Array((str.match(/.{1,2}/g) || []).map(x => parseInt(x, 16)));
async function passwordHash(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: fromHex(saltHex), iterations: 100000, hash: "SHA-256" }, key, 256);
  return hex(bits);
}
async function tokenHash(token) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(token))); }
async function body(req) { try { return await req.json(); } catch { return {}; } }
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || ""); }
function validSlug(slug) { return /^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])?$/.test(slug || ""); }
function todayUTC() { return new Date().toISOString().slice(0, 10); }
function subscriptionActive(b) { return !!b && b.subscription_status === "active" && (!b.paid_until || b.paid_until >= todayUTC()); }
function bearer(request) { const a = request.headers.get("authorization") || ""; return a.startsWith("Bearer ") ? a.slice(7) : ""; }

async function getAdmin(request, env) {
  const token = bearer(request); if (!token) return null;
  return env.DB.prepare(`SELECT admins.id, admins.email FROM sessions JOIN admins ON admins.id=sessions.admin_id WHERE sessions.token_hash=? AND sessions.expires_at > datetime('now')`).bind(await tokenHash(token)).first();
}
async function getBusinessUser(request, env) {
  const token = bearer(request); if (!token) return null;
  const user = await env.DB.prepare(`SELECT bu.id,bu.email,bu.business_id,b.name AS business_name,b.slug,b.subscription_status,b.paid_until FROM business_sessions bs JOIN business_users bu ON bu.id=bs.user_id JOIN businesses b ON b.id=bu.business_id WHERE bs.token_hash=? AND bs.expires_at > datetime('now') AND bu.status='active'`).bind(await tokenHash(token)).first();
  if (!subscriptionActive(user)) return null;
  return user;
}
async function createSession(env, table, idColumn, id) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await tokenHash(token);
  await env.DB.prepare(`INSERT INTO ${table} (token_hash, ${idColumn}, expires_at) VALUES (?, ?, datetime('now','+12 hours'))`).bind(digest, id).run();
  return token;
}

async function api(request, env, url) {
  const path = url.pathname;
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-origin": url.origin, "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS", "access-control-allow-headers": "content-type,authorization", "vary": "Origin" } });

  // Public: first-time super-admin setup status
  if (path === "/api/setup-status" && request.method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    return json({ setupRequired: !row || row.n === 0 });
  }
  // Public: create the first super-admin only
  if (path === "/api/setup" && request.method === "POST") {
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    if (count.n > 0) return json({ error: "تم إنشاء المدير الرئيسي بالفعل" }, 409);
    const d = await body(request); const email = String(d.email || "").trim().toLowerCase(); const password = String(d.password || "");
    if (!validEmail(email) || password.length < 12) return json({ error: "أدخل بريداً صحيحاً وكلمة مرور 12 حرفاً على الأقل" }, 400);
    const salt = hex(crypto.getRandomValues(new Uint8Array(16))); const hash = await passwordHash(password, salt);
    await env.DB.prepare("INSERT INTO admins (id,email,password_hash,password_salt) VALUES (?,?,?,?)").bind(uid(), email, hash, salt).run();
    return json({ ok: true });
  }
  // Public: super-admin login
  if (path === "/api/login" && request.method === "POST") {
    const d = await body(request); const email = String(d.email || "").trim().toLowerCase(); const password = String(d.password || "");
    const admin = await env.DB.prepare("SELECT * FROM admins WHERE email=?").bind(email).first();
    if (!admin || await passwordHash(password, admin.password_salt) !== admin.password_hash) return json({ error: "بيانات الدخول غير صحيحة" }, 401);
    const token = await createSession(env, "sessions", "admin_id", admin.id);
    return json({ token, email: admin.email, role: "admin" });
  }
  // Public: business owner login. Inactive/expired subscriptions cannot enter.
  if (path === "/api/owner/login" && request.method === "POST") {
    const d = await body(request); const email = String(d.email || "").trim().toLowerCase(); const password = String(d.password || "");
    const user = await env.DB.prepare(`SELECT bu.*,b.name AS business_name,b.slug,b.subscription_status,b.paid_until FROM business_users bu JOIN businesses b ON b.id=bu.business_id WHERE bu.email=?`).bind(email).first();
    if (!user || user.status !== "active" || await passwordHash(password, user.password_salt) !== user.password_hash) return json({ error: "بيانات الدخول غير صحيحة" }, 401);
    if (!subscriptionActive(user)) return json({ error: "اشتراك النشاط غير نشط أو منتهي. يرجى التواصل مع الإدارة." }, 403);
    const token = await createSession(env, "business_sessions", "user_id", user.id);
    return json({ token, email: user.email, business: { id: user.business_id, name: user.business_name, slug: user.slug } });
  }
  // Public: subscription check used by a tenant site
  if (path.startsWith("/tenant/") && request.method === "GET") {
    const slug = path.split("/")[2] || "";
    const b = await env.DB.prepare("SELECT name,slug,subscription_status,paid_until FROM businesses WHERE slug=?").bind(slug).first();
    if (!b) return json({ active: false, reason: "not_found" }, 404);
    const active = subscriptionActive(b);
    return json({ active, name: b.name, reason: active ? null : "subscription_inactive", paid_until: b.paid_until });
  }

  if (!path.startsWith("/api/")) return env.ASSETS.fetch(request);

  // Business-owner protected endpoints. Scope every query to the authenticated business_id.
  if (path.startsWith("/api/owner/")) {
    if (path === "/api/owner/logout" && request.method === "POST") {
      const token = bearer(request); if (token) await env.DB.prepare("DELETE FROM business_sessions WHERE token_hash=?").bind(await tokenHash(token)).run();
      return json({ ok: true });
    }
    const owner = await getBusinessUser(request, env);
    if (!owner) return json({ error: "الجلسة انتهت أو الاشتراك غير نشط. يرجى التواصل مع الإدارة." }, 401);
    if (path === "/api/owner/me" && request.method === "GET") return json({ email: owner.email, business: { id: owner.business_id, name: owner.business_name, slug: owner.slug } });
    if (path === "/api/owner/customers" && request.method === "GET") {
      const q = String(url.searchParams.get("q") || "").trim();
      const rows = await env.DB.prepare(`SELECT id,name,phone,stamps,total_visits,rewards_redeemed,created_at,updated_at FROM loyalty_customers WHERE business_id=? AND (?='' OR name LIKE '%'||?||'%' OR phone LIKE '%'||?||'%') ORDER BY updated_at DESC LIMIT 500`).bind(owner.business_id, q, q, q).all();
      return json(rows.results || []);
    }
    if (path === "/api/owner/customers" && request.method === "POST") {
      const d = await body(request); const name = String(d.name || "").trim(); const phone = String(d.phone || "").replace(/\s+/g, "");
      if (!name || !/^\+?[0-9]{8,15}$/.test(phone)) return json({ error: "اكتب اسم العميل ورقم موبايل صحيح" }, 400);
      const id = uid();
      try { await env.DB.prepare("INSERT INTO loyalty_customers (id,business_id,name,phone) VALUES (?,?,?,?)").bind(id, owner.business_id, name, phone).run(); }
      catch { return json({ error: "رقم الموبايل مسجل بالفعل في هذا الكافيه" }, 409); }
      return json({ ok: true, id });
    }
    const stampMatch = path.match(/^\/api\/owner\/customers\/([a-f0-9-]+)\/stamp$/);
    if (stampMatch && request.method === "POST") {
      const customerId = stampMatch[1]; const c = await env.DB.prepare("SELECT id,stamps FROM loyalty_customers WHERE id=? AND business_id=?").bind(customerId, owner.business_id).first();
      if (!c) return json({ error: "العميل غير موجود" }, 404);
      if (c.stamps >= 5) return json({ error: "العميل أكمل 5 أختام. اصرف الهدية أولاً." }, 409);
      await env.DB.batch([
        env.DB.prepare("UPDATE loyalty_customers SET stamps=stamps+1,total_visits=total_visits+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND business_id=?").bind(customerId, owner.business_id),
        env.DB.prepare("INSERT INTO loyalty_events (id,business_id,customer_id,event_type,stamps_change,notes) VALUES (?,?,?,'stamp',1,'ختم زيارة')").bind(uid(), owner.business_id, customerId)
      ]);
      const updated = await env.DB.prepare("SELECT id,name,phone,stamps,total_visits,rewards_redeemed FROM loyalty_customers WHERE id=? AND business_id=?").bind(customerId, owner.business_id).first();
      return json({ ok: true, customer: updated });
    }
    const redeemMatch = path.match(/^\/api\/owner\/customers\/([a-f0-9-]+)\/redeem$/);
    if (redeemMatch && request.method === "POST") {
      const customerId = redeemMatch[1]; const c = await env.DB.prepare("SELECT id,stamps FROM loyalty_customers WHERE id=? AND business_id=?").bind(customerId, owner.business_id).first();
      if (!c) return json({ error: "العميل غير موجود" }, 404);
      if (c.stamps < 5) return json({ error: "العميل لم يكمل الأختام الخمسة بعد" }, 409);
      await env.DB.batch([
        env.DB.prepare("UPDATE loyalty_customers SET stamps=0,rewards_redeemed=rewards_redeemed+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND business_id=?").bind(customerId, owner.business_id),
        env.DB.prepare("INSERT INTO loyalty_events (id,business_id,customer_id,event_type,stamps_change,notes) VALUES (?,?,?,'redeem',-5,'صرف الهدية المجانية')").bind(uid(), owner.business_id, customerId)
      ]);
      const updated = await env.DB.prepare("SELECT id,name,phone,stamps,total_visits,rewards_redeemed FROM loyalty_customers WHERE id=? AND business_id=?").bind(customerId, owner.business_id).first();
      return json({ ok: true, customer: updated });
    }
    if (path === "/api/owner/stats" && request.method === "GET") {
      const row = await env.DB.prepare("SELECT COUNT(*) AS customers,COALESCE(SUM(total_visits),0) AS visits,COALESCE(SUM(rewards_redeemed),0) AS rewards FROM loyalty_customers WHERE business_id=?").bind(owner.business_id).first();
      return json(row);
    }
    return json({ error: "المسار غير موجود" }, 404);
  }

  // All remaining /api routes require super-admin authentication.
  const admin = await getAdmin(request, env);
  if (!admin) return json({ error: "يلزم تسجيل دخول المدير الرئيسي" }, 401);

  if (path === "/api/logout" && request.method === "POST") {
    const token = bearer(request); if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await tokenHash(token)).run();
    return json({ ok: true });
  }
  if (path === "/api/summary" && request.method === "GET") {
    const row = await env.DB.prepare(`SELECT COUNT(*) AS total,SUM(CASE WHEN subscription_status='active' AND (paid_until IS NULL OR paid_until>=date('now')) THEN 1 ELSE 0 END) AS active,SUM(CASE WHEN subscription_status!='active' OR (paid_until IS NOT NULL AND paid_until<date('now')) THEN 1 ELSE 0 END) AS inactive FROM businesses`).first();
    const revenue = await env.DB.prepare(`SELECT COALESCE(SUM(amount),0) AS total FROM payments WHERE status='paid' AND strftime('%Y-%m',created_at)=strftime('%Y-%m','now')`).first();
    return json({ total: row.total || 0, active: row.active || 0, inactive: row.inactive || 0, revenue: revenue.total || 0 });
  }
  if (path === "/api/businesses" && request.method === "GET") {
    const rows = await env.DB.prepare("SELECT * FROM businesses ORDER BY created_at DESC").all(); return json(rows.results || []);
  }
  if (path === "/api/businesses" && request.method === "POST") {
    const d = await body(request); const name = String(d.name || "").trim(); const slug = String(d.slug || "").trim().toLowerCase(); const email = String(d.owner_email || "").trim().toLowerCase(); const price = Number(d.monthly_price);
    if (!name || !validSlug(slug) || !Number.isInteger(price) || price < 0) return json({ error: "تحقق من اسم النشاط والرابط المختصر والسعر" }, 400);
    if (email && !validEmail(email)) return json({ error: "بريد صاحب النشاط غير صحيح" }, 400);
    const id = uid();
    try { await env.DB.prepare("INSERT INTO businesses (id,name,slug,owner_email,site_url,monthly_price) VALUES (?,?,?,?,?,?)").bind(id,name,slug,email || null,String(d.site_url || "").trim() || null,price).run(); }
    catch (e) { console.error("ADD_BUSINESS_ERROR", e); return json({ error: "تعذر إضافة النشاط. تأكد أن الرابط المختصر غير مستخدم." }, 409); }
    return json({ ok: true, id });
  }
  const ownerCreate = path.match(/^\/api\/businesses\/([a-f0-9-]+)\/owner$/);
  if (ownerCreate && request.method === "POST") {
    const businessId = ownerCreate[1]; const d = await body(request); const email = String(d.email || "").trim().toLowerCase(); const password = String(d.password || "");
    const b = await env.DB.prepare("SELECT id FROM businesses WHERE id=?").bind(businessId).first();
    if (!b) return json({ error: "النشاط غير موجود" }, 404);
    if (!validEmail(email) || password.length < 12) return json({ error: "أدخل بريداً صحيحاً وكلمة مرور 12 حرفاً على الأقل" }, 400);
    const existing = await env.DB.prepare("SELECT id FROM business_users WHERE email=?").bind(email).first();
    if (existing) return json({ error: "هذا البريد مستخدم بالفعل لحساب صاحب نشاط آخر. استخدم بريداً مختلفاً لكل حساب حالياً." }, 409);
    const salt = hex(crypto.getRandomValues(new Uint8Array(16))); const hash = await passwordHash(password,salt);
    await env.DB.prepare("INSERT INTO business_users (id,business_id,email,password_hash,password_salt) VALUES (?,?,?,?,?)").bind(uid(),businessId,email,hash,salt).run();
    return json({ ok: true, message: "تم إنشاء حساب صاحب النشاط" });
  }
  const ownerReset = path.match(/^\/api\/businesses\/([a-f0-9-]+)\/owner-password$/);
  if (ownerReset && request.method === "PUT") {
    const businessId = ownerReset[1]; const d = await body(request); const email = String(d.email || "").trim().toLowerCase(); const password = String(d.password || "");
    if (password.length < 12) return json({ error: "كلمة المرور يجب أن تكون 12 حرفاً على الأقل" },400);
    const user = await env.DB.prepare("SELECT id FROM business_users WHERE business_id=? AND email=?").bind(businessId,email).first(); if (!user) return json({ error: "الحساب غير موجود" },404);
    const salt = hex(crypto.getRandomValues(new Uint8Array(16))); const hash = await passwordHash(password,salt);
    await env.DB.prepare("UPDATE business_users SET password_hash=?,password_salt=? WHERE id=?").bind(hash,salt,user.id).run();
    await env.DB.prepare("DELETE FROM business_sessions WHERE user_id=?").bind(user.id).run();
    return json({ ok: true });
  }
  const statusMatch = path.match(/^\/api\/businesses\/([a-f0-9-]+)$/);
  if (statusMatch && request.method === "PUT") {
    const id = statusMatch[1]; const d = await body(request); const status = String(d.subscription_status || "");
    if (!["active","pending","suspended","cancelled"].includes(status)) return json({ error: "حالة الاشتراك غير صحيحة" },400);
    await env.DB.prepare("UPDATE businesses SET subscription_status=?,paid_until=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(status,d.paid_until || null,id).run();
    return json({ ok: true });
  }
  const payMatch = path.match(/^\/api\/businesses\/([a-f0-9-]+)\/payments$/);
  if (payMatch && request.method === "POST") {
    const id = payMatch[1]; const d = await body(request); const amount = Number(d.amount); const method = String(d.method || "cash"); const start = String(d.period_start || todayUTC()); const end = String(d.period_end || "");
    if (!Number.isInteger(amount) || amount <= 0 || !["cash","instapay","bank","gateway","other"].includes(method)) return json({ error: "تحقق من مبلغ وطريقة الدفع" },400);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || end < start) return json({ error: "حدد تاريخ بداية ونهاية صحيحين للفترة" },400);
    const exists = await env.DB.prepare("SELECT id FROM businesses WHERE id=?").bind(id).first(); if (!exists) return json({ error: "النشاط غير موجود" },404);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO payments (id,business_id,amount,method,status,period_start,period_end,reference,notes) VALUES (?,?,?,?, 'paid',?,?,?,?)").bind(uid(),id,amount,method,start,end,String(d.reference || ""),String(d.notes || "")),
      env.DB.prepare("UPDATE businesses SET subscription_status='active',paid_until=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(end,id)
    ]);
    return json({ ok: true });
  }
  if (path === "/api/payments" && request.method === "GET") {
    const rows = await env.DB.prepare("SELECT p.*,b.name AS business_name,b.slug FROM payments p JOIN businesses b ON b.id=p.business_id ORDER BY p.created_at DESC LIMIT 200").all(); return json(rows.results || []);
  }
  return json({ error: "المسار غير موجود" },404);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/tenant/")) return await api(request,env,url);
      return env.ASSETS.fetch(request);
    } catch (e) {
      console.error("LOYALTY_MASTER_API_ERROR", { message: e?.message || String(e), stack: e?.stack || null, path: new URL(request.url).pathname, method: request.method });
      return json({ error: "حدث خطأ داخلي في الخادم" },500);
    }
  }
};
