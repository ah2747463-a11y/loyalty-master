const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store", "access-control-allow-origin": "*" }
  });

const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2,"0")).join("");
const fromHex = str => new Uint8Array((str.match(/.{1,2}/g)||[]).map(x=>parseInt(x,16)));

async function passwordHash(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2", salt:fromHex(saltHex), iterations:210000, hash:"SHA-256"}, key, 256);
  return hex(bits);
}
async function tokenHash(token) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(token)));
}
async function body(req) {
  try { return await req.json(); } catch { return {}; }
}
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || ""); }
function validSlug(slug) { return /^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])?$/.test(slug || ""); }

async function getAdmin(request, env) {
  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return null;
  const hash = await tokenHash(token);
  return await env.DB.prepare(
    `SELECT admins.id, admins.email FROM sessions
     JOIN admins ON admins.id=sessions.admin_id
     WHERE sessions.token_hash=? AND sessions.expires_at > datetime('now')`
  ).bind(hash).first();
}
async function requireAdmin(request, env) {
  const admin = await getAdmin(request, env);
  return admin || null;
}

async function api(request, env, url) {
  const path = url.pathname;
  if (request.method === "OPTIONS") return new Response(null, {headers:{
    "access-control-allow-origin":"*", "access-control-allow-methods":"GET,POST,PUT,DELETE,OPTIONS",
    "access-control-allow-headers":"content-type,authorization"
  }});

  if (path === "/api/setup-status" && request.method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    return json({setupRequired: !row || row.n === 0});
  }

  if (path === "/api/setup" && request.method === "POST") {
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    if (count.n > 0) return json({error:"تم إنشاء المدير الرئيسي بالفعل"}, 409);
    const data = await body(request);
    const email = String(data.email || "").trim().toLowerCase();
    const password = String(data.password || "");
    if (!validEmail(email) || password.length < 12)
      return json({error:"أدخل بريداً صحيحاً وكلمة مرور 12 حرفاً على الأقل"}, 400);
    const id = uid(), salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await passwordHash(password, salt);
    await env.DB.prepare("INSERT INTO admins(id,email,password_hash,password_salt) VALUES(?,?,?,?)")
      .bind(id,email,hash,salt).run();
    return json({ok:true});
  }

  if (path === "/api/login" && request.method === "POST") {
    const data = await body(request);
    const email = String(data.email || "").trim().toLowerCase();
    const password = String(data.password || "");
    const admin = await env.DB.prepare("SELECT * FROM admins WHERE email=?").bind(email).first();
    if (!admin) return json({error:"بيانات الدخول غير صحيحة"}, 401);
    const hash = await passwordHash(password, admin.password_salt);
    if (hash !== admin.password_hash) return json({error:"بيانات الدخول غير صحيحة"}, 401);
    const token = hex(crypto.getRandomValues(new Uint8Array(32)));
    const tokenDigest = await tokenHash(token);
    await env.DB.prepare("INSERT INTO sessions(token_hash,admin_id,expires_at) VALUES(?,?,datetime('now','+12 hours'))")
      .bind(tokenDigest,admin.id).run();
    return json({token, email:admin.email});
  }

  if (path.startsWith("/api/")) {
    const admin = await requireAdmin(request, env);
    if (!admin) return json({error:"يلزم تسجيل الدخول مرة أخرى"}, 401);

    if (path === "/api/logout" && request.method === "POST") {
      const auth = request.headers.get("authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await tokenHash(token)).run();
      return json({ok:true});
    }

    if (path === "/api/summary" && request.method === "GET") {
      const row = await env.DB.prepare(`
        SELECT COUNT(*) total,
        SUM(CASE WHEN subscription_status='active' AND (paid_until IS NULL OR paid_until>=date('now')) THEN 1 ELSE 0 END) active,
        SUM(CASE WHEN subscription_status!='active' OR (paid_until IS NOT NULL AND paid_until<date('now')) THEN 1 ELSE 0 END) inactive
        FROM businesses`).first();
      const revenue = await env.DB.prepare("SELECT COALESCE(SUM(amount),0) total FROM payments WHERE status='paid' AND strftime('%Y-%m',created_at)=strftime('%Y-%m','now')").first();
      return json({total:row.total||0,active:row.active||0,inactive:row.inactive||0,revenue:revenue.total||0});
    }

    if (path === "/api/businesses" && request.method === "GET") {
      const rows = await env.DB.prepare("SELECT * FROM businesses ORDER BY created_at DESC").all();
      return json(rows.results || []);
    }

    if (path === "/api/businesses" && request.method === "POST") {
      const d = await body(request);
      const name = String(d.name||"").trim();
      const slug = String(d.slug||"").trim().toLowerCase();
      const email = String(d.owner_email||"").trim().toLowerCase();
      const price = Number(d.monthly_price);
      if (!name || !validSlug(slug) || !Number.isInteger(price) || price < 0)
        return json({error:"تحقق من الاسم والرابط وسعر الاشتراك"},400);
      if (email && !validEmail(email)) return json({error:"بريد صاحب النشاط غير صحيح"},400);
      const id=uid();
      try {
        await env.DB.prepare(`INSERT INTO businesses(id,name,slug,owner_email,site_url,monthly_price)
          VALUES(?,?,?,?,?,?)`).bind(id,name,slug,email||null,String(d.site_url||"").trim()||null,price).run();
      } catch { return json({error:"الرابط المختصر مستخدم بالفعل"},409); }
      return json({ok:true,id});
    }

    const match = path.match(/^\/api\/businesses\/([a-f0-9-]+)$/);
    if (match && request.method === "PUT") {
      const id=match[1], d=await body(request);
      const status=String(d.subscription_status||"");
      if (!["active","pending","suspended","cancelled"].includes(status))
        return json({error:"حالة الاشتراك غير صحيحة"},400);
      await env.DB.prepare(`UPDATE businesses SET subscription_status=?,paid_until=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`)
        .bind(status,d.paid_until||null,id).run();
      return json({ok:true});
    }

    const payMatch = path.match(/^\/api\/businesses\/([a-f0-9-]+)\/payments$/);
    if (payMatch && request.method === "POST") {
      const id=payMatch[1], d=await body(request);
      const amount=Number(d.amount), method=String(d.method||"cash");
      if (!Number.isInteger(amount)||amount<=0||!["cash","instapay","bank","other"].includes(method))
        return json({error:"تحقق من مبلغ وطريقة الدفع"},400);
      const start=String(d.period_start||new Date().toISOString().slice(0,10));
      const end=String(d.period_end||"");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(end)) return json({error:"حدد تاريخ انتهاء صحيح"},400);
      await env.DB.prepare(`INSERT INTO payments(id,business_id,amount,method,status,period_start,period_end,reference,notes)
        VALUES(?,?,?,?, 'paid',?,?,?,?,?)`.replace("?,?,?,?, 'paid',?,?,?,?,?","?,?,?,?, 'paid',?,?,?,?)"))
        .bind(uid(),id,amount,method,start,end,String(d.reference||""),String(d.notes||"")).run();
      await env.DB.prepare(`UPDATE businesses SET subscription_status='active',paid_until=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`)
        .bind(end,id).run();
      return json({ok:true});
    }

    if (path === "/api/payments" && request.method === "GET") {
      const rows=await env.DB.prepare(`SELECT p.*,b.name business_name,b.slug FROM payments p
        JOIN businesses b ON b.id=p.business_id ORDER BY p.created_at DESC LIMIT 200`).all();
      return json(rows.results||[]);
    }
    return json({error:"المسار غير موجود"},404);
  }

  if (path.startsWith("/tenant/") && request.method === "GET") {
    const slug=path.split("/")[2];
    const b=await env.DB.prepare("SELECT name,slug,subscription_status,paid_until FROM businesses WHERE slug=?").bind(slug).first();
    if (!b) return json({active:false,reason:"not_found"},404);
    const active=b.subscription_status==="active" && (!b.paid_until || b.paid_until>=new Date().toISOString().slice(0,10));
    return json({active,name:b.name,reason:active?null:"subscription_inactive"});
  }
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      const url=new URL(request.url);
      if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/tenant/"))
        return await api(request,env,url);
      return env.ASSETS.fetch(request);
    } catch (e) {
      // Diagnostic logging: details appear in Cloudflare Workers Observability.
      console.error("LOYALTY_MASTER_API_ERROR", {
        message: e && e.message ? e.message : String(e),
        stack: e && e.stack ? e.stack : null,
        path: new URL(request.url).pathname,
        method: request.method
      });
      return json({error:"حدث خطأ داخلي في الخادم", requestId: crypto.randomUUID()},500);
    }
  }
};
