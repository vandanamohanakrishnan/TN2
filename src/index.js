// Tamil Nadu Police Command & Control – Cloudflare Worker (D1 + R2 + static assets)
const TE = new TextEncoder(), TD = new TextDecoder();
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", ...h } });
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const b64 = u => btoa(String.fromCharCode(...u)), ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const STATUS = ["Registered", "Under Investigation", "Pending", "Charge Sheet Filed", "Trial in Progress", "Solved", "Closed"];
const DOCST = ["Available", "Pending Verification", "Confirmed Missing", "Located", "Restored", "Closed"];
const ENUMS = { status_firs: STATUS, status_cases: STATUS, status_missing: ["Untraced", "Traced"], status_stations: ["Active", "Inactive"], rank: ["Inspector", "Sub-Inspector", "Head Constable", "Constable"], duty_status: ["On Duty", "On Leave", "Suspended", "Transferred"], kind: ["Leave", "Attendance", "Transfer", "Promotion"],
  category_documents: ["FIR Records", "Investigation Reports", "Case Files", "Charge Sheets", "Court Documents", "Missing-Person Reports", "Personnel Records", "Administrative Records", "Duty Registers", "General Diary", "Other"] };
const ALL = ["super_admin", "district_admin", "sho", "officer", "records"], ADM = ["super_admin", "district_admin"];
const RES = {
  stations: { c: ["code", "name", "district_id", "address", "phone", "email", "sho_name", "established", "sanctioned", "facilities", "status"], r: ["code", "name", "district_id"], s: ["code", "name", "sho_name"], st: "status", d: "established", w: ["super_admin", "district_admin", "sho"], x: ["updated"] },
  personnel: { c: ["emp_id", "name", "rank", "station_id", "department", "phone", "joined", "duty_status", "responsibilities"], r: ["emp_id", "name", "rank", "station_id"], s: ["emp_id", "name", "rank"], st: "duty_status", d: "joined", enc: ["phone"], w: ["super_admin", "district_admin", "sho"] },
  history: { c: ["personnel_id", "station_id", "kind", "detail", "on_date"], r: ["personnel_id", "station_id", "kind"], s: ["kind", "detail"], st: "kind", d: "on_date", w: ["super_admin", "district_admin", "sho"] },
  firs: { c: ["fir_no", "reg_date", "station_id", "complainant", "description", "offence", "sections", "accused", "io", "court_ref", "status"], r: ["fir_no", "reg_date", "station_id", "complainant"], s: ["fir_no", "offence", "io"], st: "status", d: "reg_date", enc: ["complainant", "accused"], w: ["super_admin", "district_admin", "sho", "records"] },
  cases: { c: ["case_id", "fir_id", "station_id", "category", "io", "reg_date", "status", "hearing_status", "closure_date", "outcome"], r: ["case_id", "station_id", "status"], s: ["case_id", "category", "io"], st: "status", d: "reg_date", w: ["super_admin", "district_admin", "sho", "officer"] },
  updates: { c: ["case_id", "station_id", "note", "on_date"], r: ["case_id", "station_id", "note"], s: ["note"], d: "on_date", w: ["super_admin", "district_admin", "sho", "officer"] },
  missing: { c: ["ref_id", "name", "age", "reported", "last_location", "station_id", "complaint", "io", "fir_ref", "status", "traced_date"], r: ["ref_id", "name", "reported", "station_id"], s: ["ref_id", "name", "io"], st: "status", d: "reported", enc: ["last_location", "complaint"], w: ["super_admin", "district_admin", "sho", "officer"] },
  documents: { c: ["ref_no", "title", "category", "station_id", "archived"], r: ["ref_no", "title", "category", "station_id"], s: ["ref_no", "title", "category"], st: "availability", d: "uploaded", w: ["super_admin", "district_admin", "sho", "records"] },
};
const INTS = /^(age|sanctioned|archived|.*_id)$/, DATE = /(date|reg_date|reported|joined|established|on_date)$/;
const today = () => new Date().toISOString().slice(0, 10), nowts = () => new Date().toISOString().slice(0, 19).replace("T", " ");
// ---- crypto
async function pbk(pw, salt) { const k = await crypto.subtle.importKey("raw", TE.encode(pw), "PBKDF2", false, ["deriveBits"]); return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: TE.encode(salt), iterations: 100000 }, k, 256)) }
const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0 };
const hmacKey = env => crypto.subtle.importKey("raw", TE.encode(env.SECRET_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
async function mkToken(env, u) { const p = btoa(JSON.stringify({ id: u.id, u: u.username, r: u.role, d: u.district_id, s: u.station_id, exp: Date.now() + 8 * 36e5 })); return p + "." + hex(await crypto.subtle.sign("HMAC", await hmacKey(env), TE.encode(p))) }
async function rdToken(env, t) { try { const [p, s] = t.split("."); if (!eq(s, hex(await crypto.subtle.sign("HMAC", await hmacKey(env), TE.encode(p))))) return null; const o = JSON.parse(atob(p)); return o.exp > Date.now() ? o : null } catch { return null } }
const aesKey = async env => crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", TE.encode("enc:" + env.SECRET_KEY)), "AES-GCM", false, ["encrypt", "decrypt"]);
async function enc(env, v) { if (v == null || v === "") return v; const iv = crypto.getRandomValues(new Uint8Array(12)), ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(env), TE.encode(String(v)))); const o = new Uint8Array(12 + ct.length); o.set(iv); o.set(ct, 12); return "enc:" + b64(o) }
async function dec(env, v) { if (typeof v !== "string" || !v.startsWith("enc:")) return v; try { const o = ub64(v.slice(4)); return TD.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: o.slice(0, 12) }, await aesKey(env), o.slice(12))) } catch { return "[unreadable]" } }
// ---- helpers
const Q = env => (sql, ...a) => env.DB.prepare(sql).bind(...a).all().then(r => r.results);
const audit = (env, user, action, detail = "") => env.DB.prepare("INSERT INTO audit_logs(user,action,detail,at) VALUES(?,?,?,?)").bind(user, action, detail, nowts()).run();
const notify = (env, sid, text, kind) => env.DB.prepare("INSERT INTO notifications(station_id,text,kind,at) VALUES(?,?,?,?)").bind(sid || null, text, kind, nowts()).run();
// station scope: role-forced + optional filters
function stSub(u, qs = {}) { const w = ["1=1"], a = []; if (u.r === "district_admin") { w.push("district_id=?"); a.push(u.d) } else if (["sho", "officer", "records"].includes(u.r)) { w.push("id=?"); a.push(u.s) }
  const d = +qs.district, s = +qs.station; if (d) { w.push("district_id=?"); a.push(d) } if (s) { w.push("id=?"); a.push(s) } return ["SELECT id FROM stations WHERE " + w.join(" AND "), a] }
async function validate(R, t, b) { const e = []; for (const k of R.r) if (String(b[k] ?? "").trim() === "") e.push(k + " is required");
  for (const k of R.c) { const v = b[k]; if (v == null || v === "") continue; if (INTS.test(k) && !/^\d+$/.test(String(v))) e.push(k + " must be a whole number"); if (DATE.test(k) && !/^\d{4}-\d{2}-\d{2}$/.test(v)) e.push(k + " must be YYYY-MM-DD");
    const en = ENUMS[k + "_" + t] || ENUMS[k]; if (en && !en.includes(v)) e.push(k + " is invalid"); if (String(v).length > 2000) e.push(k + " too long") } return e }
async function out(env, u, t, rows) { const R = RES[t]; for (const r of rows) for (const k of R.enc || []) { r[k] = u.r === "officer" && t === "personnel" ? "••••••" : await dec(env, r[k]) } return rows }
const EXT = { pdf: "application/pdf", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png" };
const MAGIC = { pdf: [0x25, 0x50, 0x44, 0x46], docx: [0x50, 0x4b], jpg: [0xff, 0xd8], jpeg: [0xff, 0xd8], png: [0x89, 0x50, 0x4e, 0x47] };
async function dashboard(env, u, qs) { const q = Q(env), [sub, sa] = stSub(u, qs), S = `station_id IN (${sub})`, one = async (sql, ...a) => Object.values((await q(sql, ...a))[0])[0], y = new Date().getUTCFullYear();
  const months = []; for (let i = 11; i >= 0; i--) { const d = new Date(); d.setUTCDate(1); d.setUTCMonth(d.getUTCMonth() - i); months.push(d.toISOString().slice(0, 7)) }
  const series = async (tb, extra = "") => { const m = Object.fromEntries((await q(`SELECT substr(reg_date,1,7) m,COUNT(*) n FROM ${tb} WHERE ${S} AND reg_date>=? ${extra} GROUP BY 1`, ...sa, months[0] + "-01")).map(r => [r.m, r.n])); return months.map(x => m[x] || 0) };
  const kv = async (sql, ...a) => Object.fromEntries((await q(sql, ...a)).map(r => [r.k, r.n])), sanc = await one(`SELECT COALESCE(SUM(sanctioned),0) FROM stations WHERE id IN (${sub})`, ...sa), pers = await one(`SELECT COUNT(*) FROM personnel WHERE ${S}`, ...sa);
  const cs = await q(`SELECT status k,COUNT(*) n FROM cases WHERE ${S} GROUP BY 1 ORDER BY n DESC`, ...sa);
  return { synced: nowts() + " UTC", scope: { role: u.r },
    kpi: { stations: await one(`SELECT COUNT(*) FROM stations WHERE id IN (${sub})`, ...sa), personnel: pers, firs_year: await one(`SELECT COUNT(*) FROM firs WHERE ${S} AND reg_date>=?`, ...sa, y + "-01-01"), total_firs: await one(`SELECT COUNT(*) FROM firs WHERE ${S}`, ...sa),
      total_cases: await one(`SELECT COUNT(*) FROM cases WHERE ${S}`, ...sa), active_cases: await one(`SELECT COUNT(*) FROM cases WHERE ${S} AND status NOT IN('Solved','Closed')`, ...sa), solved: await one(`SELECT COUNT(*) FROM cases WHERE ${S} AND status IN('Solved','Closed')`, ...sa),
      pending_inv: await one(`SELECT COUNT(*) FROM firs WHERE ${S} AND status='Under Investigation'`, ...sa), overdue: await one(`SELECT COUNT(*) FROM firs WHERE ${S} AND status='Under Investigation' AND reg_date<?`, ...sa, new Date(Date.now() - 90 * 864e5).toISOString().slice(0, 10)),
      missing_total: await one(`SELECT COUNT(*) FROM missing WHERE ${S}`, ...sa), missing_active: await one(`SELECT COUNT(*) FROM missing WHERE ${S} AND status='Untraced'`, ...sa), traced: await one(`SELECT COUNT(*) FROM missing WHERE ${S} AND status='Traced'`, ...sa),
      docs: await one(`SELECT COUNT(*) FROM documents WHERE ${S}`, ...sa), docs_unavail: await one(`SELECT COUNT(*) FROM documents WHERE ${S} AND availability!='Available'`, ...sa), pending_admin: await one(`SELECT COUNT(*) FROM documents WHERE ${S} AND availability='Pending Verification'`, ...sa) },
    ranks: await kv(`SELECT rank k,COUNT(*) n FROM personnel WHERE ${S} GROUP BY 1`, ...sa), fir_status: await kv(`SELECT status k,COUNT(*) n FROM firs WHERE ${S} GROUP BY 1`, ...sa), doc_status: await kv(`SELECT availability k,COUNT(*) n FROM documents WHERE ${S} GROUP BY 1`, ...sa),
    months: months.map(m => m.slice(5)), firs: await series("firs"), cases: await series("cases"), solved_series: await series("cases", "AND status IN('Solved','Closed')"),
    strength: { sanctioned: sanc, in_position: pers, vacancies: Math.max(0, sanc - pers), pct: sanc ? Math.round(100 * Math.min(pers, sanc) / sanc) : 0 },
    districts: await q(`SELECT d.name,COUNT(f.id) firs,COUNT(DISTINCT s.id) stations FROM districts d JOIN stations s ON s.district_id=d.id AND s.id IN (${sub}) LEFT JOIN firs f ON f.station_id=s.id GROUP BY d.id ORDER BY firs DESC`, ...sa),
    case_status: cs.map(r => ({ status: r.k, n: r.n })),
    recent: await q(`SELECT text,at FROM notifications WHERE station_id IS NULL OR ${S} ORDER BY id DESC LIMIT 5`, ...sa),
    stations: await q(`SELECT s.name,d.name district,(SELECT COUNT(*) FROM personnel p WHERE p.station_id=s.id) personnel,(SELECT COUNT(*) FROM firs f WHERE f.station_id=s.id AND f.reg_date>=?) firs,s.sanctioned,s.status FROM stations s JOIN districts d ON d.id=s.district_id WHERE s.id IN (${sub}) ORDER BY personnel DESC LIMIT 5`, new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10), ...sa),
    unread: await one(`SELECT COUNT(*) FROM notifications WHERE read=0 AND (station_id IS NULL OR ${S})`, ...sa) } }
async function handle(req, env) {
  const url = new URL(req.url), p = url.pathname, m = req.method, qs = Object.fromEntries(url.searchParams), q = Q(env);
  if (!env.SECRET_KEY) return J({ error: "SECRET_KEY is not configured (run: wrangler secret put SECRET_KEY)" }, 500);
  if (p === "/api/health") return J({ ok: true });
  if (p === "/api/login" && m === "POST") { const b = await req.json().catch(() => ({})), r = (await q("SELECT * FROM users WHERE username=?", String(b.username || "")))[0];
    if (!r || r.fails >= 10 || !eq(await pbk(String(b.password || ""), r.pw.split("$")[0]), r.pw.split("$")[1])) { if (r) await env.DB.prepare("UPDATE users SET fails=fails+1 WHERE id=?").bind(r.id).run(); await audit(env, b.username || "?", "LOGIN_FAILED"); return J({ error: "Invalid credentials" }, 401) }
    await env.DB.prepare("UPDATE users SET fails=0 WHERE id=?").bind(r.id).run(); await audit(env, r.username, "LOGIN"); return J({ token: await mkToken(env, r), user: r.username, role: r.role }) }
  const u = await rdToken(env, (req.headers.get("Authorization") || "").replace("Bearer ", "") || qs.token || ""); if (!u) return J({ error: "Authentication required" }, 401);
  if (p === "/api/dashboard") return J(await dashboard(env, u, qs));
  if (p === "/api/meta") return J({ res: Object.fromEntries(Object.entries(RES).map(([k, v]) => [k, { cols: v.c, required: v.r, st: v.st || null, canWrite: v.w.includes(u.r) }])), enums: ENUMS, role: u.r, docst: DOCST });
  if (p === "/api/lookups") { const [sub, sa] = stSub(u); return J({ districts: await q("SELECT id,name FROM districts ORDER BY name"), stations: await q(`SELECT id,name,district_id FROM stations WHERE id IN (${sub}) ORDER BY name`, ...sa) }) }
  if (p === "/api/password" && m === "POST") { const b = await req.json().catch(() => ({})), r = (await q("SELECT * FROM users WHERE id=?", u.id))[0], np = String(b.new || "");
    if (!eq(await pbk(String(b.old || ""), r.pw.split("$")[0]), r.pw.split("$")[1])) return J({ error: "Current password is incorrect" }, 400);
    if (np.length < 10 || !/[a-z]/.test(np) || !/[A-Z]/.test(np) || !/\d/.test(np)) return J({ error: "New password needs 10+ chars with upper, lower and a digit" }, 400);
    const salt = hex(crypto.getRandomValues(new Uint8Array(4))); await env.DB.prepare("UPDATE users SET pw=? WHERE id=?").bind(salt + "$" + await pbk(np, salt), u.id).run(); await audit(env, u.u, "PASSWORD_CHANGE"); return J({ ok: true }) }
  if (p === "/api/users" && u.r === "super_admin") { if (m === "GET") return J(await q("SELECT id,username,role,district_id,station_id FROM users ORDER BY id"));
    if (m === "POST") { const b = await req.json().catch(() => ({})); if (!/^[a-z0-9_.]{3,30}$/.test(b.username || "") || !ALL.includes(b.role) || String(b.password || "").length < 10) return J({ error: "Invalid user: username a-z0-9_. (3-30), valid role, password 10+ chars" }, 400);
      const salt = hex(crypto.getRandomValues(new Uint8Array(4))); try { await env.DB.prepare("INSERT INTO users(username,pw,role,district_id,station_id) VALUES(?,?,?,?,?)").bind(b.username, salt + "$" + await pbk(b.password, salt), b.role, b.district_id || null, b.station_id || null).run() } catch { return J({ error: "Username already exists" }, 409) } await audit(env, u.u, "USER_CREATE", b.username); return J({ ok: true }) } }
  if (p === "/api/audit") { if (u.r !== "super_admin") return J({ error: "Forbidden" }, 403); return J(await q("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200")) }
  if (p === "/api/notifications") { const [sub, sa] = stSub(u), S = `(station_id IS NULL OR station_id IN (${sub}))`; if (m === "POST") { await env.DB.prepare(`UPDATE notifications SET read=1 WHERE ${S}`).bind(...sa).run(); return J({ ok: true }) } return J(await q(`SELECT * FROM notifications WHERE ${S} ORDER BY id DESC LIMIT 100`, ...sa)) }
  if (p === "/api/search") { const term = "%" + (qs.q || "") + "%", [sub, sa] = stSub(u), res = {}; if ((qs.q || "").length < 2) return J({ error: "Enter at least 2 characters" }, 400);
    for (const t of Object.keys(RES)) { const R = RES[t], S = (t === "stations" ? "t.id" : "t.station_id") + ` IN (${sub})`, sr = R.s.filter(k => !(R.enc || []).includes(k)); res[t] = (await out(env, u, t, await q(`SELECT t.* FROM ${t} t WHERE ${S} AND (${sr.map(k => `t.${k} LIKE ?`).join(" OR ")}) LIMIT 5`, ...sa, ...sr.map(() => term)))) }
    return J(res) }
  const mt = p.match(/^\/api\/(\w+)(?:\/(\d+))?(?:\/(file|versions|track))?$/); if (!mt || !RES[mt[1]]) return J({ error: "Unknown endpoint" }, 404);
  const t = mt[1], id = mt[2] && +mt[2], sub2 = mt[3], R = RES[t], [sub, sa] = stSub(u), SC = (t === "stations" ? "id" : "station_id") + ` IN (${sub})`;
  try {
    if (m === "GET" && !sub2) { const page = Math.max(1, +qs.page || 1), size = 10, w = [`t.${t === "stations" ? "id" : "station_id"} IN (${stSub(u, qs)[0]})`], a = [...stSub(u, qs)[1]];
      if (qs.q) { const sr = R.s.filter(k => !(R.enc || []).includes(k)); w.push("(" + sr.map(k => `t.${k} LIKE ?`).join(" OR ") + ")"); a.push(...sr.map(() => `%${qs.q}%`)) }
      if (qs.status && R.st) { w.push(`t.${R.st}=?`); a.push(qs.status) } if (qs.unavail && t === "documents") w.push("t.availability!='Available'");
      if (qs.from && R.d) { w.push(`t.${R.d}>=?`); a.push(qs.from) } if (qs.to && R.d) { w.push(`t.${R.d}<=?`); a.push(qs.to) }
      const join = t === "stations" ? "LEFT JOIN districts s ON s.id=t.district_id" : "LEFT JOIN stations s ON s.id=t.station_id", where = "WHERE " + w.join(" AND "), all = qs.all === "1";
      const total = (await q(`SELECT COUNT(*) n FROM ${t} t ${join} ${where}`, ...a))[0].n, rows = await q(`SELECT t.*, s.name ref_name FROM ${t} t ${join} ${where} ORDER BY t.id DESC LIMIT ${all ? 5000 : size} OFFSET ${all ? 0 : (page - 1) * size}`, ...a);
      if (all) await audit(env, u.u, "EXPORT", t); return J({ rows: await out(env, u, t, rows), total, page, pages: Math.max(1, Math.ceil(total / size)) }) }
    if (t === "documents" && id && m === "GET" && sub2 === "versions") { if (!(await q(`SELECT 1 FROM documents WHERE id=? AND ${SC}`, id, ...sa)).length) return J({ error: "Not found" }, 404); return J(await q("SELECT id,version,file_name,size,uploaded_by,at FROM doc_versions WHERE doc_id=? ORDER BY version DESC", id)) }
    if (t === "documents" && id && m === "GET" && sub2 === "file") { const d = (await q(`SELECT * FROM documents WHERE id=? AND ${SC}`, id, ...sa))[0]; if (!d) return J({ error: "Not found" }, 404);
      const v = (await q("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", id, +qs.v || d.version))[0]; if (!v) return J({ error: "No file uploaded" }, 404); const o = await env.FILES.get(v.file_key); if (!o) return J({ error: "File missing in storage" }, 404);
      await audit(env, u.u, "DOWNLOAD", `${d.ref_no} v${v.version}`); const ext = v.file_name.split(".").pop().toLowerCase();
      return new Response(o.body, { headers: { "Content-Type": EXT[ext] || "application/octet-stream", "Content-Disposition": `attachment; filename="${v.file_name.replace(/[^\w.\- ]/g, "_")}"`, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" } }) }
    if (!R.w.includes(u.r) && !(t === "documents" && sub2 === "track" && ALL.includes(u.r))) return J({ error: "Your role cannot modify this module" }, 403);
    if (t === "documents" && id && m === "POST" && sub2 === "track") { const b = await req.json().catch(() => ({})), d = (await q(`SELECT * FROM documents WHERE id=? AND ${SC}`, id, ...sa))[0]; if (!d) return J({ error: "Not found" }, 404);
      if (!DOCST.includes(b.status)) return J({ error: "Invalid status" }, 400); if (b.status !== "Pending Verification" && !["super_admin", "district_admin", "sho"].includes(u.r)) return J({ error: "Only SHO/administrators can verify, resolve or close" }, 403);
      await env.DB.prepare("UPDATE documents SET availability=?,follow_up=?,reported_by=COALESCE(reported_by,?),reported_on=COALESCE(reported_on,?),last_available=COALESCE(last_available,?) WHERE id=?").bind(b.status, String(b.note || "").slice(0, 500), u.u, today(), d.uploaded, id).run();
      if (b.status === "Pending Verification") await notify(env, d.station_id, `Document ${d.ref_no} reported unavailable – verification pending`, "doc"); await audit(env, u.u, "DOC_TRACK", `${d.ref_no} -> ${b.status}`); return J({ ok: true }) }
    if (t === "documents" && id && m === "PUT" && sub2 === "file") { const d = (await q(`SELECT * FROM documents WHERE id=? AND ${SC}`, id, ...sa))[0]; if (!d) return J({ error: "Not found" }, 404); const name = (req.headers.get("X-File-Name") || "").replace(/[^\w.\- ]/g, "_"), ext = name.split(".").pop().toLowerCase();
      if (!EXT[ext]) return J({ error: "Only PDF, DOCX, JPG, PNG allowed" }, 400); const buf = await req.arrayBuffer(); if (!buf.byteLength || buf.byteLength > 10 * 1024 * 1024) return J({ error: "File must be 1 byte – 10 MB" }, 400);
      const head = new Uint8Array(buf.slice(0, 4)); if (!MAGIC[ext].every((x, i) => head[i] === x)) return J({ error: "File content does not match its extension" }, 400);
      const ver = d.version + 1, key = `docs/${id}/v${ver}-${hex(crypto.getRandomValues(new Uint8Array(6)))}`; await env.FILES.put(key, buf);
      await env.DB.batch([env.DB.prepare("INSERT INTO doc_versions(doc_id,version,file_key,file_name,size,uploaded_by,at) VALUES(?,?,?,?,?,?,?)").bind(id, ver, key, name, buf.byteLength, u.u, nowts()), env.DB.prepare("UPDATE documents SET version=?,file_name=?,uploaded_by=?,uploaded=? WHERE id=?").bind(ver, name, u.u, today(), id)]);
      await notify(env, d.station_id, `Document uploaded – ${d.ref_no} v${ver}`, "doc"); await audit(env, u.u, "UPLOAD", `${d.ref_no} v${ver}`); return J({ ok: true, version: ver }) }
    if (sub2) return J({ error: "Unsupported" }, 404);
    if (m === "DELETE") { if (!ADM.includes(u.r)) return J({ error: "Only administrators can delete" }, 403); if (t === "documents") { for (const v of await q("SELECT file_key FROM doc_versions WHERE doc_id=?", id)) await env.FILES.delete(v.file_key) }
      const r = await env.DB.prepare(`DELETE FROM ${t} WHERE id=? AND ${SC}`).bind(id, ...sa).run(); if (!r.meta.changes) return J({ error: "Not found" }, 404); await audit(env, u.u, "DELETE", `${t}#${id}`); return J({ ok: true }) }
    if (m !== "POST" && m !== "PUT") return J({ error: "Method not allowed" }, 405); const b = await req.json().catch(() => null); if (!b) return J({ error: "Invalid JSON" }, 400);
    if (t === "stations" && m === "POST" && !ADM.includes(u.r)) return J({ error: "Only administrators can add stations" }, 403);
    if (u.r === "district_admin" && t === "stations") b.district_id = u.d; if (["sho", "officer", "records"].includes(u.r) && t !== "stations") b.station_id = u.s;
    const errs = await validate(R, t, b); if (errs.length) return J({ error: errs.join("; ") }, 400);
    if (t !== "stations" && !(await q(`SELECT 1 FROM stations WHERE id=? AND id IN (${sub})`, +b.station_id, ...sa)).length) return J({ error: "Station is outside your jurisdiction" }, 403);
    const cols = [...R.c], vals = []; for (const k of cols) { let v = b[k] === "" || b[k] == null ? null : b[k]; if (INTS.test(k) && v !== null) v = +v; if ((R.enc || []).includes(k)) v = await enc(env, v); vals.push(v) }
    if (t === "stations") { cols.push("updated"); vals.push(today()) } if (t === "documents" && m === "POST") { cols.push("uploaded_by", "uploaded"); vals.push(u.u, today()) } if (t === "updates") { cols.push("by"); vals.push(u.u) }
    let rid = id; if (m === "POST") { const r = await env.DB.prepare(`INSERT INTO ${t}(${cols.map(c => `"${c}"`)}) VALUES(${cols.map(() => "?")})`).bind(...vals).run(); rid = r.meta.last_row_id;
      if (t === "firs") await notify(env, +b.station_id, `New FIR Registered – ${b.fir_no}`, "fir"); if (t === "missing") await notify(env, +b.station_id, `Missing Person Reported – ${b.ref_id}`, "missing"); if (t === "cases") await notify(env, +b.station_id, `New Case – ${b.case_id}`, "case") }
    else { const r = await env.DB.prepare(`UPDATE ${t} SET ${cols.map(c => `"${c}"=?`)} WHERE id=? AND ${SC}`).bind(...vals, id, ...sa).run(); if (!r.meta.changes) return J({ error: "Not found" }, 404); if (t === "personnel" || t === "firs") await notify(env, +b.station_id, `${t === "firs" ? "FIR" : "Personnel record"} updated – ${b.fir_no || b.emp_id}`, "update") }
    await audit(env, u.u, m, `${t}#${rid}`); return J({ ok: true, id: rid });
  } catch (e) { const s = String(e.message || e); if (/UNIQUE/.test(s)) return J({ error: "Duplicate value for a unique field" }, 409); if (/FOREIGN KEY/.test(s)) return J({ error: "Invalid reference or record still in use" }, 409); return J({ error: "Server error" }, 500) }
}
export default { async fetch(req, env) { try { return await handle(req, env) } catch (e) { return J({ error: "Server error" }, 500) } } };
