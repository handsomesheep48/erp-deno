const enc = new TextEncoder();
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});
const id = () => crypto.randomUUID();
const hex = (b) => [...b instanceof Uint8Array ? b : new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
async function sha(s) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}
const PBKDF2_ITERS = 1e5;
async function hashPassword(password, salt, iterations = PBKDF2_ITERS) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations, hash: "SHA-256" },
    key,
    256
  );
  return `${salt}:${hex(bits)}`;
}
async function verifyPassword(password, stored) {
  const [salt] = stored.split(":");
  for (const iterations of [PBKDF2_ITERS, 12e4]) {
    try {
      if (await hashPassword(password, salt, iterations) === stored) return true;
    } catch {
    }
  }
  return false;
}
async function currentUser(req, env) {
  const token = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
  if (!token) return null;
  const row = await env.DB.prepare(
    "SELECT u.id,u.username,u.display_name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1"
  ).bind(await sha(token), Math.floor(Date.now() / 1e3)).first();
  return row || null;
}
function allowed(user, roles) {
  return roles.includes(user.role);
}
async function requireUser(req, env) {
  return currentUser(req, env);
}
const ITEM_TYPES = ["FINISHED", "SEMI_FINISHED", "RAW_MATERIAL", "PACKAGING", "AUXILIARY"];
const FINISHED_TYPES = ["FINISHED"];
const PURCHASABLE_TYPES = ["SEMI_FINISHED", "RAW_MATERIAL", "PACKAGING", "AUXILIARY"];
const BOM_STATUSES = ["DRAFT", "ACTIVE", "OBSOLETE"];
const text = (v, max = 500) => String(v ?? "").trim().slice(0, max);
const num = (v) => Number(v);
const productFields = `
  id,sku,name,item_type,category,brand,model,english_name,unit,spec,
  barcode,drawing_no,description,cost_price,sale_price,active,created_at
`;
const optionalPrice = (v) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : 0;
};
const PRODUCT_TYPE_ALIASES = {
  "\u6210\u54C1": "FINISHED",
  "\u4EA7\u6210\u54C1": "FINISHED",
  "\u5546\u54C1": "FINISHED",
  "\u534A\u6210\u54C1": "SEMI_FINISHED",
  "\u534A\u5236\u54C1": "SEMI_FINISHED",
  "\u539F\u6750\u6599": "RAW_MATERIAL",
  "\u539F\u6599": "RAW_MATERIAL",
  "\u6750\u6599": "RAW_MATERIAL",
  "\u5305\u88C5\u6750\u6599": "PACKAGING",
  "\u5305\u88C5": "PACKAGING",
  "\u5305\u6750": "PACKAGING",
  "\u8F85\u52A9\u6750\u6599": "AUXILIARY",
  "\u8F85\u6599": "AUXILIARY",
  finished: "FINISHED",
  semifinished: "SEMI_FINISHED",
  semi_finished: "SEMI_FINISHED",
  rawmaterial: "RAW_MATERIAL",
  raw_material: "RAW_MATERIAL",
  packaging: "PACKAGING",
  auxiliary: "AUXILIARY"
};
const productImportText = (v, max) => String(v ?? "").trim().slice(0, max);
function normalizeProductType(v) {
  const s = productImportText(v, 40);
  if (!s) return "FINISHED";
  const code = PRODUCT_TYPE_ALIASES[s.toLowerCase()] || PRODUCT_TYPE_ALIASES[s] || s.toUpperCase().replace(/[\s-]+/g, "_");
  return ITEM_TYPES.includes(code) ? code : "";
}
function buildProductImport(rows, existing, mode) {
  const errors = [];
  const inserts = [];
  const updates = [];
  const seen = /* @__PURE__ */ new Set();
  let skipped = 0, duplicates = 0;
  rows.forEach((r, i) => {
    const line = Number(r?.line) || i + 2;
    const sku = productImportText(r?.sku, 80);
    const name = productImportText(r?.name, 160);
    const key = sku.toLowerCase();
    const problems = [];
    if (!sku) problems.push("SKU \u4E0D\u80FD\u4E3A\u7A7A");
    if (!name) problems.push("\u540D\u79F0\u4E0D\u80FD\u4E3A\u7A7A");
    const itemType = normalizeProductType(r?.itemType);
    if (!itemType) problems.push("\u7269\u6599\u7C7B\u578B\u65E0\u6548\uFF08\u53EF\u586B\uFF1A\u6210\u54C1 / \u534A\u6210\u54C1 / \u539F\u6750\u6599 / \u5305\u88C5\u6750\u6599 / \u8F85\u52A9\u6750\u6599\uFF09");
    if (problems.length) {
      errors.push({ row: line, sku, message: problems.join("\uFF1B") });
      return;
    }
    if (seen.has(key)) {
      duplicates++;
      return;
    }
    seen.add(key);
    const row = {
      sku,
      name,
      itemType,
      category: productImportText(r?.category, 80) || "\u672A\u5206\u7C7B",
      brand: productImportText(r?.brand, 100),
      model: productImportText(r?.model, 100),
      englishName: productImportText(r?.englishName, 160),
      unit: productImportText(r?.unit, 30) || "\u4EF6",
      spec: productImportText(r?.spec, 500),
      barcode: productImportText(r?.barcode, 100),
      drawingNo: productImportText(r?.drawingNo, 100),
      description: productImportText(r?.description, 2e3)
    };
    const found = existing.get(key);
    if (found) {
      if (mode === "upsert") updates.push({ id: String(found.id), row });
      else skipped++;
    } else inserts.push(row);
  });
  return { errors, inserts, updates, skipped, duplicates };
}
async function getProduct(env, productId) {
  return env.DB.prepare("SELECT * FROM products WHERE id=?").bind(productId).first();
}
const PRODUCTION_EPS = 1e-6;
async function computeProductionPlan(env, supplierId, productId, quantity) {
  if (!supplierId || !productId || !Number.isFinite(quantity) || quantity <= 0)
    return { lines: [], shortages: [], materialCost: 0, canProduce: false, error: "\u4F9B\u5E94\u5546\u3001\u6210\u54C1\u548C\u751F\u4EA7\u6570\u91CF\u5FC5\u987B\u6709\u6548" };
  const bom = await env.DB.prepare(
    "SELECT id FROM bom_headers WHERE product_id=? AND status='ACTIVE'"
  ).bind(productId).first();
  if (!bom) return { lines: [], shortages: [], materialCost: 0, canProduce: false, error: "\u8BE5\u4EA7\u54C1\u6CA1\u6709\u5DF2\u542F\u7528\u7684 BOM\uFF0C\u65E0\u6CD5\u8BA1\u7B97\u7528\u6599" };
  const items = (await env.DB.prepare(`
    SELECT i.component_product_id, i.quantity, i.scrap_rate, i.unit,
           p.sku, p.name, p.unit product_unit
    FROM bom_items i JOIN products p ON p.id=i.component_product_id
    WHERE i.bom_id=? ORDER BY i.sequence, i.created_at
  `).bind(bom.id).all()).results || [];
  if (!items.length)
    return { lines: [], shortages: [], materialCost: 0, canProduce: false, error: "\u542F\u7528 BOM \u4E2D\u6CA1\u6709\u7EC4\u4EF6" };
  const invRows = (await env.DB.prepare(`
    SELECT si.product_id, si.qty, si.unit_cost
    FROM supplier_inventory si WHERE si.supplier_id=?
  `).bind(supplierId).all()).results || [];
  const invMap = new Map(invRows.map((r) => [r.product_id, r]));
  const lines = items.map((it) => {
    const bomQty = Number(it.quantity);
    const scrapRate = Number(it.scrap_rate || 0);
    const requiredQty = quantity * bomQty * (1 + scrapRate);
    const inv = invMap.get(it.component_product_id);
    const availableQty = inv ? Number(inv.qty) : 0;
    const unitCost = inv ? Number(inv.unit_cost) : 0;
    return {
      productId: it.component_product_id,
      sku: it.sku,
      name: it.name,
      unit: it.unit || it.product_unit || "\u4EF6",
      bomQty,
      scrapRate,
      requiredQty,
      availableQty,
      unitCost,
      amount: requiredQty * unitCost,
      shortage: Math.max(0, requiredQty - availableQty)
    };
  });
  const shortages = lines.filter((l) => l.shortage > PRODUCTION_EPS);
  const materialCost = lines.reduce((s, l) => s + l.amount, 0);
  return { bomId: bom.id, lines, shortages, materialCost, canProduce: shortages.length === 0 };
}
async function activeBomGraph(env, candidateBomId, candidateProductId, candidateItems) {
  const rows = await env.DB.prepare(`
    SELECT h.product_id, i.component_product_id
    FROM bom_headers h JOIN bom_items i ON i.bom_id=h.id
    WHERE h.status='ACTIVE' AND (? IS NULL OR h.product_id<>?)
  `).bind(candidateProductId || null, candidateProductId || null).all();
  const graph = /* @__PURE__ */ new Map();
  for (const row of rows.results || []) {
    const list = graph.get(row.product_id) || [];
    list.push(row.component_product_id);
    graph.set(row.product_id, list);
  }
  if (candidateProductId && candidateItems) graph.set(candidateProductId, candidateItems);
  const visiting = /* @__PURE__ */ new Set();
  const visited = /* @__PURE__ */ new Set();
  function walk(productId) {
    if (visiting.has(productId)) return true;
    if (visited.has(productId)) return false;
    visiting.add(productId);
    for (const child of graph.get(productId) || []) {
      if (walk(child)) return true;
    }
    visiting.delete(productId);
    visited.add(productId);
    return false;
  }
  for (const productId of graph.keys()) if (walk(productId)) return true;
  return false;
}
async function validateBomItems(env, parentProductId, items) {
  if (!Array.isArray(items) || items.length === 0) return "BOM \u81F3\u5C11\u9700\u8981\u4E00\u4E2A\u7EC4\u4EF6";
  const seen = /* @__PURE__ */ new Set();
  for (const item of items) {
    const componentId = text(item.componentProductId, 100);
    const quantity = num(item.quantity);
    const scrapRate = item.scrapRate === void 0 ? 0 : num(item.scrapRate);
    if (!componentId) return "\u7EC4\u4EF6\u4EA7\u54C1\u4E0D\u80FD\u4E3A\u7A7A";
    if (componentId === parentProductId) return "\u4EA7\u54C1\u4E0D\u80FD\u5C06\u81EA\u8EAB\u6DFB\u52A0\u4E3A BOM \u7EC4\u4EF6";
    if (seen.has(componentId)) return "\u540C\u4E00\u4E2A BOM \u4E2D\u4E0D\u80FD\u91CD\u590D\u6DFB\u52A0\u76F8\u540C\u7EC4\u4EF6";
    seen.add(componentId);
    if (!Number.isFinite(quantity) || quantity <= 0) return "\u7EC4\u4EF6\u7528\u91CF\u5FC5\u987B\u5927\u4E8E 0";
    if (!Number.isFinite(scrapRate) || scrapRate < 0 || scrapRate > 1) return "\u635F\u8017\u7387\u5FC5\u987B\u5728 0 \u5230 1 \u4E4B\u95F4";
    const component = await getProduct(env, componentId);
    if (!component || component.active !== 1) return `\u7EC4\u4EF6\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528\uFF1A${componentId}`;
  }
  return null;
}
const PHONE_RE = /^1[3-9]\d{9}$/;
const SMS_TTL = 300;
const SMS_RESEND = 60;
const SMS_MAX_ATTEMPTS = 5;
function smsStatus(env) {
  const provider = String(env.SMS_PROVIDER || "").trim().toLowerCase();
  const demoAllowed = String(env.SMS_DEMO_ALLOWED || "").trim() === "1";
  const required = {
    tencent: [
      "SMS_TENCENT_SECRET_ID",
      "SMS_TENCENT_SECRET_KEY",
      "SMS_TENCENT_SDK_APP_ID",
      "SMS_TENCENT_SIGN_NAME",
      "SMS_TENCENT_TEMPLATE_ID"
    ],
    aliyun: [
      "SMS_ALIYUN_ACCESS_KEY_ID",
      "SMS_ALIYUN_ACCESS_KEY_SECRET",
      "SMS_ALIYUN_SIGN_NAME",
      "SMS_ALIYUN_TEMPLATE_CODE"
    ],
    webhook: ["SMS_WEBHOOK_URL"]
  };
  const fallback = (missing2) => ({ mode: demoAllowed ? "demo" : "disabled", provider: "demo", missing: missing2 });
  if (!provider || provider === "demo") return fallback([]);
  if (!required[provider]) return fallback(["SMS_PROVIDER"]);
  const missing = required[provider].filter((k) => !String(env[k] || "").trim());
  return missing.length ? fallback(missing) : { mode: "live", provider, missing: [] };
}
const SMS_CONFIG_KEYS = [
  "SMS_PROVIDER",
  "SMS_TENCENT_SECRET_ID",
  "SMS_TENCENT_SECRET_KEY",
  "SMS_TENCENT_SDK_APP_ID",
  "SMS_TENCENT_SIGN_NAME",
  "SMS_TENCENT_TEMPLATE_ID",
  "SMS_TENCENT_REGION",
  "SMS_TENCENT_PARAM_COUNT",
  "SMS_ALIYUN_ACCESS_KEY_ID",
  "SMS_ALIYUN_ACCESS_KEY_SECRET",
  "SMS_ALIYUN_SIGN_NAME",
  "SMS_ALIYUN_TEMPLATE_CODE",
  "SMS_WEBHOOK_URL",
  "SMS_WEBHOOK_TOKEN",
  "SMS_WEBHOOK_BODY_TEMPLATE",
  "SMS_WEBHOOK_HEADERS",
  "SMS_WEBHOOK_BASIC",
  "SMS_WEBHOOK_METHOD"
];
async function resolveSmsEnv(env) {
  if (smsStatus(env).mode === "live") return env;
  try {
    const row = await env.DB.prepare("SELECT config_json FROM sms_settings WHERE id=1").first();
    if (!row?.config_json) return env;
    const cfg = JSON.parse(row.config_json);
    const merged = { ...env };
    for (const k of SMS_CONFIG_KEYS) {
      const v = String(cfg[k] ?? "").trim();
      if (v) merged[k] = v;
    }
    return merged;
  } catch {
    return env;
  }
}
const smsConfigSource = (env, smsEnv) => smsStatus(env).mode === "live" ? "env" : smsEnv === env ? "none" : "database";
const SMS_IP_HOURLY_LIMIT = 10;
async function smsIpAllowed(env, req, now) {
  try {
    const ip = (req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown").slice(0, 64);
    const hour = Math.floor(now / 3600);
    await env.DB.prepare("DELETE FROM sms_rate_limits WHERE window_hour < ?").bind(hour - 24).run();
    const row = await env.DB.prepare("SELECT count FROM sms_rate_limits WHERE ip=? AND window_hour=?").bind(ip, hour).first();
    if ((row?.count || 0) >= SMS_IP_HOURLY_LIMIT) return false;
    await env.DB.prepare(
      "INSERT INTO sms_rate_limits(ip,window_hour,count) VALUES(?,?,1) ON CONFLICT(ip,window_hour) DO UPDATE SET count=count+1"
    ).bind(ip, hour).run();
    return true;
  } catch {
    return true;
  }
}
async function hmac(key, message, algo = "SHA-256") {
  const raw = typeof key === "string" ? enc.encode(key) : key;
  const k = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: algo }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(message)));
}
const aliEncode = (s) => encodeURIComponent(s).replace(/\+/g, "%20").replace(/\*/g, "%2A").replace(/%7E/g, "~");
async function sendTencentSms(env, phone, code) {
  const host = "sms.tencentcloudapi.com";
  const service = "sms";
  const region = String(env.SMS_TENCENT_REGION || "ap-guangzhou");
  const secretId = String(env.SMS_TENCENT_SECRET_ID);
  const secretKey = String(env.SMS_TENCENT_SECRET_KEY);
  const timestamp = Math.floor(Date.now() / 1e3);
  const date = new Date(timestamp * 1e3).toISOString().slice(0, 10);
  const paramCount = Number(env.SMS_TENCENT_PARAM_COUNT || 2);
  const payload = JSON.stringify({
    PhoneNumberSet: ["+86" + phone],
    SmsSdkAppId: String(env.SMS_TENCENT_SDK_APP_ID),
    SignName: String(env.SMS_TENCENT_SIGN_NAME),
    TemplateId: String(env.SMS_TENCENT_TEMPLATE_ID),
    TemplateParamSet: paramCount === 1 ? [code] : [code, String(Math.floor(SMS_TTL / 60))]
  });
  const hashedPayload = hex(await crypto.subtle.digest("SHA-256", enc.encode(payload)));
  const canonicalRequest = "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:" + host + "\n\ncontent-type;host\n" + hashedPayload;
  const scope = `${date}/${service}/tc3_request`;
  const canonicalHash = hex(await crypto.subtle.digest("SHA-256", enc.encode(canonicalRequest)));
  const stringToSign = ["TC3-HMAC-SHA256", String(timestamp), scope, canonicalHash].join("\n");
  const secretDate = await hmac("TC3" + secretKey, date);
  const secretService = await hmac(secretDate, service);
  const secretSigning = await hmac(secretService, "tc3_request");
  const signature = hex(await hmac(secretSigning, stringToSign));
  const authorization = `TC3-HMAC-SHA256 Credential=${secretId}/${scope}, SignedHeaders=content-type;host, Signature=${signature}`;
  const res = await fetch("https://" + host, {
    method: "POST",
    headers: {
      "Authorization": authorization,
      "Content-Type": "application/json; charset=utf-8",
      "X-TC-Action": "SendSms",
      "X-TC-Timestamp": String(timestamp),
      "X-TC-Version": "2021-01-11",
      "X-TC-Region": region
    },
    body: payload
  });
  const data = await res.json().catch(() => ({}));
  const apiError = data?.Response?.Error;
  if (apiError) throw new Error(apiError.Message || apiError.Code || "\u817E\u8BAF\u4E91\u77ED\u4FE1\u8FD4\u56DE\u9519\u8BEF");
  if (!res.ok) throw new Error("\u817E\u8BAF\u4E91\u77ED\u4FE1 HTTP " + res.status);
  const status = data?.Response?.SendStatusSet?.[0];
  if (status && status.Code && status.Code !== "Ok")
    throw new Error(status.Message || status.Code);
}
async function sendAliyunSms(env, phone, code) {
  const params = {
    AccessKeyId: String(env.SMS_ALIYUN_ACCESS_KEY_ID),
    Action: "SendSms",
    Format: "JSON",
    PhoneNumbers: phone,
    RegionId: "cn-hangzhou",
    SignatureMethod: "HMAC-SHA1",
    SignatureNonce: crypto.randomUUID(),
    SignatureVersion: "1.0",
    SignName: String(env.SMS_ALIYUN_SIGN_NAME),
    TemplateCode: String(env.SMS_ALIYUN_TEMPLATE_CODE),
    TemplateParam: JSON.stringify({ code }),
    Timestamp: (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z"),
    Version: "2017-05-25"
  };
  const canonical = Object.keys(params).sort().map((k) => aliEncode(k) + "=" + aliEncode(params[k])).join("&");
  const stringToSign = "POST&" + aliEncode("/") + "&" + aliEncode(canonical);
  const sig = await hmac(String(env.SMS_ALIYUN_ACCESS_KEY_SECRET) + "&", stringToSign, "SHA-1");
  const signature = btoa(String.fromCharCode(...sig));
  const res = await fetch("https://dysmsapi.aliyuncs.com/", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: canonical + "&Signature=" + aliEncode(signature)
  });
  const data = await res.json().catch(() => ({}));
  if (data?.Code && data.Code !== "OK") throw new Error(data.Message || data.Code);
  if (!res.ok && !data?.Code) throw new Error("\u963F\u91CC\u4E91\u77ED\u4FE1 HTTP " + res.status);
}
const DEFAULT_WEBHOOK_BODY = '{"phone":"{{phone}}","code":"{{code}}","purpose":"{{purpose}}","expiresInSeconds":{{expiresInSeconds}}}';
const DEFAULT_WEBHOOK_MESSAGE = "\u3010\u5947\u70B9\u8DF3\u8DC3ERP\u3011\u9A8C\u8BC1\u7801 {{code}}\uFF0C{{minutes}} \u5206\u949F\u5185\u6709\u6548\uFF0C\u8BF7\u52FF\u6CC4\u9732\u3002";
const SMS_WEBHOOK_SAMPLE_VARS = {
  phone: "13800138000",
  phoneE164: "+8613800138000",
  code: "123456",
  purpose: "register",
  expiresInSeconds: String(SMS_TTL),
  minutes: String(Math.floor(SMS_TTL / 60)),
  message: "\u3010\u5947\u70B9\u8DF3\u8DC3ERP\u3011\u9A8C\u8BC1\u7801 123456\uFF0C5 \u5206\u949F\u5185\u6709\u6548\uFF0C\u8BF7\u52FF\u6CC4\u9732\u3002"
};
function fillSmsTemplate(tpl, vars) {
  return tpl.replace(/\{\{(\w+)\}\}/g, (whole, key) => {
    const v = vars[key];
    if (v === void 0) return whole;
    return v.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t");
  });
}
function renderWebhookBody(env, phone, code, purpose) {
  const base = {
    phone,
    phoneE164: "+86" + phone,
    code,
    purpose,
    expiresInSeconds: String(SMS_TTL),
    minutes: String(Math.floor(SMS_TTL / 60))
  };
  base.message = fillSmsTemplate(DEFAULT_WEBHOOK_MESSAGE, base);
  return fillSmsTemplate(String(env.SMS_WEBHOOK_BODY_TEMPLATE || DEFAULT_WEBHOOK_BODY), base);
}
function webhookHeaders(env) {
  const headers = { "Content-Type": "application/json" };
  if (env.SMS_WEBHOOK_TOKEN) headers.Authorization = "Bearer " + env.SMS_WEBHOOK_TOKEN;
  const basic = String(env.SMS_WEBHOOK_BASIC || "").trim();
  if (basic) {
    const bytes = new TextEncoder().encode(basic);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    headers.Authorization = "Basic " + btoa(bin);
  }
  const extra = String(env.SMS_WEBHOOK_HEADERS || "").trim();
  if (extra) {
    try {
      const obj = JSON.parse(extra);
      if (obj && typeof obj === "object" && !Array.isArray(obj))
        for (const [k, v] of Object.entries(obj)) headers[k] = String(v);
    } catch {
    }
  }
  return headers;
}
async function sendWebhookSms(env, phone, code, purpose) {
  const method = String(env.SMS_WEBHOOK_METHOD || "POST").trim().toUpperCase();
  const res = await fetch(String(env.SMS_WEBHOOK_URL), {
    method: ["POST", "PUT", "PATCH"].includes(method) ? method : "POST",
    headers: webhookHeaders(env),
    body: renderWebhookBody(env, phone, code, purpose)
  });
  let text2 = "";
  try {
    text2 = await res.text();
  } catch {
  }
  if (!res.ok) throw new Error("\u77ED\u4FE1\u7F51\u5173 HTTP " + res.status + (text2 ? "\uFF1A" + text2.slice(0, 200) : ""));
  if (text2) {
    try {
      const j = JSON.parse(text2);
      const bizFail = j && (j.ok === false || typeof j.errcode === "number" && j.errcode !== 0 || typeof j.code === "number" && j.code >= 400 || typeof j.StatusCode === "string" && j.StatusCode !== "OK");
      if (bizFail) throw new Error("\u7F51\u5173\u8FD4\u56DE\u5931\u8D25\uFF1A" + text2.slice(0, 200));
    } catch (e) {
      if (e instanceof Error && e.message.startsWith("\u7F51\u5173\u8FD4\u56DE\u5931\u8D25")) throw e;
    }
  }
}
async function sendSmsCode(env, phone, code, purpose) {
  const st = smsStatus(env);
  if (st.mode === "disabled")
    throw new Error("\u77ED\u4FE1\u670D\u52A1\u672A\u542F\u7528\uFF0C\u8BF7\u8054\u7CFB\u7BA1\u7406\u5458\u914D\u7F6E\u77ED\u4FE1\u901A\u9053\u540E\u4F7F\u7528\u624B\u673A\u53F7\u529F\u80FD");
  if (st.mode === "demo") {
    console.log(`[SMS-DEMO] purpose=${purpose} phone=${phone} code=${code} ttl=${SMS_TTL}s provider=${st.provider} missing=${st.missing.join(",") || "none"}`);
    return { mode: "demo", devCode: code, missing: st.missing, provider: "demo" };
  }
  if (st.provider === "tencent") await sendTencentSms(env, phone, code);
  else if (st.provider === "aliyun") await sendAliyunSms(env, phone, code);
  else if (st.provider === "webhook") await sendWebhookSms(env, phone, code, purpose);
  return { mode: "live", devCode: void 0, missing: [], provider: st.provider };
}
const smsCodeHash = (phone, code) => sha(`sms:${phone}:${code}`);
async function consumeSmsCode(env, phone, purpose, code) {
  const row = await env.DB.prepare(
    "SELECT * FROM sms_codes WHERE phone=? AND purpose=? AND consumed=0 AND expires_at>? ORDER BY created_at DESC LIMIT 1"
  ).bind(phone, purpose, Math.floor(Date.now() / 1e3)).first();
  if (!row) return "\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6";
  if (row.attempts >= SMS_MAX_ATTEMPTS) return "\u9A8C\u8BC1\u7801\u9519\u8BEF\u6B21\u6570\u8FC7\u591A\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6";
  if (row.code_hash !== await smsCodeHash(phone, String(code || "").trim())) {
    await env.DB.prepare("UPDATE sms_codes SET attempts=attempts+1 WHERE id=?").bind(row.id).run();
    return `\u9A8C\u8BC1\u7801\u4E0D\u6B63\u786E\uFF0C\u8FD8\u53EF\u5C1D\u8BD5 ${SMS_MAX_ATTEMPTS - row.attempts - 1} \u6B21`;
  }
  const used = await env.DB.prepare("UPDATE sms_codes SET consumed=1 WHERE id=? AND consumed=0").bind(row.id).run();
  if (!used.meta.changes) return "\u9A8C\u8BC1\u7801\u5DF2\u88AB\u4F7F\u7528\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6";
  return null;
}
async function issueSession(env, u) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)).buffer);
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await sha(token), u.id, Math.floor(Date.now() / 1e3) + 60 * 60 * 12).run();
  return {
    token,
    user: { id: u.id, username: u.username, phone: u.phone || "", display_name: u.display_name, role: u.role }
  };
}
async function api(req, env) {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;
  if (path === "/api/health") return json({ ok: true, app: env.APP_NAME, version: "0.4.0" });
  const smsScoped = path.startsWith("/api/auth/") || path.startsWith("/api/admin/sms");
  const smsEnv = smsScoped ? await resolveSmsEnv(env) : env;
  if (path === "/api/auth/status" && method === "GET") {
    const count = await env.DB.prepare("SELECT COUNT(*) n FROM users").first();
    const st = smsStatus(smsEnv);
    return json({
      initialized: (count?.n || 0) > 0,
      smsMode: st.mode,
      smsProvider: st.provider,
      smsSource: smsConfigSource(env, smsEnv),
      missing: st.missing,
      codeTtlSeconds: SMS_TTL,
      resendSeconds: SMS_RESEND
    });
  }
  if (path === "/api/auth/sms/send" && method === "POST") {
    const stSend = smsStatus(smsEnv);
    if (stSend.mode === "disabled")
      return json({ error: "\u77ED\u4FE1\u670D\u52A1\u672A\u542F\u7528\uFF0C\u8BF7\u7BA1\u7406\u5458\u5728\u300C\u7CFB\u7EDF\u8BBE\u7F6E \u2192 \u77ED\u4FE1\u901A\u9053\u914D\u7F6E\u300D\u4E2D\u542F\u7528\uFF1B\u5F53\u524D\u8BF7\u4F7F\u7528\u8D26\u53F7\u5BC6\u7801\u767B\u5F55" }, 503);
    const b = await req.json();
    const phone = String(b.phone || "").trim();
    const purpose = String(b.purpose || "");
    if (!PHONE_RE.test(phone)) return json({ error: "\u8BF7\u8F93\u5165\u6B63\u786E\u7684 11 \u4F4D\u624B\u673A\u53F7" }, 400);
    if (!["register", "login"].includes(purpose)) return json({ error: "\u9A8C\u8BC1\u7801\u7528\u9014\u65E0\u6548" }, 400);
    const exists = await env.DB.prepare("SELECT id,active FROM users WHERE phone=?").bind(phone).first();
    if (purpose === "register" && exists) return json({ error: "\u8BE5\u624B\u673A\u53F7\u5DF2\u6CE8\u518C\uFF0C\u8BF7\u76F4\u63A5\u767B\u5F55" }, 409);
    if (purpose === "login" && (!exists || exists.active !== 1))
      return json({ error: "\u8BE5\u624B\u673A\u53F7\u5C1A\u672A\u6CE8\u518C\u6216\u8D26\u53F7\u5DF2\u505C\u7528" }, 404);
    const now = Math.floor(Date.now() / 1e3);
    await env.DB.prepare("DELETE FROM sms_codes WHERE expires_at<?").bind(now).run();
    const last = await env.DB.prepare(
      "SELECT created_at FROM sms_codes WHERE phone=? AND purpose=? ORDER BY created_at DESC LIMIT 1"
    ).bind(phone, purpose).first();
    if (last && now - last.created_at < SMS_RESEND)
      return json({ error: `\u8BF7 ${SMS_RESEND - (now - last.created_at)} \u79D2\u540E\u91CD\u65B0\u83B7\u53D6\u9A8C\u8BC1\u7801`, retryAfter: SMS_RESEND - (now - last.created_at) }, 429);
    if (stSend.mode === "live" && !await smsIpAllowed(env, req, now))
      return json({ error: "\u8BF7\u6C42\u8FC7\u4E8E\u9891\u7E41\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5" }, 429);
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, "0");
    let sent;
    try {
      sent = await sendSmsCode(smsEnv, phone, code, purpose);
    } catch (e) {
      console.error("[SMS] send failed:", e);
      return json({ error: "\u9A8C\u8BC1\u7801\u53D1\u9001\u5931\u8D25\uFF0C\u8BF7\u7A0D\u540E\u91CD\u8BD5\u6216\u8054\u7CFB\u7BA1\u7406\u5458\uFF08\u7BA1\u7406\u5458\u53EF\u5728\u300C\u77ED\u4FE1\u901A\u9053\u914D\u7F6E\u300D\u4E2D\u6D4B\u8BD5\u53D1\u9001\u67E5\u770B\u539F\u56E0\uFF09" }, 502);
    }
    await env.DB.prepare(
      "INSERT INTO sms_codes(id,phone,code_hash,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)"
    ).bind(id(), phone, await smsCodeHash(phone, code), purpose, now + SMS_TTL, now).run();
    return json({
      ok: true,
      mode: sent.mode,
      devCode: sent.devCode,
      provider: sent.provider,
      missing: sent.missing,
      expiresIn: SMS_TTL,
      resendSeconds: SMS_RESEND
    });
  }
  if (path === "/api/auth/register" && method === "POST") {
    if (smsStatus(smsEnv).mode === "disabled")
      return json({ error: "\u624B\u673A\u53F7\u6CE8\u518C\u672A\u542F\u7528\uFF0C\u8BF7\u7BA1\u7406\u5458\u5728\u300C\u7CFB\u7EDF\u8BBE\u7F6E \u2192 \u77ED\u4FE1\u901A\u9053\u914D\u7F6E\u300D\u4E2D\u542F\u7528" }, 503);
    const b = await req.json();
    const phone = String(b.phone || "").trim();
    const password = String(b.password || "");
    const displayName = text(b.displayName || phone, 80);
    if (!PHONE_RE.test(phone)) return json({ error: "\u8BF7\u8F93\u5165\u6B63\u786E\u7684 11 \u4F4D\u624B\u673A\u53F7" }, 400);
    if (password.length < 10) return json({ error: "\u5BC6\u7801\u81F3\u5C11 10 \u4F4D" }, 400);
    if (await env.DB.prepare("SELECT id FROM users WHERE phone=? OR username=?").bind(phone, phone).first())
      return json({ error: "\u8BE5\u624B\u673A\u53F7\u5DF2\u6CE8\u518C\uFF0C\u8BF7\u76F4\u63A5\u767B\u5F55" }, 409);
    const err = await consumeSmsCode(env, phone, "register", String(b.code || ""));
    if (err) return json({ error: err }, 400);
    const salt = crypto.randomUUID();
    try {
      await env.DB.prepare(
        "INSERT INTO users(id,username,phone,display_name,password_hash,role) VALUES(?,?,?,?,?,?)"
      ).bind(id(), phone, phone, displayName, await hashPassword(password, salt), "sales").run();
    } catch {
      return json({ error: "\u6CE8\u518C\u5931\u8D25\uFF0C\u624B\u673A\u53F7\u53EF\u80FD\u5DF2\u88AB\u5360\u7528" }, 409);
    }
    const u = await env.DB.prepare("SELECT * FROM users WHERE phone=?").bind(phone).first();
    return json(await issueSession(env, u), 201);
  }
  if (path === "/api/auth/login-sms" && method === "POST") {
    if (smsStatus(smsEnv).mode === "disabled")
      return json({ error: "\u9A8C\u8BC1\u7801\u767B\u5F55\u672A\u542F\u7528\uFF0C\u8BF7\u7BA1\u7406\u5458\u5728\u300C\u7CFB\u7EDF\u8BBE\u7F6E \u2192 \u77ED\u4FE1\u901A\u9053\u914D\u7F6E\u300D\u4E2D\u542F\u7528\uFF0C\u6216\u4F7F\u7528\u8D26\u53F7\u5BC6\u7801\u767B\u5F55" }, 503);
    const b = await req.json();
    const phone = String(b.phone || "").trim();
    if (!PHONE_RE.test(phone)) return json({ error: "\u8BF7\u8F93\u5165\u6B63\u786E\u7684 11 \u4F4D\u624B\u673A\u53F7" }, 400);
    const u = await env.DB.prepare("SELECT * FROM users WHERE phone=? AND active=1").bind(phone).first();
    if (!u) return json({ error: "\u8BE5\u624B\u673A\u53F7\u5C1A\u672A\u6CE8\u518C\u6216\u8D26\u53F7\u5DF2\u505C\u7528" }, 404);
    const err = await consumeSmsCode(env, phone, "login", String(b.code || ""));
    if (err) return json({ error: err }, 400);
    return json(await issueSession(env, u));
  }
  if (path.startsWith("/api/admin/sms-config")) {
    const admin = await requireUser(req, env);
    if (!admin) return json({ error: "\u8BF7\u5148\u767B\u5F55" }, 401);
    if (admin.role !== "admin") return json({ error: "\u4EC5\u7BA1\u7406\u5458\u53EF\u914D\u7F6E\u77ED\u4FE1\u901A\u9053" }, 403);
    if (path === "/api/admin/sms-config" && method === "GET") {
      const st = smsStatus(smsEnv);
      const configured = {};
      for (const k of SMS_CONFIG_KEYS) configured[k] = !!String(smsEnv[k] || "").trim();
      const meta = await env.DB.prepare("SELECT updated_at, updated_by FROM sms_settings WHERE id=1").first().catch(() => null);
      return json({
        mode: st.mode,
        provider: st.provider,
        missing: st.missing,
        source: smsConfigSource(env, smsEnv),
        demoAllowed: env.SMS_DEMO_ALLOWED === "1",
        configured,
        updatedAt: meta?.updated_at || null,
        updatedBy: meta?.updated_by || null
      });
    }
    if (path === "/api/admin/sms-config" && (method === "PUT" || method === "POST")) {
      const b = await req.json();
      const provider = String(b.provider || "").trim().toLowerCase();
      if (provider && !["tencent", "aliyun", "webhook", "demo"].includes(provider))
        return json({ error: "\u77ED\u4FE1\u901A\u9053\u53EA\u80FD\u662F tencent / aliyun / webhook / demo" }, 400);
      let current = {};
      try {
        const row = await env.DB.prepare("SELECT config_json FROM sms_settings WHERE id=1").first();
        if (row?.config_json) current = JSON.parse(row.config_json);
      } catch {
        current = {};
      }
      const next = {};
      for (const k of SMS_CONFIG_KEYS) {
        const v = String(current[k] ?? "").trim();
        if (v) next[k] = v;
      }
      const values = b.values && typeof b.values === "object" ? b.values : {};
      for (const k of SMS_CONFIG_KEYS) {
        if (!Object.prototype.hasOwnProperty.call(values, k)) continue;
        const v = String(values[k] ?? "").trim();
        if (v) next[k] = v;
        else delete next[k];
      }
      if (provider) next.SMS_PROVIDER = provider;
      else if (b.clearProvider) delete next.SMS_PROVIDER;
      const webhookBody = String(next.SMS_WEBHOOK_BODY_TEMPLATE || "").trim();
      if (webhookBody) {
        try {
          JSON.parse(fillSmsTemplate(webhookBody, SMS_WEBHOOK_SAMPLE_VARS));
        } catch {
          return json({ error: "Webhook \u8BF7\u6C42\u4F53\u6A21\u677F\u4E0D\u662F\u5408\u6CD5 JSON\uFF1A\u5B57\u7B26\u4E32\u5360\u4F4D\u8981\u5E26\u53CC\u5F15\u53F7\uFF0C\u6570\u5B57\u5360\u4F4D\u4E0D\u8981\u5F15\u53F7" }, 400);
        }
      }
      const webhookHeadersRaw = String(next.SMS_WEBHOOK_HEADERS || "").trim();
      if (webhookHeadersRaw) {
        try {
          const o = JSON.parse(webhookHeadersRaw);
          if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error();
        } catch {
          return json({ error: 'Webhook \u81EA\u5B9A\u4E49\u8BF7\u6C42\u5934\u5FC5\u987B\u662F JSON \u5BF9\u8C61\uFF0C\u4F8B\u5982 {"X-Key":"abc"}' }, 400);
        }
      }
      const st = smsStatus({ ...env, ...next });
      if (next.SMS_PROVIDER && next.SMS_PROVIDER !== "demo" && st.mode !== "live")
        return json({ error: "\u914D\u7F6E\u4E0D\u5B8C\u6574\uFF0C\u8FD8\u7F3A\u5C11\uFF1A" + st.missing.join("\u3001") }, 400);
      await env.DB.prepare(
        "INSERT INTO sms_settings(id,config_json,updated_at,updated_by) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json, updated_at=excluded.updated_at, updated_by=excluded.updated_by"
      ).bind(JSON.stringify(next), (/* @__PURE__ */ new Date()).toISOString(), admin.username).run();
      return json({ ok: true, mode: st.mode, provider: st.provider, missing: st.missing, source: "database" });
    }
    if (path === "/api/admin/sms-config" && method === "DELETE") {
      await env.DB.prepare("DELETE FROM sms_settings WHERE id=1").run();
      return json({ ok: true, mode: env.SMS_DEMO_ALLOWED === "1" ? "demo" : "disabled" });
    }
    if (path === "/api/admin/sms-config/test" && method === "POST") {
      const b = await req.json();
      const phone = String(b.phone || "").trim();
      if (!PHONE_RE.test(phone)) return json({ error: "\u8BF7\u8F93\u5165\u6B63\u786E\u7684 11 \u4F4D\u624B\u673A\u53F7" }, 400);
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, "0");
      try {
        const sent = await sendSmsCode(smsEnv, phone, code, "test");
        return json({
          ok: true,
          mode: sent.mode,
          provider: sent.provider,
          message: sent.mode === "demo" ? `\u6F14\u793A\u6A21\u5F0F\uFF0C\u9A8C\u8BC1\u7801 ${sent.devCode}\uFF08\u672A\u771F\u6B63\u53D1\u9001\u77ED\u4FE1\uFF09` : "\u77ED\u4FE1\u5DF2\u53D1\u9001\uFF0C\u8BF7\u67E5\u6536\u624B\u673A"
        });
      } catch (e) {
        return json({ error: "\u53D1\u9001\u5931\u8D25\uFF1A" + (e instanceof Error ? e.message : String(e)) }, 502);
      }
    }
    return json({ error: "\u63A5\u53E3\u4E0D\u5B58\u5728" }, 404);
  }
  if (path === "/api/setup" && method === "POST") {
    if (String(env.ALLOW_SETUP || "").trim() !== "1")
      return json({ error: "\u7CFB\u7EDF\u5DF2\u521D\u59CB\u5316" }, 409);
    const count = await env.DB.prepare("SELECT COUNT(*) n FROM users").first();
    if ((count?.n || 0) > 0) return json({ error: "\u7CFB\u7EDF\u5DF2\u521D\u59CB\u5316" }, 409);
    const b = await req.json();
    if (!b.username || !b.password || String(b.password).length < 10)
      return json({ error: "\u9996\u6B21\u521D\u59CB\u5316\u9700\u8981\u7528\u6237\u540D\u53CA\u81F3\u5C1110\u4F4D\u5BC6\u7801" }, 400);
    const phone = String(b.phone || "").trim();
    if (phone && !PHONE_RE.test(phone)) return json({ error: "\u624B\u673A\u53F7\u683C\u5F0F\u4E0D\u6B63\u786E" }, 400);
    if (phone && await env.DB.prepare("SELECT id FROM users WHERE phone=?").bind(phone).first())
      return json({ error: "\u8BE5\u624B\u673A\u53F7\u5DF2\u88AB\u5360\u7528" }, 409);
    const salt = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO users(id,username,phone,display_name,password_hash,role) VALUES(?,?,?,?,?,?)"
    ).bind(
      id(),
      text(b.username, 80),
      phone,
      text(b.displayName || "\u7CFB\u7EDF\u7BA1\u7406\u5458", 80),
      await hashPassword(String(b.password), salt),
      "admin"
    ).run();
    return json({ ok: true, message: "\u7BA1\u7406\u5458\u5DF2\u521B\u5EFA\uFF0C\u8BF7\u767B\u5F55" });
  }
  if (path === "/api/login" && method === "POST") {
    const b = await req.json();
    const account = text(b.username ?? b.account, 80);
    if (!account) return json({ error: "\u8BF7\u8F93\u5165\u7528\u6237\u540D\u6216\u624B\u673A\u53F7" }, 400);
    const u = await env.DB.prepare(
      "SELECT * FROM users WHERE (username=? OR (phone<>'' AND phone=?)) AND active=1 LIMIT 1"
    ).bind(account, account).first();
    if (!u || !await verifyPassword(String(b.password || ""), u.password_hash))
      return json({ error: "\u8D26\u53F7\u6216\u5BC6\u7801\u9519\u8BEF" }, 401);
    return json(await issueSession(env, u));
  }
  const user = await requireUser(req, env);
  if (!user) return json({ error: "\u8BF7\u5148\u767B\u5F55" }, 401);
  if (path === "/api/logout" && method === "POST") {
    const token = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(token)).run();
    return json({ ok: true });
  }
  if (path === "/api/me") return json({ user });
  if (path === "/api/users" && method === "GET") {
    if (user.role !== "admin") return json({ error: "\u65E0\u6743\u9650" }, 403);
    return json((await env.DB.prepare(
      "SELECT id,username,phone,display_name,role,active,created_at FROM users ORDER BY created_at"
    ).all()).results);
  }
  if (path === "/api/users" && method === "POST") {
    if (user.role !== "admin") return json({ error: "\u65E0\u6743\u9650" }, 403);
    const b = await req.json();
    const roles = ["admin", "buyer", "warehouse", "production", "sales"];
    if (!b.username || !b.password || String(b.password).length < 10 || !roles.includes(b.role))
      return json({ error: "\u8BF7\u586B\u5199\u7528\u6237\u540D\u3001\u81F3\u5C1110\u4F4D\u5BC6\u7801\u53CA\u6709\u6548\u89D2\u8272" }, 400);
    const phone = String(b.phone || "").trim();
    if (phone && !PHONE_RE.test(phone)) return json({ error: "\u624B\u673A\u53F7\u683C\u5F0F\u4E0D\u6B63\u786E" }, 400);
    const salt = crypto.randomUUID();
    try {
      await env.DB.prepare(
        "INSERT INTO users(id,username,phone,display_name,password_hash,role) VALUES(?,?,?,?,?,?)"
      ).bind(
        id(),
        text(b.username, 80),
        phone,
        text(b.displayName || b.username, 80),
        await hashPassword(String(b.password), salt),
        String(b.role)
      ).run();
      return json({ ok: true });
    } catch {
      return json({ error: "\u7528\u6237\u540D\u6216\u624B\u673A\u53F7\u5DF2\u5B58\u5728\uFF0C\u6216\u6570\u636E\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  const userPatch = path.match(/^\/api\/users\/([^/]+)$/);
  if (userPatch && method === "PATCH") {
    if (user.role !== "admin") return json({ error: "\u65E0\u6743\u9650" }, 403);
    const userId = decodeURIComponent(userPatch[1]);
    const b = await req.json();
    const roles = ["admin", "buyer", "warehouse", "production", "sales"];
    const target = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(userId).first();
    if (!target) return json({ error: "\u8D26\u53F7\u4E0D\u5B58\u5728" }, 404);
    const role = b.role === void 0 ? target.role : String(b.role);
    const active = b.active === void 0 ? target.active : b.active ? 1 : 0;
    if (!roles.includes(role)) return json({ error: "\u89D2\u8272\u65E0\u6548" }, 400);
    if (target.id === user.id && (active === 0 || role !== "admin"))
      return json({ error: "\u4E0D\u80FD\u505C\u7528\u6216\u964D\u7EA7\u5F53\u524D\u767B\u5F55\u7684\u7BA1\u7406\u5458\u8D26\u53F7" }, 400);
    await env.DB.prepare("UPDATE users SET role=?,active=?,display_name=? WHERE id=?").bind(role, active, text(b.displayName ?? target.display_name, 80), userId).run();
    return json({ ok: true });
  }
  if (path === "/api/dashboard") {
    const [p, w, m, low] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) n FROM products WHERE active=1").first(),
      env.DB.prepare("SELECT COUNT(*) n FROM warehouses WHERE active=1").first(),
      env.DB.prepare("SELECT COUNT(*) n FROM stock_movements WHERE date(created_at)=date('now')").first(),
      env.DB.prepare("SELECT COUNT(*) n FROM inventory WHERE qty<=5").first()
    ]);
    return json({ products: p?.n || 0, warehouses: w?.n || 0, todayMovements: m?.n || 0, lowStock: low?.n || 0 });
  }
  if (path === "/api/products" && method === "GET") {
    const itemType = text(url.searchParams.get("itemType"), 40);
    const search = text(url.searchParams.get("search"), 100);
    const includeInactive = url.searchParams.get("includeInactive") === "1";
    const conditions = [];
    const values = [];
    if (!includeInactive) conditions.push("active=1");
    if (itemType && ITEM_TYPES.includes(itemType)) {
      conditions.push("item_type=?");
      values.push(itemType);
    }
    if (search) {
      conditions.push("(sku LIKE ? OR name LIKE ? OR model LIKE ? OR barcode LIKE ?)");
      const q = `%${search}%`;
      values.push(q, q, q, q);
    }
    const sql = `SELECT ${productFields} FROM products ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""} ORDER BY created_at DESC`;
    return json((await env.DB.prepare(sql).bind(...values).all()).results);
  }
  if (path === "/api/products" && method === "POST") {
    if (!allowed(user, ["admin", "buyer", "production"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const b = await req.json();
    const sku = text(b.sku, 80), name = text(b.name, 160);
    const itemType = text(b.itemType || "FINISHED", 40);
    if (!sku || !name) return json({ error: "SKU \u548C\u4EA7\u54C1\u540D\u79F0\u5FC5\u586B" }, 400);
    if (!ITEM_TYPES.includes(itemType)) return json({ error: "\u65E0\u6548\u7684\u7269\u6599\u7C7B\u578B" }, 400);
    try {
      await env.DB.prepare(`
        INSERT INTO products(id,sku,name,item_type,category,brand,model,english_name,unit,spec,barcode,drawing_no,description,cost_price,sale_price)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
        id(),
        sku,
        name,
        itemType,
        text(b.category || "\u672A\u5206\u7C7B", 80),
        text(b.brand, 100),
        text(b.model, 100),
        text(b.englishName, 160),
        text(b.unit || "\u4EF6", 30),
        text(b.spec, 500),
        text(b.barcode, 100),
        text(b.drawingNo, 100),
        text(b.description, 2e3),
        optionalPrice(b.costPrice),
        optionalPrice(b.salePrice)
      ).run();
      return json({ ok: true });
    } catch {
      return json({ error: "SKU \u91CD\u590D\u6216\u6570\u636E\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  const productMatch = path.match(/^\/api\/products\/([^/]+)$/);
  if (productMatch && method === "PUT") {
    if (!allowed(user, ["admin", "buyer", "production"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const productId = decodeURIComponent(productMatch[1]);
    const old = await getProduct(env, productId);
    if (!old) return json({ error: "\u4EA7\u54C1\u4E0D\u5B58\u5728" }, 404);
    const b = await req.json();
    const sku = text(b.sku ?? old.sku, 80), name = text(b.name ?? old.name, 160);
    const itemType = text(b.itemType ?? old.item_type, 40);
    if (!sku || !name) return json({ error: "SKU \u548C\u4EA7\u54C1\u540D\u79F0\u5FC5\u586B" }, 400);
    if (!ITEM_TYPES.includes(itemType)) return json({ error: "\u65E0\u6548\u7684\u7269\u6599\u7C7B\u578B" }, 400);
    try {
      await env.DB.prepare(`
        UPDATE products SET sku=?,name=?,item_type=?,category=?,brand=?,model=?,english_name=?,
          unit=?,spec=?,barcode=?,drawing_no=?,description=?,cost_price=?,sale_price=? WHERE id=?
      `).bind(
        sku,
        name,
        itemType,
        text(b.category ?? old.category, 80),
        text(b.brand ?? old.brand, 100),
        text(b.model ?? old.model, 100),
        text(b.englishName ?? old.english_name, 160),
        text(b.unit ?? old.unit, 30),
        text(b.spec ?? old.spec, 500),
        text(b.barcode ?? old.barcode, 100),
        text(b.drawingNo ?? old.drawing_no, 100),
        text(b.description ?? old.description, 2e3),
        optionalPrice(b.costPrice ?? old.cost_price),
        optionalPrice(b.salePrice ?? old.sale_price),
        productId
      ).run();
      return json({ ok: true });
    } catch {
      return json({ error: "SKU \u91CD\u590D\u6216\u6570\u636E\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  if (productMatch && (method === "DELETE" || method === "PATCH")) {
    if (!allowed(user, ["admin", "buyer"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const productId = decodeURIComponent(productMatch[1]);
    const used = await env.DB.prepare(`
      SELECT
        (SELECT COUNT(*) FROM inventory WHERE product_id=?) +
        (SELECT COUNT(*) FROM bom_items WHERE component_product_id=?) +
        (SELECT COUNT(*) FROM bom_headers WHERE product_id=?) AS n
    `).bind(productId, productId, productId).first();
    if (!await getProduct(env, productId)) return json({ error: "\u4EA7\u54C1\u4E0D\u5B58\u5728" }, 404);
    await env.DB.prepare("UPDATE products SET active=0 WHERE id=?").bind(productId).run();
    return json({ ok: true, deactivated: true, references: used?.n || 0 });
  }
  if (path === "/api/products/import" && method === "POST") {
    if (!allowed(user, ["admin", "buyer", "production"]))
      return json({ error: "\u65E0\u6743\u9650\uFF0C\u4EC5\u7BA1\u7406\u5458 / \u91C7\u8D2D / \u751F\u4EA7\u89D2\u8272\u53EF\u5BFC\u5165\u4EA7\u54C1\u6863\u6848" }, 403);
    const b = await req.json();
    const rows = b.rows;
    const mode = b.mode === "upsert" ? "upsert" : "create";
    if (!Array.isArray(rows) || rows.length === 0)
      return json({ error: "\u6CA1\u6709\u53EF\u5BFC\u5165\u7684\u6570\u636E\u884C" }, 400);
    if (rows.length > 500)
      return json({ error: "\u5355\u6B21\u6700\u591A\u5BFC\u5165 500 \u884C\uFF0C\u8BF7\u5206\u6279\u5BFC\u5165" }, 400);
    const existingList = (await env.DB.prepare("SELECT id,sku,active FROM products").all()).results;
    const existing = /* @__PURE__ */ new Map();
    for (const p of existingList) existing.set(String(p.sku).trim().toLowerCase(), p);
    const plan = buildProductImport(rows, existing, mode);
    if (!plan.inserts.length && !plan.updates.length) {
      const why = plan.errors.length ? `\u5168\u90E8 ${plan.errors.length} \u884C\u90FD\u4E0D\u5408\u6CD5\uFF08\u7F3A SKU/\u540D\u79F0\uFF0C\u6216\u7269\u6599\u7C7B\u578B\u65E0\u6548\uFF09` : plan.skipped ? `\u5168\u90E8 ${plan.skipped} \u884C\u7684 SKU \u90FD\u5DF2\u5B58\u5728\uFF0C\u53EF\u5207\u6362\u4E3A\u300C\u65B0\u589E\u5E76\u66F4\u65B0\u300D\u6A21\u5F0F\u8986\u76D6` : "\u6CA1\u6709\u6709\u6548\u6570\u636E\u884C";
      return json({ error: `\u6CA1\u6709\u53EF\u5BFC\u5165\u7684\u6570\u636E\u884C\uFF1A${why}`, errors: plan.errors.slice(0, 60) }, 400);
    }
    const statements = [];
    for (const r of plan.inserts) {
      statements.push(env.DB.prepare(`
        INSERT INTO products(id,sku,name,item_type,category,brand,model,english_name,unit,spec,barcode,drawing_no,description)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(sku) DO NOTHING
      `).bind(
        id(),
        r.sku,
        r.name,
        r.itemType,
        r.category,
        r.brand,
        r.model,
        r.englishName,
        r.unit,
        r.spec,
        r.barcode,
        r.drawingNo,
        r.description
      ));
    }
    for (const u of plan.updates) {
      statements.push(env.DB.prepare(`
        UPDATE products SET name=?,item_type=?,category=?,brand=?,model=?,english_name=?,
          unit=?,spec=?,barcode=?,drawing_no=?,description=? WHERE id=?
      `).bind(
        u.row.name,
        u.row.itemType,
        u.row.category,
        u.row.brand,
        u.row.model,
        u.row.englishName,
        u.row.unit,
        u.row.spec,
        u.row.barcode,
        u.row.drawingNo,
        u.row.description,
        u.id
      ));
    }
    let results = [];
    try {
      results = await env.DB.batch(statements);
    } catch {
      return json({ error: "\u5BFC\u5165\u5199\u5165\u5931\u8D25\uFF0C\u672A\u4EA7\u751F\u4EFB\u4F55\u53D8\u66F4\uFF1B\u8BF7\u5237\u65B0\u9875\u9762\u540E\u91CD\u8BD5" }, 409);
    }
    const actualCreated = plan.inserts.reduce((n, _, i) => n + (results[i]?.meta?.changes || 0), 0);
    const actualUpdated = plan.updates.reduce((n, _, i) => n + (results[plan.inserts.length + i]?.meta?.changes || 0), 0);
    return json({
      ok: true,
      created: actualCreated,
      updated: actualUpdated,
      skipped: plan.skipped,
      duplicates: plan.duplicates,
      invalid: plan.errors.slice(0, 60),
      invalidCount: plan.errors.length,
      products: [
        ...plan.inserts.map((r) => ({ sku: r.sku, action: "created" })),
        ...plan.updates.map((u) => ({ sku: u.row.sku, action: "updated" }))
      ]
    }, 201);
  }
  if (path === "/api/warehouses" && method === "GET")
    return json((await env.DB.prepare("SELECT * FROM warehouses WHERE active=1 ORDER BY name").all()).results);
  if (path === "/api/warehouses" && method === "POST") {
    if (!allowed(user, ["admin", "warehouse"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const b = await req.json();
    if (!b.code || !b.name) return json({ error: "\u4ED3\u5E93\u7F16\u7801\u548C\u540D\u79F0\u5FC5\u586B" }, 400);
    try {
      await env.DB.prepare("INSERT INTO warehouses(id,code,name,address) VALUES(?,?,?,?)").bind(id(), text(b.code, 80), text(b.name, 120), text(b.address, 300)).run();
      return json({ ok: true });
    } catch {
      return json({ error: "\u4ED3\u5E93\u7F16\u7801\u91CD\u590D\u6216\u6570\u636E\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  if (path === "/api/inventory" && method === "GET")
    return json((await env.DB.prepare(`
      SELECT p.id product_id,p.sku,p.name,p.item_type,p.category,p.unit,
        COALESCE(p.cost_price,0) cost_price,COALESCE(p.sale_price,0) sale_price,
        w.code warehouse_code,w.id warehouse_id,w.name warehouse_name,i.qty
      FROM inventory i JOIN products p ON p.id=i.product_id
      JOIN warehouses w ON w.id=i.warehouse_id
      ORDER BY p.sku,w.code
    `).all()).results);
  if (path === "/api/movements" && method === "GET")
    return json((await env.DB.prepare(`
      SELECT m.*,p.sku,p.name,w.name warehouse_name,u.display_name operator
      FROM stock_movements m JOIN products p ON p.id=m.product_id
      JOIN warehouses w ON w.id=m.warehouse_id JOIN users u ON u.id=m.created_by
      ORDER BY m.created_at DESC LIMIT 200
    `).all()).results);
  if (path === "/api/movements" && method === "POST") {
    if (!allowed(user, ["admin", "warehouse"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const b = await req.json();
    const qty = num(b.qty);
    if (!b.productId || !b.warehouseId || !Number.isFinite(qty) || qty <= 0 || !["IN", "OUT"].includes(b.type))
      return json({ error: "\u8BF7\u68C0\u67E5\u51FA\u5165\u5E93\u7C7B\u578B\u3001\u4EA7\u54C1\u3001\u4ED3\u5E93\u548C\u6570\u91CF" }, 400);
    const doc = "STK-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    try {
      await env.DB.prepare(`
        INSERT INTO stock_movements(id,doc_no,type,product_id,warehouse_id,qty,reference_no,note,created_by)
        VALUES(?,?,?,?,?,?,?,?,?)
      `).bind(
        id(),
        doc,
        b.type,
        b.productId,
        b.warehouseId,
        qty,
        text(b.referenceNo, 120),
        text(b.note, 500),
        user.id
      ).run();
      return json({ ok: true, docNo: doc });
    } catch (e) {
      const message = String(e);
      return json({ error: message.includes("INSUFFICIENT_STOCK") ? "\u5E93\u5B58\u4E0D\u8DB3\uFF0C\u672A\u6267\u884C\u51FA\u5E93" : "\u5355\u636E\u5199\u5165\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u6570\u636E" }, 409);
    }
  }
  if (path === "/api/transfer" && method === "POST") {
    if (!allowed(user, ["admin", "warehouse"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const b = await req.json();
    const qty = num(b.qty);
    if (!b.productId || !b.fromWarehouseId || !b.toWarehouseId || b.fromWarehouseId === b.toWarehouseId || !Number.isFinite(qty) || qty <= 0)
      return json({ error: "\u8C03\u62E8\u4FE1\u606F\u4E0D\u5B8C\u6574" }, 400);
    const doc = "TRF-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    try {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO stock_movements(id,doc_no,type,product_id,warehouse_id,qty,related_warehouse_id,reference_no,note,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(id(), doc + "-OUT", "TRANSFER_OUT", b.productId, b.fromWarehouseId, qty, b.toWarehouseId, doc, text(b.note, 500), user.id),
        env.DB.prepare("INSERT INTO stock_movements(id,doc_no,type,product_id,warehouse_id,qty,related_warehouse_id,reference_no,note,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(id(), doc + "-IN", "TRANSFER_IN", b.productId, b.toWarehouseId, qty, b.fromWarehouseId, doc, text(b.note, 500), user.id)
      ]);
      return json({ ok: true, docNo: doc });
    } catch (e) {
      return json({ error: String(e).includes("INSUFFICIENT_STOCK") ? "\u8C03\u51FA\u4ED3\u5E93\u5B58\u4E0D\u8DB3" : "\u8C03\u62E8\u5931\u8D25\uFF0C\u672A\u5B8C\u6210" }, 409);
    }
  }
  if (path === "/api/boms" && method === "GET") {
    const productId = text(url.searchParams.get("productId"), 100);
    const status = text(url.searchParams.get("status"), 20);
    const conditions = [];
    const values = [];
    if (productId) {
      conditions.push("h.product_id=?");
      values.push(productId);
    }
    if (BOM_STATUSES.includes(status)) {
      conditions.push("h.status=?");
      values.push(status);
    }
    const sql = `
      SELECT h.*,p.sku product_sku,p.name product_name,p.item_type
      FROM bom_headers h JOIN products p ON p.id=h.product_id
      ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
      ORDER BY h.created_at DESC
    `;
    return json((await env.DB.prepare(sql).bind(...values).all()).results);
  }
  if (path === "/api/boms" && method === "POST") {
    if (!allowed(user, ["admin", "production", "buyer"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const b = await req.json();
    const productId = text(b.productId, 100);
    const version = text(b.version, 40);
    const product = await getProduct(env, productId);
    if (!product || product.active !== 1) return json({ error: "\u6210\u54C1/\u534A\u6210\u54C1\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 404);
    if (!["FINISHED", "SEMI_FINISHED"].includes(product.item_type))
      return json({ error: "\u76EE\u524D\u4EC5\u5141\u8BB8\u4E3A\u6210\u54C1\u6216\u534A\u6210\u54C1\u521B\u5EFA BOM" }, 400);
    if (!version) return json({ error: "BOM \u7248\u672C\u5FC5\u586B\uFF0C\u4F8B\u5982 V1.0" }, 400);
    const bomId = id();
    try {
      await env.DB.prepare(`
        INSERT INTO bom_headers(id,product_id,version,status,effective_from,effective_to,notes,created_by)
        VALUES(?,?,?,'DRAFT',?,?,?,?)
      `).bind(
        bomId,
        productId,
        version,
        text(b.effectiveFrom, 30),
        text(b.effectiveTo, 30),
        text(b.notes, 1e3),
        user.id
      ).run();
      return json({ ok: true, id: bomId, status: "DRAFT" }, 201);
    } catch {
      return json({ error: "BOM \u7248\u672C\u91CD\u590D\u6216\u6570\u636E\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  const bomMatch = path.match(/^\/api\/boms\/([^/]+)$/);
  if (bomMatch && method === "GET") {
    const bomId = decodeURIComponent(bomMatch[1]);
    const header = await env.DB.prepare(`
      SELECT h.*,p.sku product_sku,p.name product_name,p.item_type
      FROM bom_headers h JOIN products p ON p.id=h.product_id WHERE h.id=?
    `).bind(bomId).first();
    if (!header) return json({ error: "BOM \u4E0D\u5B58\u5728" }, 404);
    const items = (await env.DB.prepare(`
      SELECT i.*,p.sku component_sku,p.name component_name,p.item_type component_type,p.spec component_spec
      FROM bom_items i JOIN products p ON p.id=i.component_product_id
      WHERE i.bom_id=? ORDER BY i.sequence,i.created_at
    `).bind(bomId).all()).results;
    return json({ ...header, items });
  }
  if (bomMatch && method === "PUT") {
    if (!allowed(user, ["admin", "production", "buyer"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const bomId = decodeURIComponent(bomMatch[1]);
    const old = await env.DB.prepare("SELECT * FROM bom_headers WHERE id=?").bind(bomId).first();
    if (!old) return json({ error: "BOM \u4E0D\u5B58\u5728" }, 404);
    if (old.status !== "DRAFT") return json({ error: "\u53EA\u6709\u8349\u7A3F BOM \u53EF\u4EE5\u7F16\u8F91\uFF1B\u5DF2\u542F\u7528\u7248\u672C\u8BF7\u65B0\u5EFA\u7248\u672C" }, 409);
    const b = await req.json();
    const version = text(b.version ?? old.version, 40);
    if (!version) return json({ error: "BOM \u7248\u672C\u5FC5\u586B" }, 400);
    try {
      await env.DB.prepare(`
        UPDATE bom_headers SET version=?,effective_from=?,effective_to=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE id=?
      `).bind(
        version,
        text(b.effectiveFrom ?? old.effective_from, 30),
        text(b.effectiveTo ?? old.effective_to, 30),
        text(b.notes ?? old.notes, 1e3),
        bomId
      ).run();
      return json({ ok: true });
    } catch {
      return json({ error: "\u7248\u672C\u53F7\u91CD\u590D\u6216\u6570\u636E\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  const bomItemsMatch = path.match(/^\/api\/boms\/([^/]+)\/items$/);
  if (bomItemsMatch && method === "PUT") {
    if (!allowed(user, ["admin", "production", "buyer"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const bomId = decodeURIComponent(bomItemsMatch[1]);
    const header = await env.DB.prepare("SELECT * FROM bom_headers WHERE id=?").bind(bomId).first();
    if (!header) return json({ error: "BOM \u4E0D\u5B58\u5728" }, 404);
    if (header.status !== "DRAFT") return json({ error: "\u53EA\u6709\u8349\u7A3F BOM \u53EF\u4EE5\u4FEE\u6539\u7EC4\u4EF6" }, 409);
    const b = await req.json();
    const items = b.items;
    const validation = await validateBomItems(env, header.product_id, items);
    if (validation) return json({ error: validation }, 400);
    const statements = [
      env.DB.prepare("DELETE FROM bom_items WHERE bom_id=?").bind(bomId),
      ...items.map((item, index) => env.DB.prepare(`
        INSERT INTO bom_items(id,bom_id,component_product_id,quantity,unit,scrap_rate,sequence,notes)
        VALUES(?,?,?,?,?,?,?,?)
      `).bind(
        id(),
        bomId,
        text(item.componentProductId, 100),
        num(item.quantity),
        text(item.unit || "\u4EF6", 30),
        item.scrapRate === void 0 ? 0 : num(item.scrapRate),
        Number.isInteger(item.sequence) ? item.sequence : index + 1,
        text(item.notes, 500)
      ))
    ];
    try {
      await env.DB.batch(statements);
      return json({ ok: true, count: items.length });
    } catch {
      return json({ error: "BOM \u7EC4\u4EF6\u4FDD\u5B58\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u7EC4\u4EF6\u548C\u7528\u91CF" }, 409);
    }
  }
  const activateMatch = path.match(/^\/api\/boms\/([^/]+)\/activate$/);
  if (activateMatch && method === "POST") {
    if (!allowed(user, ["admin", "production"])) return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u751F\u4EA7\u89D2\u8272\u53EF\u4EE5\u542F\u7528 BOM" }, 403);
    const bomId = decodeURIComponent(activateMatch[1]);
    const header = await env.DB.prepare("SELECT * FROM bom_headers WHERE id=?").bind(bomId).first();
    if (!header) return json({ error: "BOM \u4E0D\u5B58\u5728" }, 404);
    if (header.status !== "DRAFT") return json({ error: "\u53EA\u6709\u8349\u7A3F BOM \u53EF\u4EE5\u542F\u7528" }, 409);
    const rows = await env.DB.prepare("SELECT component_product_id FROM bom_items WHERE bom_id=?").bind(bomId).all();
    const componentIds = (rows.results || []).map((x) => x.component_product_id);
    if (componentIds.length === 0) return json({ error: "BOM \u81F3\u5C11\u9700\u8981\u4E00\u4E2A\u7EC4\u4EF6\u624D\u80FD\u542F\u7528" }, 400);
    if (await activeBomGraph(env, bomId, header.product_id, componentIds))
      return json({ error: "\u68C0\u6D4B\u5230\u591A\u7EA7 BOM \u5FAA\u73AF\u5F15\u7528\uFF0C\u4E0D\u80FD\u542F\u7528" }, 409);
    try {
      await env.DB.batch([
        env.DB.prepare("UPDATE bom_headers SET status='OBSOLETE',updated_at=CURRENT_TIMESTAMP WHERE product_id=? AND status='ACTIVE'").bind(header.product_id),
        env.DB.prepare("UPDATE bom_headers SET status='ACTIVE',updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(bomId)
      ]);
      return json({ ok: true, status: "ACTIVE" });
    } catch {
      return json({ error: "\u542F\u7528 BOM \u5931\u8D25" }, 409);
    }
  }
  const obsoleteMatch = path.match(/^\/api\/boms\/([^/]+)\/obsolete$/);
  if (obsoleteMatch && method === "POST") {
    if (!allowed(user, ["admin", "production"])) return json({ error: "\u65E0\u6743\u9650" }, 403);
    const bomId = decodeURIComponent(obsoleteMatch[1]);
    const result = await env.DB.prepare(`
      UPDATE bom_headers SET status='OBSOLETE',updated_at=CURRENT_TIMESTAMP
      WHERE id=? AND status IN ('DRAFT','ACTIVE')
    `).bind(bomId).run();
    if (!result.meta.changes) return json({ error: "BOM \u4E0D\u5B58\u5728\u6216\u5DF2\u7ECF\u4F5C\u5E9F" }, 404);
    return json({ ok: true, status: "OBSOLETE" });
  }
  if (path === "/api/boms/import" && method === "POST") {
    if (!allowed(user, ["admin", "production", "buyer"]))
      return json({ error: "\u65E0\u6743\u9650\uFF0C\u4EC5\u7BA1\u7406\u5458 / \u751F\u4EA7 / \u91C7\u8D2D\u89D2\u8272\u53EF\u5BFC\u5165 BOM" }, 403);
    const b = await req.json();
    const rows = b.rows;
    const mode = b.mode === "replace" ? "replace" : "append";
    const defaultVersion = text(b.defaultVersion, 40) || "V1.0";
    if (!Array.isArray(rows) || rows.length === 0)
      return json({ error: "\u6CA1\u6709\u53EF\u5BFC\u5165\u7684\u6570\u636E\u884C" }, 400);
    if (rows.length > 300)
      return json({ error: "\u5355\u6B21\u6700\u591A\u5BFC\u5165 300 \u884C\uFF0C\u8BF7\u5206\u6279\u5BFC\u5165" }, 400);
    const allProducts = (await env.DB.prepare(
      "SELECT id,sku,name,unit,item_type,active FROM products"
    ).all()).results;
    const bySku = /* @__PURE__ */ new Map();
    for (const p of allProducts) bySku.set(String(p.sku).trim().toLowerCase(), p);
    const groups = /* @__PURE__ */ new Map();
    const errors = [];
    rows.forEach((r, i) => {
      const line = i + 2;
      const ps = String(r.productSku ?? "").trim();
      const cs = String(r.componentSku ?? "").trim();
      const version = text(r.version, 40) || defaultVersion;
      if (!ps) {
        errors.push({ row: line, message: "\u4EA7\u54C1 SKU \u4E0D\u80FD\u4E3A\u7A7A" });
        return;
      }
      if (!cs) {
        errors.push({ row: line, message: "\u7EC4\u4EF6 SKU \u4E0D\u80FD\u4E3A\u7A7A" });
        return;
      }
      const product = bySku.get(ps.toLowerCase());
      if (!product || product.active !== 1) {
        errors.push({ row: line, message: `\u4EA7\u54C1\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528\uFF1A${ps}` });
        return;
      }
      if (!["FINISHED", "SEMI_FINISHED"].includes(product.item_type)) {
        errors.push({ row: line, message: `\u53EA\u80FD\u4E3A\u6210\u54C1 / \u534A\u6210\u54C1\u5EFA BOM\uFF1A${ps}` });
        return;
      }
      const component = bySku.get(cs.toLowerCase());
      if (!component || component.active !== 1) {
        errors.push({ row: line, message: `\u7EC4\u4EF6\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528\uFF1A${cs}` });
        return;
      }
      if (component.id === product.id) {
        errors.push({ row: line, message: "\u4EA7\u54C1\u4E0D\u80FD\u5C06\u81EA\u8EAB\u4F5C\u4E3A\u7EC4\u4EF6" });
        return;
      }
      const qty = Number(r.quantity);
      if (!Number.isFinite(qty) || qty <= 0) {
        errors.push({ row: line, message: "\u7528\u91CF\u5FC5\u987B\u5927\u4E8E 0" });
        return;
      }
      const scrap = r.scrapRate === void 0 || r.scrapRate === null || r.scrapRate === "" ? 0 : Number(r.scrapRate);
      if (!Number.isFinite(scrap) || scrap < 0 || scrap > 1) {
        errors.push({ row: line, message: "\u635F\u8017\u7387\u5FC5\u987B\u5728 0\u20131 \u4E4B\u95F4\uFF08\u6A21\u677F\u91CC\u586B 0\u2013100 \u7684\u767E\u5206\u6570\uFF09" });
        return;
      }
      const key = product.id + "||" + version;
      let g = groups.get(key);
      if (!g) {
        g = {
          product,
          productSku: ps,
          version,
          effectiveFrom: text(r.effectiveFrom, 30),
          bomNotes: text(r.bomNotes, 1e3),
          items: []
        };
        groups.set(key, g);
      }
      if (g.items.some((x) => x.componentProductId === component.id)) {
        errors.push({ row: line, message: `\u540C\u4E00 BOM \u5185\u7EC4\u4EF6\u91CD\u590D\uFF1A${cs}` });
        return;
      }
      g.items.push({
        componentProductId: component.id,
        quantity: qty,
        unit: text(r.unit, 30) || component.unit || "\u4EF6",
        scrapRate: scrap,
        sequence: Number.isInteger(r.sequence) ? r.sequence : g.items.length + 1,
        notes: text(r.notes, 500)
      });
    });
    if (!groups.size)
      return json({
        error: errors.length ? `\u6CA1\u6709\u53EF\u5BFC\u5165\u7684\u6570\u636E\u884C\uFF1A\u5168\u90E8 ${errors.length} \u884C\u90FD\u4E0D\u5408\u6CD5` : "\u6CA1\u6709\u53EF\u5BFC\u5165\u7684\u6570\u636E\u884C",
        errors: errors.slice(0, 60)
      }, 400);
    const statusLabel = { DRAFT: "\u8349\u7A3F", ACTIVE: "\u5DF2\u542F\u7528", OBSOLETE: "\u5DF2\u4F5C\u5E9F" };
    const statements = [];
    const summary = [];
    let bomsCreated = 0, bomsUpdated = 0, itemsWritten = 0, itemsSkipped = 0;
    for (const g of groups.values()) {
      const header = await env.DB.prepare(
        "SELECT * FROM bom_headers WHERE product_id=? AND version=?"
      ).bind(g.product.id, g.version).first();
      if (header && header.status !== "DRAFT")
        return json({ error: `${g.productSku} \u7684 ${g.version} \u7248\u672C\u72B6\u6001\u4E3A\u300C${statusLabel[header.status] || header.status}\u300D\uFF0C\u4E0D\u80FD\u5BFC\u5165\uFF1B\u8BF7\u6362\u4E00\u4E2A\u7248\u672C\u53F7` }, 409);
      let finalItems = g.items;
      if (mode === "append" && header) {
        const existing = (await env.DB.prepare(
          "SELECT component_product_id FROM bom_items WHERE bom_id=?"
        ).bind(header.id).all()).results;
        const ids = new Set(existing.map((x) => x.component_product_id));
        const before = finalItems.length;
        finalItems = finalItems.filter((x) => !ids.has(x.componentProductId));
        itemsSkipped += before - finalItems.length;
      }
      const bomId = header ? header.id : id();
      if (!header) {
        statements.push(env.DB.prepare(`
          INSERT INTO bom_headers(id,product_id,version,status,effective_from,effective_to,notes,created_by)
          VALUES(?,?,?,'DRAFT',?,?,?,?)
        `).bind(bomId, g.product.id, g.version, g.effectiveFrom, "", g.bomNotes, user.id));
        bomsCreated++;
      } else {
        if (g.effectiveFrom || g.bomNotes)
          statements.push(env.DB.prepare(
            "UPDATE bom_headers SET effective_from=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE id=?"
          ).bind(g.effectiveFrom || header.effective_from || "", g.bomNotes || header.notes || "", bomId));
        bomsUpdated++;
      }
      if (mode === "replace" && header)
        statements.push(env.DB.prepare("DELETE FROM bom_items WHERE bom_id=?").bind(bomId));
      finalItems.forEach((item, index) => {
        statements.push(env.DB.prepare(`
          INSERT INTO bom_items(id,bom_id,component_product_id,quantity,unit,scrap_rate,sequence,notes)
          VALUES(?,?,?,?,?,?,?,?)
        `).bind(
          id(),
          bomId,
          text(item.componentProductId, 100),
          num(item.quantity),
          text(item.unit || "\u4EF6", 30),
          item.scrapRate ?? 0,
          Number.isInteger(item.sequence) ? item.sequence : index + 1,
          text(item.notes, 500)
        ));
      });
      itemsWritten += finalItems.length;
      summary.push({
        productSku: g.productSku,
        version: g.version,
        bomId,
        created: !header,
        itemCount: finalItems.length
      });
    }
    if (statements.length) {
      try {
        await env.DB.batch(statements);
      } catch {
        return json({ error: "\u5BFC\u5165\u5199\u5165\u5931\u8D25\uFF0C\u672A\u4EA7\u751F\u4EFB\u4F55\u53D8\u66F4\uFF1B\u8BF7\u68C0\u67E5\u7248\u672C\u53F7\u662F\u5426\u91CD\u590D" }, 409);
      }
    }
    return json({
      ok: true,
      bomsCreated,
      bomsUpdated,
      itemsWritten,
      itemsSkipped,
      groups: summary,
      invalid: errors.slice(0, 60),
      invalidCount: errors.length
    }, 201);
  }
  if (path === "/api/customers" && method === "GET") {
    const search = text(url.searchParams.get("search"), 100);
    const includeInactive = url.searchParams.get("includeInactive") === "1";
    const conditions = [];
    const values = [];
    if (!includeInactive) conditions.push("active=1");
    if (search) {
      conditions.push("(code LIKE ? OR name LIKE ? OR contact_name LIKE ? OR phone LIKE ? OR email LIKE ?)");
      const q = `%${search}%`;
      values.push(q, q, q, q, q);
    }
    const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
    const rows = await env.DB.prepare(`
      SELECT id,code,name,contact_name,phone,email,country,city,address,
        notes,active,created_at,updated_at
      FROM customers ${where}
      ORDER BY created_at DESC
    `).bind(...values).all();
    return json(rows.results || []);
  }
  if (path === "/api/customers" && method === "POST") {
    if (!allowed(user, ["admin", "sales"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u9500\u552E\u4EBA\u5458\u53EF\u4EE5\u65B0\u589E\u5BA2\u6237" }, 403);
    const b = await req.json();
    const name = text(b.name, 150);
    if (!name)
      return json({ error: "\u5BA2\u6237\u540D\u79F0\u4E0D\u80FD\u4E3A\u7A7A" }, 400);
    const customerId = id();
    const date = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replace(/-/g, "");
    const code = `CUS${date}${crypto.randomUUID().replace(/-/g, "").slice(0, 6).toUpperCase()}`;
    try {
      await env.DB.prepare(`
        INSERT INTO customers(
          id,code,name,contact_name,phone,email,country,city,address,notes,created_by
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
        customerId,
        code,
        name,
        text(b.contactName, 100),
        text(b.phone, 50),
        text(b.email, 150),
        text(b.country, 100),
        text(b.city, 100),
        text(b.address, 500),
        text(b.notes, 1e3),
        user.id
      ).run();
      return json({ ok: true, id: customerId, code });
    } catch {
      return json({ error: "\u5BA2\u6237\u8D44\u6599\u4FDD\u5B58\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u586B\u5199\u5185\u5BB9" }, 409);
    }
  }
  const customerMatch = path.match(/^\/api\/customers\/([^/]+)$/);
  if (customerMatch && method === "PUT") {
    if (!allowed(user, ["admin", "sales"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u9500\u552E\u4EBA\u5458\u53EF\u4EE5\u7F16\u8F91\u5BA2\u6237" }, 403);
    const customerId = decodeURIComponent(customerMatch[1]);
    const b = await req.json();
    const name = text(b.name, 150);
    if (!name)
      return json({ error: "\u5BA2\u6237\u540D\u79F0\u4E0D\u80FD\u4E3A\u7A7A" }, 400);
    const result = await env.DB.prepare(`
      UPDATE customers SET
        name=?,contact_name=?,phone=?,email=?,country=?,city=?,address=?,
        notes=?,updated_at=datetime('now')
      WHERE id=?
    `).bind(
      name,
      text(b.contactName, 100),
      text(b.phone, 50),
      text(b.email, 150),
      text(b.country, 100),
      text(b.city, 100),
      text(b.address, 500),
      text(b.notes, 1e3),
      customerId
    ).run();
    if (!result.meta.changes)
      return json({ error: "\u5BA2\u6237\u4E0D\u5B58\u5728\u6216\u8D44\u6599\u6CA1\u6709\u53D1\u751F\u53D8\u5316" }, 404);
    return json({ ok: true });
  }
  const customerStatusMatch = path.match(/^\/api\/customers\/([^/]+)\/status$/);
  if (customerStatusMatch && method === "POST") {
    if (!allowed(user, ["admin", "sales"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u9500\u552E\u4EBA\u5458\u53EF\u4EE5\u4FEE\u6539\u5BA2\u6237\u72B6\u6001" }, 403);
    const customerId = decodeURIComponent(customerStatusMatch[1]);
    const b = await req.json();
    const active = Number(b.active);
    if (active !== 0 && active !== 1)
      return json({ error: "\u72B6\u6001\u53EA\u80FD\u8BBE\u7F6E\u4E3A\u542F\u7528\u6216\u505C\u7528" }, 400);
    const result = await env.DB.prepare(`
      UPDATE customers SET active=?,updated_at=datetime('now') WHERE id=?
    `).bind(active, customerId).run();
    if (!result.meta.changes) {
      const existing = await env.DB.prepare(
        "SELECT id FROM customers WHERE id=?"
      ).bind(customerId).first();
      if (!existing) return json({ error: "\u5BA2\u6237\u4E0D\u5B58\u5728" }, 404);
    }
    return json({ ok: true, active });
  }
  const normalizeShipmentItems = async (rawItems) => {
    if (!Array.isArray(rawItems) || rawItems.length === 0 || rawItems.length > 200) {
      return { error: "\u53D1\u8D27\u660E\u7EC6\u4E0D\u80FD\u4E3A\u7A7A\uFF0C\u4E14\u6700\u591A\u652F\u6301200\u9879" };
    }
    const seen = /* @__PURE__ */ new Set();
    const items = [];
    for (const raw of rawItems) {
      const productId = text(raw?.productId, 100);
      const quantity = num(raw?.quantity);
      if (!productId || seen.has(productId)) {
        return { error: "\u4EA7\u54C1\u4E0D\u80FD\u4E3A\u7A7A\uFF0C\u540C\u4E00\u53D1\u8D27\u5355\u4E0D\u80FD\u91CD\u590D\u6DFB\u52A0\u540C\u4E00\u4EA7\u54C1" };
      }
      if (!Number.isFinite(quantity) || quantity <= 0) {
        return { error: "\u53D1\u8D27\u6570\u91CF\u5FC5\u987B\u5927\u4E8E0" };
      }
      const product = await env.DB.prepare(`
        SELECT id,sku,name,unit FROM products WHERE id=? AND active=1
      `).bind(productId).first();
      if (!product) {
        return { error: "\u4EA7\u54C1\u4E0D\u5B58\u5728\u6216\u5DF2\u7ECF\u505C\u7528\uFF1A" + productId };
      }
      seen.add(productId);
      items.push({
        id: id(),
        productId,
        productSku: product.sku,
        productName: product.name,
        unit: product.unit,
        quantity,
        notes: text(raw.notes, 500)
      });
    }
    return { items };
  };
  if (path === "/api/shipments" && method === "GET") {
    const search = text(url.searchParams.get("search"), 100);
    const status = text(url.searchParams.get("status"), 20);
    const conditions = [];
    const values = [];
    if (["DRAFT", "SHIPPED", "CANCELLED"].includes(status)) {
      conditions.push("s.status=?");
      values.push(status);
    }
    if (search) {
      conditions.push("(s.shipment_no LIKE ? OR s.customer_name LIKE ? OR s.recipient LIKE ? OR s.tracking_no LIKE ?)");
      const q = `%${search}%`;
      values.push(q, q, q, q);
    }
    const where = conditions.length ? "WHERE " + conditions.join(" AND ") : "";
    const rows = await env.DB.prepare(`
      SELECT s.id,s.shipment_no,s.customer_id,s.customer_name,
        s.recipient,s.phone,s.warehouse_id,w.name AS warehouse_name,
        s.shipment_date,s.status,s.shipping_company,s.tracking_no,
        s.shipped_at,s.created_at,u.display_name AS creator,
        (SELECT COUNT(*) FROM shipment_items si WHERE si.shipment_id=s.id) AS item_count,
        (SELECT COALESCE(SUM(si.quantity),0) FROM shipment_items si WHERE si.shipment_id=s.id) AS total_quantity,
        (SELECT COALESCE(SUM(si.quantity*COALESCE(p.sale_price,0)),0) FROM shipment_items si
          LEFT JOIN products p ON p.id=si.product_id WHERE si.shipment_id=s.id) AS total_sale_amount
      FROM shipments s
      JOIN warehouses w ON w.id=s.warehouse_id
      LEFT JOIN users u ON u.id=s.created_by
      ${where}
      ORDER BY s.created_at DESC
      LIMIT 500
    `).bind(...values).all();
    return json(rows.results || []);
  }
  if (path === "/api/shipment-sales" && method === "GET") {
    const rows = await env.DB.prepare(`
      SELECT si.product_id, si.product_sku, si.product_name, si.unit,
        COALESCE(p.sale_price,0) unit_price,
        SUM(si.quantity) total_qty,
        SUM(si.quantity*COALESCE(p.sale_price,0)) total_amount,
        COUNT(DISTINCT si.shipment_id) shipment_count
      FROM shipment_items si
      JOIN shipments s ON s.id=si.shipment_id AND s.status='SHIPPED'
      LEFT JOIN products p ON p.id=si.product_id
      GROUP BY si.product_id, si.product_sku, si.product_name, si.unit
      ORDER BY total_amount DESC
    `).all();
    return json(rows.results || []);
  }
  const shipmentMatch = path.match(/^\/api\/shipments\/([^/]+)$/);
  if (shipmentMatch && method === "GET") {
    const shipmentId = decodeURIComponent(shipmentMatch[1]);
    const shipment = await env.DB.prepare(`
      SELECT s.*,w.name AS warehouse_name,
        u.display_name AS creator,
        su.display_name AS shipped_operator
      FROM shipments s
      JOIN warehouses w ON w.id=s.warehouse_id
      LEFT JOIN users u ON u.id=s.created_by
      LEFT JOIN users su ON su.id=s.shipped_by
      WHERE s.id=?
    `).bind(shipmentId).first();
    if (!shipment) return json({ error: "\u53D1\u8D27\u5355\u4E0D\u5B58\u5728" }, 404);
    const items = await env.DB.prepare(`
      SELECT si.*,p.sku AS current_sku,p.name AS current_name
      FROM shipment_items si
      LEFT JOIN products p ON p.id=si.product_id
      WHERE si.shipment_id=?
      ORDER BY si.created_at
    `).bind(shipmentId).all();
    const logs = await env.DB.prepare(`
      SELECT l.*,u.display_name AS operator
      FROM shipment_logs l
      LEFT JOIN users u ON u.id=l.operator_id
      WHERE l.shipment_id=?
      ORDER BY l.created_at DESC
    `).bind(shipmentId).all();
    return json({
      ...shipment,
      items: items.results || [],
      logs: logs.results || []
    });
  }
  if (path === "/api/shipments" && method === "POST") {
    if (!allowed(user, ["admin", "sales"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u9500\u552E\u4EBA\u5458\u53EF\u4EE5\u521B\u5EFA\u53D1\u8D27\u5355" }, 403);
    const b = await req.json();
    const customerId = text(b.customerId, 100);
    const warehouseId = text(b.warehouseId, 100);
    const shipmentDate = text(b.shipmentDate || (/* @__PURE__ */ new Date()).toISOString().slice(0, 10), 10);
    if (!warehouseId)
      return json({ error: "\u8BF7\u9009\u62E9\u53D1\u8D27\u4ED3\u5E93" }, 400);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(shipmentDate))
      return json({ error: "\u53D1\u8D27\u65E5\u671F\u683C\u5F0F\u5E94\u4E3A YYYY-MM-DD" }, 400);
    let customer = null;
    if (customerId) {
      customer = await env.DB.prepare(`
        SELECT id,name,contact_name,phone,country,city,address
        FROM customers WHERE id=? AND active=1
      `).bind(customerId).first();
      if (!customer) return json({ error: "\u5BA2\u6237\u4E0D\u5B58\u5728\u6216\u5DF2\u7ECF\u505C\u7528" }, 400);
    }
    const recipient = text(b.recipient, 100) || (customer ? text(customer.contact_name, 100) : "");
    const phone = text(b.phone, 50) || (customer ? text(customer.phone, 50) : "");
    const country = text(b.country, 100) || (customer ? text(customer.country, 100) : "");
    const city = text(b.city, 100) || (customer ? text(customer.city, 100) : "");
    const address = text(b.address, 500) || (customer ? text(customer.address, 500) : "");
    const customerName = customerId ? customer.name : text(b.customerName, 100) || "\u6563\u5BA2";
    if (!customerId && (!recipient || !phone || !address))
      return json({ error: "\u6563\u5BA2\u76F4\u53D1\u9700\u8981\u586B\u5199\u6536\u8D27\u4EBA\u3001\u8054\u7CFB\u7535\u8BDD\u548C\u8BE6\u7EC6\u5730\u5740" }, 400);
    const warehouse = await env.DB.prepare(`
      SELECT id FROM warehouses WHERE id=? AND active=1
    `).bind(warehouseId).first();
    if (!warehouse) return json({ error: "\u4ED3\u5E93\u4E0D\u5B58\u5728\u6216\u5DF2\u7ECF\u505C\u7528" }, 400);
    const normalized = await normalizeShipmentItems(b.items);
    if (normalized.error) return json({ error: normalized.error }, 400);
    const shipmentId = id();
    const shipmentNo = "SHP-" + shipmentDate.replace(/-/g, "") + "-" + crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase();
    try {
      const statements = [
        env.DB.prepare(`
          INSERT INTO shipments(
            id,shipment_no,customer_id,customer_name,recipient,phone,
            country,city,address,warehouse_id,shipment_date,status,
            shipping_company,tracking_no,notes,created_by
          ) VALUES(?,?,?,?,?,?,?,?,?,?,?,'DRAFT',?,?,?,?)
        `).bind(
          shipmentId,
          shipmentNo,
          customerId || null,
          customerName,
          recipient,
          phone,
          country,
          city,
          address,
          warehouseId,
          shipmentDate,
          text(b.shippingCompany, 100),
          text(b.trackingNo, 150),
          text(b.notes, 1e3),
          user.id
        )
      ];
      for (const item of normalized.items) {
        statements.push(env.DB.prepare(`
          INSERT INTO shipment_items(
            id,shipment_id,product_id,product_sku,product_name,
            unit,quantity,notes
          ) VALUES(?,?,?,?,?,?,?,?)
        `).bind(
          item.id,
          shipmentId,
          item.productId,
          item.productSku,
          item.productName,
          item.unit,
          item.quantity,
          item.notes
        ));
      }
      statements.push(env.DB.prepare(`
        INSERT INTO shipment_logs(id,shipment_id,action,description,operator_id)
        VALUES(?,?,'CREATE','\u521B\u5EFA\u53D1\u8D27\u5355\u8349\u7A3F',?)
      `).bind(id(), shipmentId, user.id));
      await env.DB.batch(statements);
      return json({
        ok: true,
        id: shipmentId,
        shipmentNo
      });
    } catch (e) {
      return json({ error: "\u53D1\u8D27\u5355\u521B\u5EFA\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u4ED3\u5E93\u548C\u4EA7\u54C1\u8D44\u6599" }, 409);
    }
  }
  if (shipmentMatch && method === "PUT") {
    if (!allowed(user, ["admin", "sales"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u9500\u552E\u4EBA\u5458\u53EF\u4EE5\u7F16\u8F91\u53D1\u8D27\u8349\u7A3F" }, 403);
    const shipmentId = decodeURIComponent(shipmentMatch[1]);
    const old = await env.DB.prepare(`
      SELECT id,status FROM shipments WHERE id=?
    `).bind(shipmentId).first();
    if (!old) return json({ error: "\u53D1\u8D27\u5355\u4E0D\u5B58\u5728" }, 404);
    if (old.status !== "DRAFT")
      return json({ error: "\u53EA\u6709\u672A\u53D1\u8D27\u7684\u8349\u7A3F\u53EF\u4EE5\u7F16\u8F91" }, 409);
    const b = await req.json();
    const customerId = text(b.customerId, 100);
    const warehouseId = text(b.warehouseId, 100);
    const shipmentDate = text(b.shipmentDate, 10);
    if (!warehouseId || !shipmentDate || !/^\d{4}-\d{2}-\d{2}$/.test(shipmentDate)) {
      return json({ error: "\u8BF7\u68C0\u67E5\u53D1\u8D27\u4ED3\u5E93\u548C\u53D1\u8D27\u65E5\u671F" }, 400);
    }
    let customer = null;
    if (customerId) {
      customer = await env.DB.prepare(`
        SELECT id,name,contact_name,phone,country,city,address
        FROM customers WHERE id=? AND active=1
      `).bind(customerId).first();
      if (!customer) return json({ error: "\u5BA2\u6237\u4E0D\u5B58\u5728\u6216\u5DF2\u7ECF\u505C\u7528" }, 400);
    }
    const recipient = text(b.recipient, 100) || (customer ? text(customer.contact_name, 100) : "");
    const phone = text(b.phone, 50) || (customer ? text(customer.phone, 50) : "");
    const country = text(b.country, 100) || (customer ? text(customer.country, 100) : "");
    const city = text(b.city, 100) || (customer ? text(customer.city, 100) : "");
    const address = text(b.address, 500) || (customer ? text(customer.address, 500) : "");
    const customerName = customerId ? customer.name : text(b.customerName, 100) || "\u6563\u5BA2";
    if (!customerId && (!recipient || !phone || !address))
      return json({ error: "\u6563\u5BA2\u76F4\u53D1\u9700\u8981\u586B\u5199\u6536\u8D27\u4EBA\u3001\u8054\u7CFB\u7535\u8BDD\u548C\u8BE6\u7EC6\u5730\u5740" }, 400);
    const warehouse = await env.DB.prepare(`
      SELECT id FROM warehouses WHERE id=? AND active=1
    `).bind(warehouseId).first();
    if (!warehouse) return json({ error: "\u4ED3\u5E93\u4E0D\u5B58\u5728\u6216\u5DF2\u7ECF\u505C\u7528" }, 400);
    const normalized = await normalizeShipmentItems(b.items);
    if (normalized.error) return json({ error: normalized.error }, 400);
    const statements = [
      env.DB.prepare(`
        UPDATE shipments SET
          customer_id=?,customer_name=?,recipient=?,phone=?,
          country=?,city=?,address=?,warehouse_id=?,shipment_date=?,
          shipping_company=?,tracking_no=?,notes=?,
          updated_at=datetime('now')
        WHERE id=? AND status='DRAFT'
      `).bind(
        customerId || null,
        customerName,
        recipient,
        phone,
        country,
        city,
        address,
        warehouseId,
        shipmentDate,
        text(b.shippingCompany, 100),
        text(b.trackingNo, 150),
        text(b.notes, 1e3),
        shipmentId
      ),
      env.DB.prepare(`
        DELETE FROM shipment_items
        WHERE shipment_id=?
          AND EXISTS (
            SELECT 1 FROM shipments WHERE id=? AND status='DRAFT'
          )
      `).bind(shipmentId, shipmentId)
    ];
    for (const item of normalized.items) {
      statements.push(env.DB.prepare(`
        INSERT INTO shipment_items(
          id,shipment_id,product_id,product_sku,product_name,
          unit,quantity,notes
        )
        SELECT ?,?,?,?,?,?,?,?
        WHERE EXISTS (
          SELECT 1 FROM shipments WHERE id=? AND status='DRAFT'
        )
      `).bind(
        item.id,
        shipmentId,
        item.productId,
        item.productSku,
        item.productName,
        item.unit,
        item.quantity,
        item.notes,
        shipmentId
      ));
    }
    statements.push(env.DB.prepare(`
      INSERT INTO shipment_logs(id,shipment_id,action,description,operator_id)
      SELECT ?,?,'UPDATE','\u4FEE\u6539\u53D1\u8D27\u5355\u8349\u7A3F',?
      WHERE EXISTS (
        SELECT 1 FROM shipments WHERE id=? AND status='DRAFT'
      )
    `).bind(id(), shipmentId, user.id, shipmentId));
    try {
      const results = await env.DB.batch(statements);
      if (!results[0]?.meta?.changes)
        return json({ error: "\u53D1\u8D27\u5355\u72B6\u6001\u5DF2\u53D8\u5316\uFF0C\u65E0\u6CD5\u7F16\u8F91\uFF0C\u8BF7\u5237\u65B0\u540E\u91CD\u8BD5" }, 409);
      return json({ ok: true });
    } catch {
      return json({ error: "\u53D1\u8D27\u5355\u4FEE\u6539\u5931\u8D25\uFF0C\u539F\u6709\u8D44\u6599\u672A\u53D8\u66F4" }, 409);
    }
  }
  const shipmentCancelMatch = path.match(/^\/api\/shipments\/([^/]+)\/cancel$/);
  if (shipmentCancelMatch && method === "POST") {
    if (!allowed(user, ["admin", "sales"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u9500\u552E\u4EBA\u5458\u53EF\u4EE5\u53D6\u6D88\u53D1\u8D27\u8349\u7A3F" }, 403);
    const shipmentId = decodeURIComponent(shipmentCancelMatch[1]);
    const result = await env.DB.batch([
      env.DB.prepare(`
        UPDATE shipments SET
          status='CANCELLED',updated_at=datetime('now')
        WHERE id=? AND status='DRAFT'
      `).bind(shipmentId),
      env.DB.prepare(`
        INSERT INTO shipment_logs(id,shipment_id,action,description,operator_id)
        SELECT ?,?,'CANCEL','\u53D6\u6D88\u53D1\u8D27\u5355\u8349\u7A3F',?
        WHERE changes()=1
      `).bind(id(), shipmentId, user.id)
    ]);
    if (!result[0]?.meta?.changes) {
      const existing = await env.DB.prepare(
        "SELECT status FROM shipments WHERE id=?"
      ).bind(shipmentId).first();
      if (!existing) return json({ error: "\u53D1\u8D27\u5355\u4E0D\u5B58\u5728" }, 404);
      return json({ error: "\u53EA\u6709\u672A\u53D1\u8D27\u7684\u8349\u7A3F\u53EF\u4EE5\u53D6\u6D88" }, 409);
    }
    return json({ ok: true, status: "CANCELLED" });
  }
  const shipmentShipMatch = path.match(/^\/api\/shipments\/([^/]+)\/ship$/);
  if (shipmentShipMatch && method === "POST") {
    if (!allowed(user, ["admin", "warehouse"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u4ED3\u5E93\u4EBA\u5458\u53EF\u4EE5\u786E\u8BA4\u53D1\u8D27" }, 403);
    const shipmentId = decodeURIComponent(shipmentShipMatch[1]);
    const shipment = await env.DB.prepare(`
      SELECT id,shipment_no,warehouse_id,status
      FROM shipments WHERE id=?
    `).bind(shipmentId).first();
    if (!shipment)
      return json({ error: "\u53D1\u8D27\u5355\u4E0D\u5B58\u5728" }, 404);
    if (shipment.status !== "DRAFT")
      return json({ error: "\u53EA\u6709\u672A\u53D1\u8D27\u7684\u8349\u7A3F\u53EF\u4EE5\u786E\u8BA4\u53D1\u8D27" }, 409);
    const shipmentNo = shipment.shipment_no;
    const warehouseId = shipment.warehouse_id;
    const warehouse = await env.DB.prepare(`
      SELECT id FROM warehouses WHERE id=? AND active=1
    `).bind(warehouseId).first();
    if (!warehouse)
      return json({ error: "\u53D1\u8D27\u4ED3\u5E93\u5DF2\u505C\u7528\u6216\u4E0D\u5B58\u5728\uFF0C\u4E0D\u80FD\u53D1\u8D27" }, 400);
    const itemsResult = await env.DB.prepare(`
      SELECT si.id,si.product_id,si.quantity,si.stock_movement_id,
             p.active AS product_active
      FROM shipment_items si
      JOIN products p ON p.id=si.product_id
      WHERE si.shipment_id=?
      ORDER BY si.created_at,si.id
    `).bind(shipmentId).all();
    const items = itemsResult.results || [];
    if (items.length === 0)
      return json({ error: "\u53D1\u8D27\u5355\u6CA1\u6709\u4EA7\u54C1\u660E\u7EC6\uFF0C\u4E0D\u80FD\u786E\u8BA4\u53D1\u8D27" }, 400);
    if (items.some((item) => item.stock_movement_id))
      return json({ error: "\u53D1\u8D27\u660E\u7EC6\u5DF2\u5173\u8054\u5E93\u5B58\u6D41\u6C34\uFF0C\u8BF7\u5237\u65B0\u68C0\u67E5" }, 409);
    if (items.some((item) => Number(item.product_active) !== 1))
      return json({ error: "\u53D1\u8D27\u5355\u5305\u542B\u5DF2\u505C\u7528\u4EA7\u54C1\uFF0C\u8BF7\u5148\u68C0\u67E5\u4EA7\u54C1\u8D44\u6599" }, 400);
    const gateId = id();
    const statements = [];
    statements.push(env.DB.prepare(`
      UPDATE shipments SET
        status='SHIPPED',
        shipped_at=CURRENT_TIMESTAMP,
        shipped_by=?,
        updated_at=CURRENT_TIMESTAMP
      WHERE id=? AND status='DRAFT'
    `).bind(user.id, shipmentId));
    statements.push(env.DB.prepare(`
      INSERT INTO shipment_logs(
        id,shipment_id,action,description,operator_id
      )
      SELECT ?,?,'SHIP','\u786E\u8BA4\u53D1\u8D27\uFF0C\u5E93\u5B58\u51FA\u5E93\u5B8C\u6210',?
      WHERE changes()=1
        AND EXISTS (
          SELECT 1 FROM shipments
          WHERE id=? AND status='SHIPPED'
        )
    `).bind(gateId, shipmentId, user.id, shipmentId));
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      const movementId = id();
      const docNo = `OUT-${shipmentNo}-${String(i + 1).padStart(3, "0")}`;
      statements.push(env.DB.prepare(`
        INSERT INTO stock_movements(
          id,doc_no,type,product_id,warehouse_id,qty,
          reference_no,note,created_by
        )
        SELECT ?,?,'OUT',?,?,?,?,?,?
        WHERE EXISTS (
          SELECT 1 FROM shipment_logs
          WHERE id=? AND shipment_id=? AND action='SHIP'
        )
        AND EXISTS (
          SELECT 1 FROM shipment_items
          WHERE id=? AND shipment_id=? AND stock_movement_id IS NULL
        )
      `).bind(
        movementId,
        docNo,
        item.product_id,
        warehouseId,
        item.quantity,
        shipmentNo,
        "\u53D1\u8D27\u5355\u786E\u8BA4\u51FA\u5E93\uFF1A" + shipmentNo,
        user.id,
        gateId,
        shipmentId,
        item.id,
        shipmentId
      ));
      statements.push(env.DB.prepare(`
        UPDATE shipment_items
        SET stock_movement_id=?
        WHERE id=?
          AND shipment_id=?
          AND stock_movement_id IS NULL
          AND EXISTS (
            SELECT 1 FROM stock_movements
            WHERE id=? AND doc_no=?
          )
      `).bind(
        movementId,
        item.id,
        shipmentId,
        movementId,
        docNo
      ));
    }
    statements.push(env.DB.prepare(`
      INSERT INTO shipment_logs(
        id,shipment_id,action,description,operator_id
      )
      SELECT ?,NULL,'SHIP',?,?
      WHERE NOT (
        EXISTS (
          SELECT 1 FROM shipment_logs
          WHERE id=? AND shipment_id=? AND action='SHIP'
        )
        AND (
          SELECT COUNT(*) FROM shipment_items
          WHERE shipment_id=?
        )=?
        AND NOT EXISTS (
          SELECT 1
          FROM shipment_items si
          LEFT JOIN stock_movements sm
            ON sm.id=si.stock_movement_id
          WHERE si.shipment_id=?
            AND (
              si.stock_movement_id IS NULL
              OR sm.id IS NULL
              OR sm.type <> 'OUT'
              OR sm.product_id <> si.product_id
              OR sm.warehouse_id <> ?
              OR sm.qty <> si.quantity
              OR sm.reference_no <> ?
            )
        )
      )
    `).bind(
      id(),
      "\u53D1\u8D27\u4E8B\u52A1\u5B8C\u6574\u6027\u68C0\u67E5\u5931\u8D25",
      user.id,
      gateId,
      shipmentId,
      shipmentId,
      items.length,
      shipmentId,
      warehouseId,
      shipmentNo
    ));
    try {
      await env.DB.batch(statements);
      return json({
        ok: true,
        status: "SHIPPED",
        shipmentNo,
        itemCount: items.length,
        message: "\u53D1\u8D27\u786E\u8BA4\u6210\u529F\uFF0C\u5E93\u5B58\u5DF2\u6263\u51CF"
      });
    } catch (e) {
      const message = String(e);
      const latest = await env.DB.prepare(`
        SELECT status FROM shipments WHERE id=?
      `).bind(shipmentId).first();
      if (latest && latest.status !== "DRAFT") {
        return json({
          error: "\u53D1\u8D27\u5355\u72B6\u6001\u5DF2\u53D8\u5316\uFF0C\u8BF7\u5237\u65B0\u540E\u67E5\u770B"
        }, 409);
      }
      if (message.includes("INSUFFICIENT_STOCK")) {
        return json({
          error: "\u90E8\u5206\u4EA7\u54C1\u5E93\u5B58\u4E0D\u8DB3\uFF0C\u6574\u5F20\u53D1\u8D27\u5355\u672A\u51FA\u5E93\uFF0C\u8BF7\u68C0\u67E5\u5E93\u5B58"
        }, 409);
      }
      return json({
        error: "\u786E\u8BA4\u53D1\u8D27\u5931\u8D25\uFF0C\u4E8B\u52A1\u5DF2\u56DE\u6EDA\uFF0C\u672A\u5B8C\u6210\u672C\u6B21\u51FA\u5E93"
      }, 409);
    }
  }
  if (path === "/api/suppliers" && method === "GET") {
    const search = text(url.searchParams.get("search"), 100);
    const includeInactive = url.searchParams.get("includeInactive") === "1";
    const conditions = [];
    const values = [];
    if (!includeInactive) conditions.push("active=1");
    if (search) {
      conditions.push("(code LIKE ? OR name LIKE ? OR contact_name LIKE ? OR phone LIKE ?)");
      const q = `%${search}%`;
      values.push(q, q, q, q);
    }
    const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
    const rows = await env.DB.prepare(`
      SELECT id,code,name,contact_name,phone,email,address,tax_no,
        payment_terms,bank_name,notes,active,created_at,updated_at
      FROM suppliers ${where}
      ORDER BY created_at DESC
    `).bind(...values).all();
    return json(rows.results || []);
  }
  if (path === "/api/suppliers" && method === "POST") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u65B0\u589E\u4F9B\u5E94\u5546" }, 403);
    const b = await req.json();
    const code = text(b.code, 50);
    const name = text(b.name, 150);
    if (!code || !name)
      return json({ error: "\u4F9B\u5E94\u5546\u7F16\u7801\u548C\u540D\u79F0\u4E0D\u80FD\u4E3A\u7A7A" }, 400);
    try {
      const supplierId = id();
      await env.DB.prepare(`
        INSERT INTO suppliers(
          id,code,name,contact_name,phone,email,address,tax_no,
          payment_terms,bank_name,bank_account,notes,created_by
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
        supplierId,
        code,
        name,
        text(b.contactName, 100),
        text(b.phone, 50),
        text(b.email, 150),
        text(b.address, 500),
        text(b.taxNo, 100),
        text(b.paymentTerms, 200),
        text(b.bankName, 150),
        text(b.bankAccount, 100),
        text(b.notes, 1e3),
        user.id
      ).run();
      return json({ ok: true, id: supplierId });
    } catch {
      return json({ error: "\u4F9B\u5E94\u5546\u7F16\u7801\u91CD\u590D\u6216\u8D44\u6599\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  const supplierMatch = path.match(/^\/api\/suppliers\/([^/]+)$/);
  if (supplierMatch && method === "PUT") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u7F16\u8F91\u4F9B\u5E94\u5546" }, 403);
    const supplierId = decodeURIComponent(supplierMatch[1]);
    const b = await req.json();
    const code = text(b.code, 50);
    const name = text(b.name, 150);
    if (!code || !name)
      return json({ error: "\u4F9B\u5E94\u5546\u7F16\u7801\u548C\u540D\u79F0\u4E0D\u80FD\u4E3A\u7A7A" }, 400);
    try {
      const result = await env.DB.prepare(`
        UPDATE suppliers SET
          code=?,name=?,contact_name=?,phone=?,email=?,address=?,tax_no=?,
          payment_terms=?,bank_name=?,bank_account=?,notes=?,
          updated_at=datetime('now')
        WHERE id=?
      `).bind(
        code,
        name,
        text(b.contactName, 100),
        text(b.phone, 50),
        text(b.email, 150),
        text(b.address, 500),
        text(b.taxNo, 100),
        text(b.paymentTerms, 200),
        text(b.bankName, 150),
        text(b.bankAccount, 100),
        text(b.notes, 1e3),
        supplierId
      ).run();
      if (!result.meta.changes)
        return json({ error: "\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728" }, 404);
      return json({ ok: true });
    } catch {
      return json({ error: "\u4F9B\u5E94\u5546\u7F16\u7801\u91CD\u590D\u6216\u8D44\u6599\u4E0D\u5408\u6CD5" }, 409);
    }
  }
  const supplierStatusMatch = path.match(/^\/api\/suppliers\/([^/]+)\/status$/);
  if (supplierStatusMatch && method === "POST") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u4FEE\u6539\u4F9B\u5E94\u5546\u72B6\u6001" }, 403);
    const supplierId = decodeURIComponent(supplierStatusMatch[1]);
    const b = await req.json();
    const active = Number(b.active);
    if (active !== 0 && active !== 1)
      return json({ error: "\u72B6\u6001\u53EA\u80FD\u8BBE\u7F6E\u4E3A\u542F\u7528\u6216\u505C\u7528" }, 400);
    const result = await env.DB.prepare(`
      UPDATE suppliers SET active=?,updated_at=datetime('now') WHERE id=?
    `).bind(active, supplierId).run();
    if (!result.meta.changes)
      return json({ error: "\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728\u6216\u72B6\u6001\u672A\u53D1\u751F\u53D8\u5316" }, 404);
    return json({ ok: true, active });
  }
  const normalizePurchaseItems = async (rawItems) => {
    if (!Array.isArray(rawItems) || rawItems.length === 0 || rawItems.length > 200) {
      return { error: "\u91C7\u8D2D\u660E\u7EC6\u4E0D\u80FD\u4E3A\u7A7A\uFF0C\u4E14\u6700\u591A\u652F\u6301200\u9879" };
    }
    const seen = /* @__PURE__ */ new Set();
    const items = [];
    for (let i = 0; i < rawItems.length; i++) {
      const raw = rawItems[i] || {};
      const productId = text(raw.productId, 100);
      const quantity = num(raw.quantity);
      const unitPrice = num(raw.unitPrice);
      const taxRate = raw.taxRate === void 0 || raw.taxRate === null || raw.taxRate === "" ? 0 : num(raw.taxRate);
      if (!productId || seen.has(productId)) {
        return { error: "\u91C7\u8D2D\u660E\u7EC6\u4EA7\u54C1\u4E0D\u80FD\u4E3A\u7A7A\uFF0C\u540C\u4E00\u8BA2\u5355\u4E0D\u80FD\u91CD\u590D\u6DFB\u52A0\u540C\u4E00\u4EA7\u54C1" };
      }
      seen.add(productId);
      if (!Number.isFinite(quantity) || quantity <= 0 || !Number.isFinite(unitPrice) || unitPrice < 0 || !Number.isFinite(taxRate) || taxRate < 0 || taxRate > 1) {
        return { error: "\u91C7\u8D2D\u6570\u91CF\u3001\u5355\u4EF7\u6216\u7A0E\u7387\u4E0D\u5408\u6CD5\uFF1B\u7A0E\u7387\u8BF7\u4F7F\u7528\u5C0F\u6570\uFF0C\u4F8B\u598213%\u586B\u51990.13" };
      }
      const productRows = await env.DB.prepare(
        "SELECT id,unit,active,item_type,name FROM products WHERE id=?"
      ).bind(productId).all();
      const product = productRows.results?.[0];
      if (!product || Number(product.active) !== 1) {
        return { error: "\u91C7\u8D2D\u660E\u7EC6\u4E2D\u5B58\u5728\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528\u7684\u4EA7\u54C1\uFF1A" + productId };
      }
      if (!PURCHASABLE_TYPES.includes(product.item_type)) {
        return { error: `\u300C${product.name || product.sku || productId}\u300D\u5C5E\u4E8E\u6210\u54C1\uFF0C\u91C7\u8D2D\u8BA2\u5355\u53EA\u80FD\u91C7\u8D2D\u539F\u6750\u6599\u3001\u5305\u88C5\u6750\u6599\u3001\u534A\u6210\u54C1\u3001\u8F85\u6599\u7B49\u975E\u6210\u54C1\u3002` };
      }
      const unit = text(raw.unit, 30) || text(product.unit, 30) || "\u4E2A";
      const lineAmount = Math.round(quantity * unitPrice * 1e4) / 1e4;
      items.push({
        id: id(),
        productId,
        quantity,
        unit,
        unitPrice,
        taxRate,
        lineAmount,
        notes: text(raw.notes, 500),
        sequence: Number.isInteger(Number(raw.sequence)) ? Number(raw.sequence) : i
      });
    }
    const subtotal = Math.round(items.reduce((s, x) => s + x.lineAmount, 0) * 100) / 100;
    const taxAmount = Math.round(items.reduce(
      (s, x) => s + x.lineAmount * x.taxRate,
      0
    ) * 100) / 100;
    return {
      items,
      subtotal,
      taxAmount,
      totalAmount: Math.round((subtotal + taxAmount) * 100) / 100
    };
  };
  if (path === "/api/purchase-orders" && method === "GET") {
    const conditions = [];
    const values = [];
    const status = text(url.searchParams.get("status"), 30);
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const search = text(url.searchParams.get("search"), 100);
    if (status) {
      conditions.push("po.status=?");
      values.push(status);
    }
    if (supplierId) {
      conditions.push("po.supplier_id=?");
      values.push(supplierId);
    }
    if (search) {
      conditions.push("(po.order_no LIKE ? OR s.name LIKE ?)");
      values.push("%" + search + "%", "%" + search + "%");
    }
    const where = conditions.length ? "WHERE " + conditions.join(" AND ") : "";
    const rows = await env.DB.prepare(`
      SELECT po.*,s.code AS supplier_code,s.name AS supplier_name
      FROM purchase_orders po
      JOIN suppliers s ON s.id=po.supplier_id
      ${where}
      ORDER BY po.created_at DESC
      LIMIT 500
    `).bind(...values).all();
    return json(rows.results || []);
  }
  if (path === "/api/purchase-orders" && method === "POST") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u521B\u5EFA\u91C7\u8D2D\u8BA2\u5355" }, 403);
    const b = await req.json();
    const supplierId = text(b.supplierId, 100);
    const orderDate = text(b.orderDate, 20) || (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
    const expectedDate = text(b.expectedDate, 20);
    const currency = text(b.currency, 10) || "CNY";
    if (!supplierId || !/^\d{4}-\d{2}-\d{2}$/.test(orderDate) || expectedDate && !/^\d{4}-\d{2}-\d{2}$/.test(expectedDate)) {
      return json({ error: "\u4F9B\u5E94\u5546\u548C\u8BA2\u5355\u65E5\u671F\u5FC5\u586B\uFF0C\u65E5\u671F\u683C\u5F0F\u5E94\u4E3AYYYY-MM-DD" }, 400);
    }
    const supplierRows = await env.DB.prepare(
      "SELECT id FROM suppliers WHERE id=? AND active=1"
    ).bind(supplierId).all();
    if (!supplierRows.results?.length)
      return json({ error: "\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 400);
    const normalized = await normalizePurchaseItems(b.items);
    if (normalized.error) return json({ error: normalized.error }, 400);
    const orderId = id();
    const orderNo = "CG" + (/* @__PURE__ */ new Date()).toISOString().replace(/[-:T.Z]/g, "").slice(0, 14) + Math.random().toString(36).slice(2, 6).toUpperCase();
    const statements = [
      env.DB.prepare(`
        INSERT INTO purchase_orders(
          id,order_no,supplier_id,order_date,expected_date,currency,status,
          subtotal,tax_amount,total_amount,notes,created_by
        ) VALUES(?,?,?,?,?,?,'DRAFT',?,?,?,?,?)
      `).bind(
        orderId,
        orderNo,
        supplierId,
        orderDate,
        expectedDate || null,
        currency,
        normalized.subtotal,
        normalized.taxAmount,
        normalized.totalAmount,
        text(b.notes, 1e3),
        user.id
      ),
      ...normalized.items.map((item) => env.DB.prepare(`
        INSERT INTO purchase_order_items(
          id,purchase_order_id,product_id,quantity,unit,unit_price,
          tax_rate,line_amount,notes,sequence
        ) VALUES(?,?,?,?,?,?,?,?,?,?)
      `).bind(
        item.id,
        orderId,
        item.productId,
        item.quantity,
        item.unit,
        item.unitPrice,
        item.taxRate,
        item.lineAmount,
        item.notes,
        item.sequence
      ))
    ];
    await env.DB.batch(statements);
    return json({ ok: true, id: orderId, orderNo, status: "DRAFT" });
  }
  const purchaseOrderMatch = path.match(/^\/api\/purchase-orders\/([^/]+)$/);
  if (purchaseOrderMatch && method === "GET") {
    const orderId = decodeURIComponent(purchaseOrderMatch[1]);
    const orderRows = await env.DB.prepare(`
      SELECT po.*,s.code AS supplier_code,s.name AS supplier_name,
        s.contact_name AS supplier_contact,s.phone AS supplier_phone
      FROM purchase_orders po
      JOIN suppliers s ON s.id=po.supplier_id
      WHERE po.id=?
    `).bind(orderId).all();
    const order = orderRows.results?.[0];
    if (!order) return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    const itemRows = await env.DB.prepare(`
      SELECT poi.*,p.sku,p.name AS product_name,p.spec
      FROM purchase_order_items poi
      JOIN products p ON p.id=poi.product_id
      WHERE poi.purchase_order_id=?
      ORDER BY poi.sequence,poi.created_at
    `).bind(orderId).all();
    return json({ ...order, items: itemRows.results || [] });
  }
  if (purchaseOrderMatch && method === "PUT") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u7F16\u8F91\u91C7\u8D2D\u8BA2\u5355" }, 403);
    const orderId = decodeURIComponent(purchaseOrderMatch[1]);
    const orderRows = await env.DB.prepare(
      "SELECT id,status FROM purchase_orders WHERE id=?"
    ).bind(orderId).all();
    const existing = orderRows.results?.[0];
    if (!existing) return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    if (existing.status !== "DRAFT")
      return json({ error: "\u53EA\u6709\u8349\u7A3F\u72B6\u6001\u7684\u91C7\u8D2D\u8BA2\u5355\u53EF\u4EE5\u7F16\u8F91" }, 400);
    const b = await req.json();
    const supplierId = text(b.supplierId, 100);
    const orderDate = text(b.orderDate, 20);
    const expectedDate = text(b.expectedDate, 20);
    const currency = text(b.currency, 10) || "CNY";
    if (!supplierId || !/^\d{4}-\d{2}-\d{2}$/.test(orderDate) || expectedDate && !/^\d{4}-\d{2}-\d{2}$/.test(expectedDate)) {
      return json({ error: "\u4F9B\u5E94\u5546\u548C\u8BA2\u5355\u65E5\u671F\u5FC5\u586B\uFF0C\u65E5\u671F\u683C\u5F0F\u5E94\u4E3AYYYY-MM-DD" }, 400);
    }
    const supplierRows = await env.DB.prepare(
      "SELECT id FROM suppliers WHERE id=? AND active=1"
    ).bind(supplierId).all();
    if (!supplierRows.results?.length)
      return json({ error: "\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 400);
    const normalized = await normalizePurchaseItems(b.items);
    if (normalized.error) return json({ error: normalized.error }, 400);
    const statements = [
      env.DB.prepare(`
        UPDATE purchase_orders SET
          supplier_id=?,order_date=?,expected_date=?,currency=?,
          subtotal=?,tax_amount=?,total_amount=?,notes=?,
          updated_at=datetime('now')
        WHERE id=? AND status='DRAFT'
      `).bind(
        supplierId,
        orderDate,
        expectedDate || null,
        currency,
        normalized.subtotal,
        normalized.taxAmount,
        normalized.totalAmount,
        text(b.notes, 1e3),
        orderId
      ),
      env.DB.prepare(
        "DELETE FROM purchase_order_items WHERE purchase_order_id=?"
      ).bind(orderId),
      ...normalized.items.map((item) => env.DB.prepare(`
        INSERT INTO purchase_order_items(
          id,purchase_order_id,product_id,quantity,unit,unit_price,
          tax_rate,line_amount,notes,sequence
        ) VALUES(?,?,?,?,?,?,?,?,?,?)
      `).bind(
        item.id,
        orderId,
        item.productId,
        item.quantity,
        item.unit,
        item.unitPrice,
        item.taxRate,
        item.lineAmount,
        item.notes,
        item.sequence
      ))
    ];
    await env.DB.batch(statements);
    return json({ ok: true, id: orderId });
  }
  if (purchaseOrderMatch && method === "DELETE") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u5220\u9664\u91C7\u8D2D\u8BA2\u5355" }, 403);
    const orderId = decodeURIComponent(purchaseOrderMatch[1]);
    const order = await env.DB.prepare(
      "SELECT id,order_no,supplier_id,status FROM purchase_orders WHERE id=?"
    ).bind(orderId).first();
    if (!order) return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    const whReceived = (await env.DB.prepare(`
      SELECT ri.product_id, r.warehouse_id, SUM(ri.quantity) qty
      FROM purchase_receipt_items ri
      JOIN purchase_receipts r ON r.id=ri.receipt_id
      WHERE r.purchase_order_id=? AND r.status='POSTED'
      GROUP BY ri.product_id, r.warehouse_id
    `).bind(orderId).all()).results || [];
    const supReceived = (await env.DB.prepare(`
      SELECT product_id, SUM(qty) qty, MAX(unit_cost) unit_cost
      FROM supplier_material_movements
      WHERE reference_no=? AND doc_no LIKE 'SUP-%' AND type='IN'
      GROUP BY product_id
    `).bind(order.order_no).all()).results || [];
    for (const row of whReceived) {
      const inv = await env.DB.prepare(
        "SELECT qty FROM inventory WHERE product_id=? AND warehouse_id=?"
      ).bind(row.product_id, row.warehouse_id).first();
      if (Number(inv?.qty || 0) < Number(row.qty) - 1e-7)
        return json({ error: "\u8BE5\u8BA2\u5355\u5DF2\u6536\u8D27\u7269\u5DF2\u88AB\u51FA\u5E93/\u53D1\u8D27\uFF0C\u4ED3\u5E93\u5E93\u5B58\u4E0D\u8DB3\uFF0C\u65E0\u6CD5\u64A4\u56DE\u5220\u9664" }, 400);
    }
    for (const row of supReceived) {
      const inv = await env.DB.prepare(
        "SELECT qty FROM supplier_inventory WHERE supplier_id=? AND product_id=?"
      ).bind(order.supplier_id, row.product_id).first();
      if (Number(inv?.qty || 0) < Number(row.qty) - 1e-7)
        return json({ error: "\u8BE5\u8BA2\u5355\u8F6C\u5165\u7684\u4F9B\u5E94\u5546\u539F\u6599\u5DF2\u88AB\u751F\u4EA7\u8017\u7528\uFF0C\u5E93\u5B58\u4E0D\u8DB3\uFF0C\u65E0\u6CD5\u64A4\u56DE\u5220\u9664" }, 400);
    }
    const statements = [];
    const revDate = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "");
    for (const row of whReceived) {
      statements.push(env.DB.prepare(`
        INSERT INTO stock_movements(id,doc_no,type,product_id,warehouse_id,qty,reference_no,note,created_by)
        VALUES(?,?,'OUT',?,?,?,?,?,?)
      `).bind(
        id(),
        "REV-" + revDate + "-" + crypto.randomUUID().slice(0, 8).toUpperCase(),
        row.product_id,
        row.warehouse_id,
        row.qty,
        order.order_no,
        `\u64A4\u56DE\u91C7\u8D2D\u8BA2\u5355 ${order.order_no} \u7EA2\u51B2\u5DF2\u6536\u5E93\u5B58`,
        user.id
      ));
    }
    for (const row of supReceived) {
      const qty = Number(row.qty);
      const unitCost = Number(row.unit_cost || 0);
      statements.push(env.DB.prepare(`
        UPDATE supplier_inventory
        SET qty=qty-?, amount=MAX(0,(qty-?)*unit_cost), updated_at=datetime('now')
        WHERE supplier_id=? AND product_id=?
      `).bind(qty, qty, order.supplier_id, row.product_id));
      statements.push(env.DB.prepare(`
        INSERT INTO supplier_material_movements(
          id,doc_no,supplier_id,product_id,type,qty,unit_cost,amount,
          reference_no,note,created_by
        ) VALUES(?,?,?,?,'OUT',?,?,?,?,?,?)
      `).bind(
        id(),
        "SREV-" + crypto.randomUUID().slice(0, 10).toUpperCase(),
        order.supplier_id,
        row.product_id,
        qty,
        unitCost,
        qty * unitCost,
        order.order_no,
        `\u64A4\u56DE\u91C7\u8D2D\u8BA2\u5355 ${order.order_no} \u7EA2\u51B2\u8F6C\u5165\u539F\u6599`,
        user.id
      ));
    }
    statements.push(env.DB.prepare("DELETE FROM supplier_payments WHERE purchase_order_id=?").bind(orderId));
    statements.push(env.DB.prepare("DELETE FROM supplier_invoices WHERE purchase_order_id=?").bind(orderId));
    statements.push(env.DB.prepare("DELETE FROM purchase_receipt_items WHERE receipt_id IN (SELECT id FROM purchase_receipts WHERE purchase_order_id=?)").bind(orderId));
    statements.push(env.DB.prepare("DELETE FROM purchase_receipts WHERE purchase_order_id=?").bind(orderId));
    statements.push(env.DB.prepare("DELETE FROM purchase_order_items WHERE purchase_order_id=?").bind(orderId));
    statements.push(env.DB.prepare("DELETE FROM purchase_orders WHERE id=?").bind(orderId));
    try {
      await env.DB.batch(statements);
      return json({
        ok: true,
        orderNo: order.order_no,
        reversedWarehouse: whReceived.length,
        reversedSupplier: supReceived.length
      });
    } catch (e) {
      return json({ error: "\u64A4\u56DE\u5220\u9664\u91C7\u8D2D\u8BA2\u5355\u5931\u8D25\uFF0C\u672A\u4EA7\u751F\u4EFB\u4F55\u5E93\u5B58\u53D8\u52A8" }, 409);
    }
  }
  const purchaseOrderAction = path.match(
    /^\/api\/purchase-orders\/([^/]+)\/(submit|approve|cancel)$/
  );
  if (purchaseOrderAction && method === "POST") {
    const orderId = decodeURIComponent(purchaseOrderAction[1]);
    const action = purchaseOrderAction[2];
    if (action === "approve" && !allowed(user, ["admin"]))
      return json({ error: "\u53EA\u6709\u7BA1\u7406\u5458\u53EF\u4EE5\u5BA1\u6279\u91C7\u8D2D\u8BA2\u5355" }, 403);
    if ((action === "submit" || action === "cancel") && !allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u64CD\u4F5C\u91C7\u8D2D\u8BA2\u5355" }, 403);
    const transitions = {
      submit: { from: "DRAFT", to: "SUBMITTED" },
      approve: { from: "SUBMITTED", to: "APPROVED" },
      cancel: { from: "DRAFT,SUBMITTED", to: "CANCELLED" }
    };
    const transition = transitions[action];
    let result;
    if (action === "cancel") {
      result = await env.DB.prepare(`
        UPDATE purchase_orders
        SET status='CANCELLED',updated_at=datetime('now')
        WHERE id=? AND status IN ('DRAFT','SUBMITTED')
      `).bind(orderId).run();
    } else {
      result = await env.DB.prepare(`
        UPDATE purchase_orders
        SET status=?,updated_at=datetime('now')
        ${action === "approve" ? ",approved_at=datetime('now'),approved_by=?" : ",submitted_at=datetime('now')"}
        WHERE id=? AND status=?
      `).bind(
        ...action === "approve" ? [transition.to, user.id, orderId, transition.from] : [transition.to, orderId, transition.from]
      ).run();
    }
    if (!result.meta.changes)
      return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728\uFF0C\u6216\u5F53\u524D\u72B6\u6001\u4E0D\u5141\u8BB8\u6B64\u64CD\u4F5C" }, 400);
    return json({ ok: true, status: transition.to });
  }
  const purchaseReceiveMatch = path.match(
    /^\/api\/purchase-orders\/([^/]+)\/receive$/
  );
  if (purchaseReceiveMatch && method === "POST") {
    if (!allowed(user, ["admin", "buyer", "warehouse"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u3001\u91C7\u8D2D\u4EBA\u5458\u6216\u4ED3\u5E93\u4EBA\u5458\u53EF\u4EE5\u6267\u884C\u91C7\u8D2D\u6536\u8D27" }, 403);
    const orderId = decodeURIComponent(purchaseReceiveMatch[1]);
    const b = await req.json();
    const destination = b.destination === "supplier" ? "supplier" : "warehouse";
    const warehouseId = text(b.warehouseId, 100);
    const receiptDate = text(b.receiptDate || (/* @__PURE__ */ new Date()).toISOString().slice(0, 10), 10);
    const notes = text(b.notes, 1e3);
    const rawItems = Array.isArray(b.items) ? b.items : [];
    if (destination === "warehouse" && !warehouseId)
      return json({ error: "\u8BF7\u9009\u62E9\u6536\u8D27\u4ED3\u5E93" }, 400);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(receiptDate))
      return json({ error: "\u8BF7\u586B\u5199\u6709\u6548\u6536\u8D27\u65E5\u671F" }, 400);
    if (!rawItems.length || rawItems.length > 200)
      return json({ error: "\u8BF7\u586B\u5199\u672C\u6B21\u5B9E\u9645\u6536\u8D27\u660E\u7EC6" }, 400);
    if (destination === "warehouse") {
      const warehouse = await env.DB.prepare(
        "SELECT id FROM warehouses WHERE id=? AND active=1"
      ).bind(warehouseId).first();
      if (!warehouse)
        return json({ error: "\u6536\u8D27\u4ED3\u5E93\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 400);
    }
    const order = await env.DB.prepare(`
      SELECT id,order_no,status,supplier_id
      FROM purchase_orders WHERE id=?
    `).bind(orderId).first();
    if (!order)
      return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    if (!["APPROVED", "PARTIAL"].includes(order.status))
      return json({ error: "\u53EA\u6709\u5DF2\u6279\u51C6\u6216\u90E8\u5206\u6536\u8D27\u7684\u91C7\u8D2D\u8BA2\u5355\u53EF\u4EE5\u6536\u8D27" }, 400);
    const orderItems = (await env.DB.prepare(`
      SELECT id,product_id,quantity,received_quantity,unit,unit_price
      FROM purchase_order_items
      WHERE purchase_order_id=?
      ORDER BY sequence,id
    `).bind(orderId).all()).results || [];
    const itemMap = new Map(orderItems.map((x) => [x.id, x]));
    const seen = /* @__PURE__ */ new Set();
    const receiveItems = [];
    for (const raw of rawItems) {
      const itemId = text(raw.purchaseOrderItemId, 100);
      const qty = num(raw.quantity);
      if (!itemId || !Number.isFinite(qty) || qty <= 0)
        return json({ error: "\u6536\u8D27\u660E\u7EC6\u5FC5\u987B\u5305\u542B\u6709\u6548\u8BA2\u5355\u660E\u7EC6\u548C\u5927\u4E8E0\u7684\u6570\u91CF" }, 400);
      if (seen.has(itemId))
        return json({ error: "\u540C\u4E00\u8BA2\u5355\u660E\u7EC6\u4E0D\u80FD\u91CD\u590D\u63D0\u4EA4" }, 400);
      seen.add(itemId);
      const item = itemMap.get(itemId);
      if (!item)
        return json({ error: "\u6536\u8D27\u660E\u7EC6\u4E0D\u5C5E\u4E8E\u5F53\u524D\u91C7\u8D2D\u8BA2\u5355" }, 400);
      const remaining = Number(item.quantity) - Number(item.received_quantity);
      if (qty > remaining + 1e-7)
        return json({
          error: `\u4EA7\u54C1 ${item.product_id} \u672C\u6B21\u6536\u8D27\u6570\u91CF\u8D85\u8FC7\u5269\u4F59\u672A\u6536\u6570\u91CF`,
          remaining
        }, 400);
      receiveItems.push({
        id: id(),
        orderItemId: item.id,
        productId: item.product_id,
        quantity: qty,
        unit: item.unit,
        unitPrice: Number(item.unit_price || 0)
      });
    }
    if (!receiveItems.length)
      return json({ error: "\u6CA1\u6709\u6709\u6548\u6536\u8D27\u660E\u7EC6" }, 400);
    const receiptId = id();
    const receiptNo = (destination === "supplier" ? "SUP-" : "RCV-") + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    const statements = [];
    if (destination === "warehouse") {
      statements.push(
        env.DB.prepare(`
          INSERT INTO purchase_receipts(
            id,receipt_no,purchase_order_id,warehouse_id,receipt_date,
            status,notes,received_by
          ) VALUES(?,?,?,?,?,'POSTED',?,?)
        `).bind(receiptId, receiptNo, orderId, warehouseId, receiptDate, notes, user.id)
      );
    }
    for (const item of receiveItems) {
      if (destination === "warehouse") {
        const movementNo = "STK-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
        statements.push(
          env.DB.prepare(`
            INSERT INTO purchase_receipt_items(
              id,receipt_id,purchase_order_item_id,product_id,quantity,unit
            ) VALUES(?,?,?,?,?,?)
          `).bind(item.id, receiptId, item.orderItemId, item.productId, item.quantity, item.unit),
          env.DB.prepare(`
            INSERT INTO stock_movements(
              id,doc_no,type,product_id,warehouse_id,qty,
              reference_no,note,created_by
            ) VALUES(?,?,'IN',?,?,?,?,?,?)
          `).bind(
            id(),
            movementNo,
            item.productId,
            warehouseId,
            item.quantity,
            receiptNo,
            `\u91C7\u8D2D\u6536\u8D27 ${order.order_no}\uFF1B${notes}`,
            user.id
          )
        );
      } else {
        const inv = await env.DB.prepare(`
          SELECT qty,unit_cost FROM supplier_inventory WHERE supplier_id=? AND product_id=?
        `).bind(order.supplier_id, item.productId).first();
        const oldQty = inv ? Number(inv.qty) : 0;
        const oldCost = inv ? Number(inv.unit_cost) : 0;
        const newQty = oldQty + item.quantity;
        const newCost = newQty > 0 ? (oldQty * oldCost + item.quantity * item.unitPrice) / newQty : item.unitPrice;
        statements.push(
          env.DB.prepare(`
            INSERT INTO supplier_inventory(supplier_id,product_id,qty,unit_cost,amount,updated_at)
            VALUES(?,?,?,?,?,datetime('now'))
            ON CONFLICT(supplier_id,product_id) DO UPDATE SET
              qty=excluded.qty, unit_cost=excluded.unit_cost, amount=excluded.amount,
              updated_at=datetime('now')
          `).bind(order.supplier_id, item.productId, newQty, newCost, newQty * newCost),
          env.DB.prepare(`
            INSERT INTO supplier_material_movements(
              id,doc_no,supplier_id,product_id,type,qty,unit_cost,amount,
              reference_no,note,created_by
            ) VALUES(?,?,?,?,'IN',?,?,?,?,?,?)
          `).bind(
            id(),
            receiptNo + "-" + crypto.randomUUID().slice(0, 8).toUpperCase(),
            order.supplier_id,
            item.productId,
            item.quantity,
            item.unitPrice,
            item.quantity * item.unitPrice,
            order.order_no,
            `\u91C7\u8D2D\u8F6C\u5165\u4F9B\u5E94\u5546\u539F\u6599 ${order.order_no}\uFF1B${notes}`,
            user.id
          )
        );
      }
      statements.push(
        env.DB.prepare(`
          UPDATE purchase_order_items
          SET received_quantity=CASE
            WHEN received_quantity+?<=quantity
              THEN received_quantity+?
            ELSE quantity+1
          END
          WHERE id=? AND purchase_order_id=?
        `).bind(item.quantity, item.quantity, item.orderItemId, orderId)
      );
    }
    statements.push(
      env.DB.prepare(`
        UPDATE purchase_orders
        SET status=CASE
          WHEN status IN ('APPROVED','PARTIAL') THEN
            CASE WHEN NOT EXISTS (
              SELECT 1 FROM purchase_order_items
              WHERE purchase_order_id=? AND received_quantity<quantity
            ) THEN 'RECEIVED'
            ELSE 'PARTIAL'
            END
          ELSE 'INVALID'
        END,
        updated_at=datetime('now')
        WHERE id=?
      `).bind(orderId, orderId)
    );
    try {
      await env.DB.batch(statements);
      return json({
        ok: true,
        destination,
        receiptId,
        receiptNo,
        receivedItems: receiveItems.length
      });
    } catch (e) {
      return json({
        error: "\u91C7\u8D2D\u6536\u8D27\u5931\u8D25\uFF0C\u672A\u5B8C\u6210\u672C\u6B21\u6536\u8D27",
        detail: String(e)
      }, 409);
    }
  }
  if (path === "/api/supplier-inventory" && method === "GET") {
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const search = text(url.searchParams.get("search"), 100);
    const conditions = [];
    const values = [];
    if (supplierId) {
      conditions.push("si.supplier_id=?");
      values.push(supplierId);
    }
    if (search) {
      conditions.push("(p.sku LIKE ? OR p.name LIKE ? OR s.name LIKE ?)");
      values.push("%" + search + "%", "%" + search + "%", "%" + search + "%");
    }
    const rows = await env.DB.prepare(`
      SELECT si.supplier_id, si.product_id, si.qty, si.unit_cost, si.amount, si.updated_at,
             p.sku, p.name product_name, p.item_type, p.unit,
             s.code supplier_code, s.name supplier_name
      FROM supplier_inventory si
      JOIN products p ON p.id=si.product_id
      JOIN suppliers s ON s.id=si.supplier_id
      ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
      ORDER BY s.name, p.sku
    `).bind(...values).all();
    return json((rows.results || []).filter((r) => Number(r.qty) > PRODUCTION_EPS));
  }
  if (path === "/api/supplier-material-movements" && method === "GET") {
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const productId = text(url.searchParams.get("productId"), 100);
    const conditions = [];
    const values = [];
    if (supplierId) {
      conditions.push("m.supplier_id=?");
      values.push(supplierId);
    }
    if (productId) {
      conditions.push("m.product_id=?");
      values.push(productId);
    }
    const rows = await env.DB.prepare(`
      SELECT m.*, p.sku, p.name product_name, s.name supplier_name, u.display_name operator
      FROM supplier_material_movements m
      JOIN products p ON p.id=m.product_id
      JOIN suppliers s ON s.id=m.supplier_id
      JOIN users u ON u.id=m.created_by
      ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
      ORDER BY m.created_at DESC, m.rowid DESC LIMIT 300
    `).bind(...values).all();
    return json(rows.results || []);
  }
  if (path === "/api/production/preview" && method === "GET") {
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const productId = text(url.searchParams.get("productId"), 100);
    const quantity = num(url.searchParams.get("quantity"));
    const supplier = await env.DB.prepare(
      "SELECT id,name FROM suppliers WHERE id=? AND active=1"
    ).bind(supplierId).first();
    if (!supplier) return json({ error: "\u8BF7\u9009\u62E9\u6709\u6548\u7684\u751F\u4EA7\u4F9B\u5E94\u5546" }, 400);
    const product = await getProduct(env, productId);
    if (!product || product.active !== 1)
      return json({ error: "\u6210\u54C1\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 400);
    if (!FINISHED_TYPES.includes(product.item_type))
      return json({ error: "\u751F\u4EA7\u8BA2\u5355\u53EA\u80FD\u4EA7\u51FA\u6210\u54C1\uFF0C\u8BF7\u9009\u62E9\u6210\u54C1\u7C7B\u578B\u7684\u4EA7\u54C1" }, 400);
    const plan = await computeProductionPlan(env, supplierId, productId, quantity);
    if (plan.error) return json({ error: plan.error }, 400);
    return json({
      supplier: { id: supplier.id, name: supplier.name },
      product: { id: product.id, sku: product.sku, name: product.name, unit: product.unit },
      quantity,
      ...plan,
      unitCost: quantity > 0 ? plan.materialCost / quantity : 0
    });
  }
  if (path === "/api/production" && method === "POST") {
    if (!allowed(user, ["admin", "production"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u751F\u4EA7\u89D2\u8272\u53EF\u4EE5\u6267\u884C\u751F\u4EA7" }, 403);
    const b = await req.json();
    const supplierId = text(b.supplierId, 100);
    const productId = text(b.productId, 100);
    const warehouseId = text(b.warehouseId, 100);
    const quantity = num(b.quantity);
    const productionDate = text(b.productionDate || (/* @__PURE__ */ new Date()).toISOString().slice(0, 10), 10);
    const notes = text(b.notes, 1e3);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(productionDate))
      return json({ error: "\u751F\u4EA7\u65E5\u671F\u683C\u5F0F\u5E94\u4E3A YYYY-MM-DD" }, 400);
    const supplier = await env.DB.prepare(
      "SELECT id,name FROM suppliers WHERE id=? AND active=1"
    ).bind(supplierId).first();
    if (!supplier) return json({ error: "\u751F\u4EA7\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 400);
    const product = await getProduct(env, productId);
    if (!product || product.active !== 1 || !FINISHED_TYPES.includes(product.item_type))
      return json({ error: "\u751F\u4EA7\u8BA2\u5355\u53EA\u80FD\u4EA7\u51FA\u6210\u54C1\uFF0C\u8BF7\u9009\u62E9\u6210\u54C1\u7C7B\u578B\u7684\u4EA7\u54C1" }, 400);
    const warehouse = await env.DB.prepare(
      "SELECT id,name FROM warehouses WHERE id=? AND active=1"
    ).bind(warehouseId).first();
    if (!warehouse) return json({ error: "\u6210\u54C1\u5165\u5E93\u4ED3\u5E93\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 400);
    const plan = await computeProductionPlan(env, supplierId, productId, quantity);
    if (plan.error) return json({ error: plan.error }, 400);
    if (!plan.canProduce) {
      return json({
        error: "\u4F9B\u5E94\u5546\u539F\u6599\u4E0D\u8DB3\uFF0C\u65E0\u6CD5\u751F\u4EA7",
        shortages: plan.shortages.map((l) => ({
          sku: l.sku,
          name: l.name,
          required: l.requiredQty,
          available: l.availableQty,
          shortage: l.shortage,
          unit: l.unit
        }))
      }, 409);
    }
    const orderNo = "PRD-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    const orderId = id();
    const unitCost = quantity > 0 ? plan.materialCost / quantity : 0;
    await env.DB.prepare(`
      INSERT INTO production_orders(
        id,order_no,supplier_id,product_id,quantity,warehouse_id,production_date,
        status,material_cost,unit_cost,total_cost,notes,created_by
      ) VALUES(?,?,?,?,?,?,?,'IN_PROGRESS',?,?,?,?,?)
    `).bind(
      orderId,
      orderNo,
      supplierId,
      productId,
      quantity,
      warehouseId,
      productionDate,
      plan.materialCost,
      unitCost,
      plan.materialCost,
      notes,
      user.id
    ).run();
    return json({
      ok: true,
      id: orderId,
      orderNo,
      status: "IN_PROGRESS",
      supplierName: supplier.name,
      productSku: product.sku,
      productName: product.name,
      quantity,
      warehouseName: warehouse.name,
      plannedMaterialCost: plan.materialCost,
      plannedUnitCost: unitCost,
      plannedItems: plan.lines.length
    }, 201);
  }
  const productionCompleteMatch = path.match(/^\/api\/production\/([^/]+)\/complete$/);
  if (productionCompleteMatch && method === "POST") {
    if (!allowed(user, ["admin", "production"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u751F\u4EA7\u89D2\u8272\u53EF\u4EE5\u5B8C\u5DE5\u751F\u4EA7\u8BA2\u5355" }, 403);
    const orderId = decodeURIComponent(productionCompleteMatch[1]);
    const order = await env.DB.prepare(`
      SELECT o.*, p.sku product_sku, s.name supplier_name
      FROM production_orders o
      JOIN products p ON p.id=o.product_id
      JOIN suppliers s ON s.id=o.supplier_id
      WHERE o.id=?
    `).bind(orderId).first();
    if (!order) return json({ error: "\u751F\u4EA7\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    if (order.status !== "IN_PROGRESS")
      return json({ error: "\u53EA\u6709\u300C\u751F\u4EA7\u4E2D\u300D\u7684\u8BA2\u5355\u53EF\u4EE5\u5B8C\u5DE5\uFF0C\u8BE5\u8BA2\u5355\u5F53\u524D\u72B6\u6001\u4E0D\u5141\u8BB8\u5B8C\u5DE5" }, 409);
    const plan = await computeProductionPlan(env, order.supplier_id, order.product_id, Number(order.quantity));
    if (plan.error) return json({ error: plan.error }, 400);
    if (!plan.canProduce) {
      return json({
        error: "\u4F9B\u5E94\u5546\u539F\u6599\u4E0D\u8DB3\uFF0C\u65E0\u6CD5\u5B8C\u5DE5\uFF0C\u8BF7\u5148\u5728\u300C\u91C7\u8D2D\u8BA2\u5355\u300D\u628A\u76F8\u5E94\u539F\u6599\u8F6C\u5165\u672C\u4F9B\u5E94\u5546\u5E93\u5B58",
        shortages: plan.shortages.map((l) => ({
          sku: l.sku,
          name: l.name,
          required: l.requiredQty,
          available: l.availableQty,
          shortage: l.shortage,
          unit: l.unit
        }))
      }, 409);
    }
    const orderNo = order.order_no;
    const quantity = Number(order.quantity);
    const unitCost = quantity > 0 ? plan.materialCost / quantity : 0;
    const completedAt = (/* @__PURE__ */ new Date()).toISOString().replace("T", " ").slice(0, 19);
    const statements = [];
    for (const line of plan.lines) {
      statements.push(
        env.DB.prepare(`
          UPDATE supplier_inventory
          SET qty=qty-?, amount=(qty-?)*unit_cost, updated_at=datetime('now')
          WHERE supplier_id=? AND product_id=? AND qty>=?
        `).bind(line.requiredQty, line.requiredQty, order.supplier_id, line.productId, line.requiredQty)
      );
      statements.push(
        env.DB.prepare(`
          INSERT INTO supplier_material_movements(
            id,doc_no,supplier_id,product_id,type,qty,unit_cost,amount,
            reference_no,note,created_by
          ) VALUES(?,?,?,?,'OUT',?,?,?,?,?,?)
        `).bind(
          id(),
          orderNo + "-" + crypto.randomUUID().slice(0, 8).toUpperCase(),
          order.supplier_id,
          line.productId,
          line.requiredQty,
          line.unitCost,
          line.amount,
          orderNo,
          `\u751F\u4EA7\u8017\u7528 ${order.product_sku} \xD7${quantity}\uFF1B${order.notes || ""}`,
          user.id
        )
      );
    }
    statements.push(
      env.DB.prepare(`
        UPDATE production_orders
        SET status='COMPLETED', material_cost=?, unit_cost=?, total_cost=?, completed_at=?
        WHERE id=? AND status='IN_PROGRESS'
      `).bind(plan.materialCost, unitCost, plan.materialCost, completedAt, orderId)
    );
    plan.lines.forEach((line, index) => {
      statements.push(
        env.DB.prepare(`
          INSERT INTO production_order_items(
            id,production_order_id,product_id,quantity,unit_cost,amount,sequence
          ) VALUES(?,?,?,?,?,?,?)
        `).bind(
          id(),
          orderId,
          line.productId,
          line.requiredQty,
          line.unitCost,
          line.amount,
          index + 1
        )
      );
    });
    const moveNo = "STK-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    statements.push(
      env.DB.prepare(`
        INSERT INTO stock_movements(
          id,doc_no,type,product_id,warehouse_id,qty,
          reference_no,note,created_by
        ) VALUES(?,?,'IN',?,?,?,?,?,?)
      `).bind(
        id(),
        moveNo,
        order.product_id,
        order.warehouse_id,
        quantity,
        orderNo,
        `\u751F\u4EA7\u5165\u5E93 ${orderNo}\uFF1B\u4F9B\u5E94\u5546 ${order.supplier_name}\uFF1B${order.notes || ""}`,
        user.id
      )
    );
    try {
      const results = await env.DB.batch(statements);
      const updOk = results.slice(0, plan.lines.length).every((r) => (r?.meta?.changes ?? 1) >= 1);
      const statusChanged = Number(results[plan.lines.length]?.meta?.changes ?? 0) >= 1;
      if (!updOk || !statusChanged)
        return json({ error: "\u5E93\u5B58\u6216\u8BA2\u5355\u72B6\u6001\u5DF2\u88AB\u5176\u4ED6\u64CD\u4F5C\u53D8\u66F4\uFF0C\u5B8C\u5DE5\u672A\u6267\u884C\uFF0C\u8BF7\u91CD\u8BD5" }, 409);
      return json({
        ok: true,
        id: orderId,
        orderNo,
        status: "COMPLETED",
        supplierName: order.supplier_name,
        quantity,
        materialCost: plan.materialCost,
        unitCost,
        totalCost: plan.materialCost,
        itemsConsumed: plan.lines.length
      }, 200);
    } catch (e) {
      const msg = String(e);
      if (msg.includes("INSUFFICIENT_SUPPLIER_STOCK") || msg.includes("INSUFFICIENT_STOCK"))
        return json({ error: "\u4F9B\u5E94\u5546\u539F\u6599\u4E0D\u8DB3\uFF0C\u5B8C\u5DE5\u672A\u5B8C\u6210\uFF0C\u8BF7\u91CD\u65B0\u68C0\u67E5\u5E93\u5B58" }, 409);
      return json({ error: "\u751F\u4EA7\u5B8C\u5DE5\u5931\u8D25\uFF0C\u672A\u4EA7\u751F\u4EFB\u4F55\u5E93\u5B58\u53D8\u52A8" }, 409);
    }
  }
  if (path === "/api/production" && method === "GET") {
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const productId = text(url.searchParams.get("productId"), 100);
    const conditions = [];
    const values = [];
    if (supplierId) {
      conditions.push("o.supplier_id=?");
      values.push(supplierId);
    }
    if (productId) {
      conditions.push("o.product_id=?");
      values.push(productId);
    }
    const rows = await env.DB.prepare(`
      SELECT o.*, s.name supplier_name, s.code supplier_code,
             p.sku product_sku, p.name product_name, p.unit product_unit,
             w.name warehouse_name, w.code warehouse_code,
             u.display_name operator,
             (SELECT COUNT(*) FROM production_order_items i WHERE i.production_order_id=o.id) item_count
      FROM production_orders o
      JOIN suppliers s ON s.id=o.supplier_id
      JOIN products p ON p.id=o.product_id
      JOIN warehouses w ON w.id=o.warehouse_id
      JOIN users u ON u.id=o.created_by
      ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
      ORDER BY o.production_date DESC, o.created_at DESC LIMIT 500
    `).bind(...values).all();
    return json(rows.results || []);
  }
  const productionMatch = path.match(/^\/api\/production\/([^/]+)$/);
  if (productionMatch && method === "GET") {
    const orderId = decodeURIComponent(productionMatch[1]);
    const order = await env.DB.prepare(`
      SELECT o.*, s.name supplier_name, s.code supplier_code,
             p.sku product_sku, p.name product_name, p.unit product_unit,
             w.name warehouse_name, w.code warehouse_code,
             u.display_name operator
      FROM production_orders o
      JOIN suppliers s ON s.id=o.supplier_id
      JOIN products p ON p.id=o.product_id
      JOIN warehouses w ON w.id=o.warehouse_id
      JOIN users u ON u.id=o.created_by
      WHERE o.id=?
    `).bind(orderId).first();
    if (!order) return json({ error: "\u751F\u4EA7\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    const items = (await env.DB.prepare(`
      SELECT i.*, p.sku, p.name, p.unit
      FROM production_order_items i JOIN products p ON p.id=i.product_id
      WHERE i.production_order_id=? ORDER BY i.sequence
    `).bind(orderId).all()).results;
    return json({ ...order, items });
  }
  if (productionMatch && method === "DELETE") {
    if (!allowed(user, ["admin", "production"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u751F\u4EA7\u89D2\u8272\u53EF\u4EE5\u64A4\u9500\u751F\u4EA7\u8BA2\u5355" }, 403);
    const orderId = decodeURIComponent(productionMatch[1]);
    const order = await env.DB.prepare(
      "SELECT id,order_no,status,supplier_id,product_id,quantity,warehouse_id FROM production_orders WHERE id=?"
    ).bind(orderId).first();
    if (!order) return json({ error: "\u751F\u4EA7\u8BA2\u5355\u4E0D\u5B58\u5728" }, 404);
    if (order.status === "IN_PROGRESS") {
      await env.DB.batch([
        env.DB.prepare("DELETE FROM production_order_items WHERE production_order_id=?").bind(orderId),
        env.DB.prepare("DELETE FROM production_orders WHERE id=?").bind(orderId)
      ]);
      return json({ ok: true, orderNo: order.order_no, status: "IN_PROGRESS" });
    }
    const inv = await env.DB.prepare(
      "SELECT qty FROM inventory WHERE product_id=? AND warehouse_id=?"
    ).bind(order.product_id, order.warehouse_id).first();
    if (Number(inv?.qty || 0) < Number(order.quantity))
      return json({ error: "\u8BE5\u6210\u54C1\u5DF2\u88AB\u51FA\u5E93/\u53D1\u8D27\uFF0C\u4ED3\u5E93\u5E93\u5B58\u4E0D\u8DB3\uFF0C\u65E0\u6CD5\u64A4\u9500\u6B64\u751F\u4EA7\u8BA2\u5355" }, 400);
    const items = (await env.DB.prepare(
      "SELECT * FROM production_order_items WHERE production_order_id=?"
    ).bind(orderId).all()).results || [];
    const statements = [];
    const revNo = "STK-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    statements.push(env.DB.prepare(`
      INSERT INTO stock_movements(id,doc_no,type,product_id,warehouse_id,qty,reference_no,note,created_by)
      VALUES(?,?,'OUT',?,?,?,?,?,?)
    `).bind(
      id(),
      revNo,
      order.product_id,
      order.warehouse_id,
      order.quantity,
      order.order_no,
      `\u64A4\u9500\u751F\u4EA7\u8BA2\u5355 ${order.order_no}`,
      user.id
    ));
    for (const item of items) {
      statements.push(env.DB.prepare(`
        UPDATE supplier_inventory
        SET qty=qty+?, amount=(qty+?)*unit_cost, updated_at=datetime('now')
        WHERE supplier_id=? AND product_id=?
      `).bind(item.quantity, item.quantity, order.supplier_id, item.product_id));
      statements.push(env.DB.prepare(`
        INSERT INTO supplier_material_movements(
          id,doc_no,supplier_id,product_id,type,qty,unit_cost,amount,
          reference_no,note,created_by
        ) VALUES(?,?,?,?,'IN',?,?,?,?,?,?)
      `).bind(
        id(),
        "RET-" + crypto.randomUUID().slice(0, 10).toUpperCase(),
        order.supplier_id,
        item.product_id,
        item.quantity,
        item.unit_cost,
        item.amount,
        order.order_no,
        `\u64A4\u9500\u751F\u4EA7\u8BA2\u5355 ${order.order_no} \u9000\u56DE\u539F\u6599`,
        user.id
      ));
    }
    statements.push(env.DB.prepare("DELETE FROM production_order_items WHERE production_order_id=?").bind(orderId));
    statements.push(env.DB.prepare("DELETE FROM production_orders WHERE id=?").bind(orderId));
    try {
      await env.DB.batch(statements);
      return json({ ok: true, orderNo: order.order_no });
    } catch (e) {
      return json({ error: "\u64A4\u9500\u751F\u4EA7\u8BA2\u5355\u5931\u8D25\uFF0C\u672A\u4EA7\u751F\u4EFB\u4F55\u5E93\u5B58\u53D8\u52A8" }, 409);
    }
  }
  if (path === "/api/supplier-invoices" && method === "GET") {
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const orderId = text(url.searchParams.get("purchaseOrderId"), 100);
    const status = text(url.searchParams.get("status"), 20);
    const conditions = [];
    const values = [];
    if (supplierId) {
      conditions.push("i.supplier_id=?");
      values.push(supplierId);
    }
    if (orderId) {
      conditions.push("i.purchase_order_id=?");
      values.push(orderId);
    }
    if (["PENDING", "RECEIVED", "VERIFIED", "VOID"].includes(status)) {
      conditions.push("i.status=?");
      values.push(status);
    }
    const rows = await env.DB.prepare(`
      SELECT i.*,s.code supplier_code,s.name supplier_name,
             p.order_no
      FROM supplier_invoices i
      JOIN suppliers s ON s.id=i.supplier_id
      LEFT JOIN purchase_orders p ON p.id=i.purchase_order_id
      ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
      ORDER BY i.invoice_date DESC,i.created_at DESC
      LIMIT 500
    `).bind(...values).all();
    return json(rows.results);
  }
  if (path === "/api/supplier-invoices" && method === "POST") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u767B\u8BB0\u53D1\u7968" }, 403);
    const b = await req.json();
    const supplierId = text(b.supplierId, 100);
    const orderId = text(b.purchaseOrderId, 100);
    const invoiceNo = text(b.invoiceNo, 100);
    const invoiceDate = text(b.invoiceDate, 10);
    const invoiceType = text(b.invoiceType || "VAT_SPECIAL", 30);
    const amount = num(b.amount);
    const taxAmount = num(b.taxAmount ?? 0);
    const notes = text(b.notes, 1e3);
    if (!supplierId || !invoiceNo || !/^\d{4}-\d{2}-\d{2}$/.test(invoiceDate))
      return json({ error: "\u4F9B\u5E94\u5546\u3001\u53D1\u7968\u53F7\u7801\u548C\u6B63\u786E\u7684\u5F00\u7968\u65E5\u671F\u4E3A\u5FC5\u586B\u9879" }, 400);
    if (!Number.isFinite(amount) || amount <= 0 || !Number.isFinite(taxAmount) || taxAmount < 0 || taxAmount > amount)
      return json({ error: "\u53D1\u7968\u91D1\u989D\u5FC5\u987B\u5927\u4E8E0\uFF0C\u7A0E\u989D\u4E0D\u80FD\u8D85\u8FC7\u53D1\u7968\u91D1\u989D" }, 400);
    const supplier = await env.DB.prepare(
      "SELECT id FROM suppliers WHERE id=? AND active=1"
    ).bind(supplierId).first();
    if (!supplier) return json({ error: "\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 404);
    if (orderId) {
      const order = await env.DB.prepare(
        "SELECT id,total_amount FROM purchase_orders WHERE id=? AND supplier_id=? AND status<>'CANCELLED'"
      ).bind(orderId, supplierId).first();
      if (!order) return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728\u3001\u5DF2\u53D6\u6D88\u6216\u4E0D\u5C5E\u4E8E\u8BE5\u4F9B\u5E94\u5546" }, 400);
    }
    const invoiceId = id();
    try {
      const result = await env.DB.prepare(`
        INSERT INTO supplier_invoices(
          id,invoice_no,supplier_id,purchase_order_id,
          invoice_date,invoice_type,amount,tax_amount,
          status,notes,created_by
        )
        SELECT ?,?,?,?,?,?,?,?,'RECEIVED',?,?
        WHERE ? IS NULL OR
          COALESCE((
            SELECT SUM(amount) FROM supplier_invoices
            WHERE purchase_order_id=? AND status<>'VOID'
          ),0)+? <= (
            SELECT total_amount FROM purchase_orders WHERE id=?
          )
      `).bind(
        invoiceId,
        invoiceNo,
        supplierId,
        orderId || null,
        invoiceDate,
        invoiceType,
        amount,
        taxAmount,
        notes,
        user.id,
        orderId || null,
        orderId || null,
        amount,
        orderId || null
      ).run();
      if (!result.meta.changes)
        return json({ error: "\u53D1\u7968\u91D1\u989D\u8D85\u8FC7\u91C7\u8D2D\u8BA2\u5355\u5269\u4F59\u53EF\u767B\u8BB0\u91D1\u989D" }, 409);
      return json({ ok: true, id: invoiceId, status: "RECEIVED" }, 201);
    } catch (e) {
      const message = String(e);
      return json({
        error: message.includes("UNIQUE") ? "\u8BE5\u4F9B\u5E94\u5546\u5DF2\u7ECF\u767B\u8BB0\u8FC7\u6B64\u53D1\u7968\u53F7\u7801" : "\u53D1\u7968\u767B\u8BB0\u5931\u8D25",
        detail: message
      }, 409);
    }
  }
  const invoiceAction = path.match(
    /^\/api\/supplier-invoices\/([^/]+)\/(verify|void)$/
  );
  if (invoiceAction && method === "POST") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u65E0\u6743\u64CD\u4F5C\u53D1\u7968" }, 403);
    const invoiceId = decodeURIComponent(invoiceAction[1]);
    const action = invoiceAction[2];
    if (action === "verify") {
      const result2 = await env.DB.prepare(`
        UPDATE supplier_invoices SET status='VERIFIED'
        WHERE id=? AND status='RECEIVED'
      `).bind(invoiceId).run();
      if (!result2.meta.changes)
        return json({ error: "\u53D1\u7968\u4E0D\u5B58\u5728\u6216\u5F53\u524D\u72B6\u6001\u4E0D\u5141\u8BB8\u6838\u9A8C" }, 409);
      return json({ ok: true, status: "VERIFIED" });
    }
    if (user.role !== "admin")
      return json({ error: "\u53EA\u6709\u7BA1\u7406\u5458\u53EF\u4EE5\u4F5C\u5E9F\u53D1\u7968" }, 403);
    const result = await env.DB.prepare(`
      UPDATE supplier_invoices SET status='VOID'
      WHERE id=? AND status IN ('PENDING','RECEIVED')
    `).bind(invoiceId).run();
    if (!result.meta.changes)
      return json({ error: "\u53D1\u7968\u4E0D\u5B58\u5728\u3001\u5DF2\u7ECF\u6838\u9A8C\u6216\u4E0D\u80FD\u4F5C\u5E9F" }, 409);
    return json({ ok: true, status: "VOID" });
  }
  if (path === "/api/supplier-payments" && method === "GET") {
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const orderId = text(url.searchParams.get("purchaseOrderId"), 100);
    const conditions = [];
    const values = [];
    if (supplierId) {
      conditions.push("p.supplier_id=?");
      values.push(supplierId);
    }
    if (orderId) {
      conditions.push("p.purchase_order_id=?");
      values.push(orderId);
    }
    const rows = await env.DB.prepare(`
      SELECT p.*,s.code supplier_code,s.name supplier_name,o.order_no
      FROM supplier_payments p
      JOIN suppliers s ON s.id=p.supplier_id
      LEFT JOIN purchase_orders o ON o.id=p.purchase_order_id
      ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
      ORDER BY p.payment_date DESC,p.created_at DESC
      LIMIT 500
    `).bind(...values).all();
    return json(rows.results);
  }
  if (path === "/api/supplier-payments" && method === "POST") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u4EC5\u7BA1\u7406\u5458\u6216\u91C7\u8D2D\u4EBA\u5458\u53EF\u4EE5\u767B\u8BB0\u4ED8\u6B3E" }, 403);
    const b = await req.json();
    const supplierId = text(b.supplierId, 100);
    const orderId = text(b.purchaseOrderId, 100);
    const paymentDate = text(b.paymentDate, 10);
    const amount = num(b.amount);
    const paymentMethod = text(b.paymentMethod || "BANK_TRANSFER", 30);
    const referenceNo = text(b.referenceNo, 120);
    const notes = text(b.notes, 1e3);
    if (!supplierId || !/^\d{4}-\d{2}-\d{2}$/.test(paymentDate))
      return json({ error: "\u4F9B\u5E94\u5546\u548C\u6B63\u786E\u7684\u4ED8\u6B3E\u65E5\u671F\u4E3A\u5FC5\u586B\u9879" }, 400);
    if (!Number.isFinite(amount) || amount <= 0)
      return json({ error: "\u4ED8\u6B3E\u91D1\u989D\u5FC5\u987B\u5927\u4E8E0" }, 400);
    const supplier = await env.DB.prepare(
      "SELECT id FROM suppliers WHERE id=? AND active=1"
    ).bind(supplierId).first();
    if (!supplier) return json({ error: "\u4F9B\u5E94\u5546\u4E0D\u5B58\u5728\u6216\u5DF2\u505C\u7528" }, 404);
    if (orderId) {
      const order = await env.DB.prepare(
        "SELECT id FROM purchase_orders WHERE id=? AND supplier_id=? AND status NOT IN ('DRAFT','CANCELLED')"
      ).bind(orderId, supplierId).first();
      if (!order) return json({ error: "\u91C7\u8D2D\u8BA2\u5355\u4E0D\u5B58\u5728\u3001\u5C1A\u672A\u63D0\u4EA4\u6216\u4E0D\u5C5E\u4E8E\u8BE5\u4F9B\u5E94\u5546" }, 400);
    }
    const paymentId = id();
    const paymentNo = "PAY-" + (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "") + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    try {
      const result = await env.DB.prepare(`
        INSERT INTO supplier_payments(
          id,payment_no,supplier_id,purchase_order_id,
          payment_date,amount,payment_method,reference_no,
          notes,created_by
        )
        SELECT ?,?,?,?,?,?,?,?,?,?
        WHERE ? IS NULL OR
          COALESCE((
            SELECT SUM(amount) FROM supplier_payments
            WHERE purchase_order_id=?
          ),0)+? <= (
            SELECT total_amount FROM purchase_orders WHERE id=?
          )
      `).bind(
        paymentId,
        paymentNo,
        supplierId,
        orderId || null,
        paymentDate,
        amount,
        paymentMethod,
        referenceNo,
        notes,
        user.id,
        orderId || null,
        orderId || null,
        amount,
        orderId || null
      ).run();
      if (!result.meta.changes)
        return json({ error: "\u4ED8\u6B3E\u91D1\u989D\u8D85\u8FC7\u91C7\u8D2D\u8BA2\u5355\u5269\u4F59\u53EF\u4ED8\u91D1\u989D" }, 409);
      return json({ ok: true, id: paymentId, paymentNo }, 201);
    } catch (e) {
      return json({ error: "\u4ED8\u6B3E\u767B\u8BB0\u5931\u8D25", detail: String(e) }, 409);
    }
  }
  if (path === "/api/payables" && method === "GET") {
    if (!allowed(user, ["admin", "buyer"]))
      return json({ error: "\u65E0\u6743\u67E5\u770B\u5E94\u4ED8\u8D26\u6B3E" }, 403);
    const supplierId = text(url.searchParams.get("supplierId"), 100);
    const conditions = ["o.status NOT IN ('DRAFT','CANCELLED')"];
    const values = [];
    if (supplierId) {
      conditions.push("o.supplier_id=?");
      values.push(supplierId);
    }
    const rows = await env.DB.prepare(`
      SELECT
        o.id purchase_order_id,
        o.order_no,
        o.order_date,
        o.currency,
        o.status order_status,
        o.total_amount,
        s.id supplier_id,
        s.code supplier_code,
        s.name supplier_name,
        COALESCE(i.invoice_amount,0) invoice_amount,
        COALESCE(i.verified_amount,0) verified_invoice_amount,
        COALESCE(p.paid_amount,0) paid_amount,
        MAX(0,o.total_amount-COALESCE(p.paid_amount,0)) unpaid_amount
      FROM purchase_orders o
      JOIN suppliers s ON s.id=o.supplier_id
      LEFT JOIN (
        SELECT purchase_order_id,
          SUM(CASE WHEN status<>'VOID' THEN amount ELSE 0 END) invoice_amount,
          SUM(CASE WHEN status='VERIFIED' THEN amount ELSE 0 END) verified_amount
        FROM supplier_invoices
        GROUP BY purchase_order_id
      ) i ON i.purchase_order_id=o.id
      LEFT JOIN (
        SELECT purchase_order_id,SUM(amount) paid_amount
        FROM supplier_payments
        GROUP BY purchase_order_id
      ) p ON p.purchase_order_id=o.id
      WHERE ${conditions.join(" AND ")}
      ORDER BY o.order_date DESC
      LIMIT 500
    `).bind(...values).all();
    return json(rows.results);
  }
  return json({ error: "\u63A5\u53E3\u4E0D\u5B58\u5728" }, 404);
}
var stdin_default = {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await api(req, env);
      } catch (e) {
        console.error("API error:", e);
        return env.SMS_DEMO_ALLOWED === "1" ? json({ error: "\u670D\u52A1\u5668\u5185\u90E8\u9519\u8BEF", detail: String(e) }, 500) : json({ error: "\u670D\u52A1\u5668\u5185\u90E8\u9519\u8BEF" }, 500);
      }
    }
    const asset = await env.ASSETS.fetch(req);
    if ((asset.headers.get("content-type") || "").includes("text/html")) {
      const res = new Response(asset.body, asset);
      res.headers.set("Cache-Control", "no-cache, must-revalidate");
      return res;
    }
    return asset;
  }
};
export {
  stdin_default as default
};
