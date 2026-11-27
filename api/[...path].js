// Vercel API 入口：让 worker.js（原 Cloudflare Workers 业务代码）原样运行。
// Vercel 的 Edge/Node Function 是标准 fetch(req) 签名，这里只需构造 env 注入：
//   - DB    → Turso (libSQL) 适配层，模拟 Cloudflare D1 的 prepare/bind/all/first/run/batch
//   - ASSETS → 静态资源由 Vercel 的 public/ + rewrites 直接提供，这里不会被调用
import worker from "../worker.js";
import { createClient } from "@libsql/client/web";

// ---------- 1. Turso / libSQL → D1 适配层 ----------
function makeD1(client) {
  const prepare = (sql) => {
    const stmt = {
      sql,
      args: [],
      bind(...values) { stmt.args = values; return stmt; },
      async all() {
        const rs = await client.execute({ sql, args: stmt.args });
        return { results: rs.rows };
      },
      async first(col) {
        const rs = await client.execute({ sql, args: stmt.args });
        const row = rs.rows[0];
        if (!row) return null;
        return col ? row[col] : row;
      },
      async run() {
        const rs = await client.execute({ sql, args: stmt.args });
        return { meta: { changes: Number(rs.rowsAffected) }, success: true };
      },
    };
    return stmt;
  };
  return {
    prepare,
    async batch(statements) {
      const batch = statements.map((s) => ({ sql: s.sql, args: s.args }));
      const results = await client.batch(batch, "write");
      return results.map((rs) => ({ meta: { changes: Number(rs.rowsAffected) }, success: true }));
    },
  };
}

// 静态资源由 Vercel CDN 直接提供（public/），此适配层仅作兜底
const ASSETS = {
  async fetch() {
    return new Response("Not found", { status: 404 });
  },
};

// ---------- 2. 环境变量 ----------
let client = null;
function getClient() {
  if (!client) {
    const url = process.env.TURSO_DATABASE_URL;
    const authToken = process.env.TURSO_AUTH_TOKEN;
    if (!url) throw new Error("缺少 TURSO_DATABASE_URL 环境变量");
    client = createClient({ url, authToken: authToken || undefined });
  }
  return client;
}

function buildEnv() {
  const env = {
    DB: makeD1(getClient()),
    ASSETS,
    APP_NAME: process.env.APP_NAME || "奇点跳跃 ERP",
  };
  for (const key of [
    "SMS_PROVIDER", "SMS_TENCENT_SECRET_ID", "SMS_TENCENT_SECRET_KEY",
    "SMS_TENCENT_SDK_APP_ID", "SMS_TENCENT_SIGN_NAME", "SMS_TENCENT_TEMPLATE_ID",
    "SMS_TENCENT_REGION", "SMS_TENCENT_PARAM_COUNT", "SMS_ALIYUN_ACCESS_KEY_ID",
    "SMS_ALIYUN_ACCESS_KEY_SECRET", "SMS_ALIYUN_SIGN_NAME", "SMS_ALIYUN_TEMPLATE_CODE",
    "SMS_WEBHOOK_URL", "SMS_WEBHOOK_TOKEN", "SMS_WEBHOOK_BODY_TEMPLATE",
    "SMS_WEBHOOK_HEADERS", "SMS_WEBHOOK_BASIC", "SMS_WEBHOOK_METHOD",
    "SMS_DEMO_ALLOWED", "ALLOW_SETUP",
  ]) {
    const v = process.env[key];
    if (v !== undefined) env[key] = v;
  }
  return env;
}

// ---------- 3. Vercel 入口 ----------
export default async function handler(req) {
  try {
    return await worker.fetch(req, buildEnv());
  } catch (e) {
    console.error("worker error:", e);
    return new Response(JSON.stringify({ error: "服务器内部错误" }), {
      status: 500,
      headers: { "content-type": "application/json; charset=utf-8" },
    });
  }
}
