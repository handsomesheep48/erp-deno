// Deno Deploy 入口：让 src/index.ts（编译为 worker.js）原样运行。
// Deno Deploy 的 fetch(req) 没有 env 参数，因此这里自己构造 env 注入：
//   - DB    → Turso (libSQL) 适配层，模拟 Cloudflare D1 的 prepare/bind/all/first/run/batch
//   - ASSETS → 本地 public/ 静态文件服务（SPA 回退，与 Pages 行为一致）
import { createClient, type Client, type InStatement, type ResultSet } from "@libsql/client/web";
import worker from "./worker.js";

// ---------- 1. Turso / libSQL → D1 适配层 ----------
type Stmt = {
  sql: string;
  args: unknown[];
  bind(...values: unknown[]): Stmt;
  all(): Promise<{ results: Record<string, unknown>[] }>;
  first<T = Record<string, unknown>>(col?: string): Promise<T | null>;
  run(): Promise<{ meta: { changes: number }; success: boolean }>;
};

function makeD1(client: Client) {
  const prepare = (sql: string): Stmt => {
    const stmt: Stmt = {
      sql,
      args: [],
      bind(...values: unknown[]) { stmt.args = values; return stmt; },
      async all() {
        const rs: ResultSet = await client.execute({ sql, args: stmt.args as never[] });
        return { results: rs.rows as Record<string, unknown>[] };
      },
      async first<T>(col?: string) {
        const rs: ResultSet = await client.execute({ sql, args: stmt.args as never[] });
        const row = rs.rows[0] as Record<string, unknown> | undefined;
        if (!row) return null;
        return (col ? row[col] : row) as T;
      },
      async run() {
        const rs: ResultSet = await client.execute({ sql, args: stmt.args as never[] });
        return { meta: { changes: Number(rs.rowsAffected) }, success: true };
      },
    };
    return stmt;
  };

  return {
    prepare,
    async batch(statements: Stmt[]) {
      const batch: InStatement[] = statements.map((s) => ({
        sql: s.sql,
        args: s.args as never[],
      }));
      const results = await client.batch(batch, "write");
      return results.map((rs) => ({ meta: { changes: Number(rs.rowsAffected) }, success: true }));
    },
  };
}

// ---------- 2. ASSETS 适配层：从部署包内 public/ 提供静态文件 ----------
const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

const ASSETS = {
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    let rel = decodeURIComponent(url.pathname);
    if (rel === "/" || rel === "" || !rel) rel = "/index.html";
    const ext = "." + (rel.split(".").pop() || "").toLowerCase();
    const contentType = MIME[ext] || "application/octet-stream";
    try {
      const fileUrl = new URL("." + rel, new URL("./public/", import.meta.url));
      const data = await Deno.readFile(fileUrl);
      return new Response(data, { status: 200, headers: { "content-type": contentType } });
    } catch {
      // SPA 回退：未知路径一律返回首页（与 Cloudflare Pages 一致）
      const data = await Deno.readFile(new URL("./public/index.html", import.meta.url));
      return new Response(data, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
    }
  },
};

// ---------- 3. 构造 env（延迟初始化，冷启动时只建一次连接） ----------
let client: Client | null = null;
function getClient(): Client {
  if (!client) {
    const url = Deno.env.get("TURSO_DATABASE_URL");
    const authToken = Deno.env.get("TURSO_AUTH_TOKEN");
    if (!url) throw new Error("缺少 TURSO_DATABASE_URL 环境变量");
    client = createClient({ url, authToken: authToken || undefined });
  }
  return client;
}

function buildEnv() {
  const env: Record<string, unknown> = {
    DB: makeD1(getClient()),
    ASSETS,
    APP_NAME: Deno.env.get("APP_NAME") || "奇点跳跃 ERP",
  };
  // 透传短信/开关等环境变量（不回显密钥）
  for (const key of [
    "SMS_PROVIDER", "SMS_TENCENT_SECRET_ID", "SMS_TENCENT_SECRET_KEY",
    "SMS_TENCENT_SDK_APP_ID", "SMS_TENCENT_SIGN_NAME", "SMS_TENCENT_TEMPLATE_ID",
    "SMS_TENCENT_REGION", "SMS_TENCENT_PARAM_COUNT", "SMS_ALIYUN_ACCESS_KEY_ID",
    "SMS_ALIYUN_ACCESS_KEY_SECRET", "SMS_ALIYUN_SIGN_NAME", "SMS_ALIYUN_TEMPLATE_CODE",
    "SMS_WEBHOOK_URL", "SMS_WEBHOOK_TOKEN", "SMS_WEBHOOK_BODY_TEMPLATE",
    "SMS_WEBHOOK_HEADERS", "SMS_WEBHOOK_BASIC", "SMS_WEBHOOK_METHOD",
    "SMS_DEMO_ALLOWED", "ALLOW_SETUP",
  ]) {
    const v = Deno.env.get(key);
    if (v !== undefined) env[key] = v;
  }
  return env;
}

// ---------- 4. Deno Deploy 入口 ----------
export default {
  async fetch(req: Request): Promise<Response> {
    try {
      return await worker.fetch(req, buildEnv());
    } catch (e) {
      console.error("worker error:", e);
      return new Response(JSON.stringify({ error: "服务器内部错误" }), {
        status: 500,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }
  },
};
