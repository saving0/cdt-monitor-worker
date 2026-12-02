/**
 * CDT-Monitor Worker 主入口
 * 路由对应原版 index.php 的 ?action=xxx 接口
 */
import { Store } from './store';
import { passkeyRequest } from './passkeys';
import { preview } from './schedule';
import { Monitor } from './monitor';
import { Notifier } from './notify';
import { hashPassword, checkPassword, digest, randomToken, secretSettings } from './security';
import { widgetRequest, manageKeys } from './widget';

interface Env {
  DB: any;
  ASSETS?: any;
  CDT_ENCRYPTION_KEY?: string;
}

const COOKIE_NAME = 'cdt_admin';
const SESSION_TTL = 7 * 24 * 3600; // 7 天

function json(data: any, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function clientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || '0.0.0.0';
}

class Auth {
  constructor(private store: Store) {}
  async createSession(https: boolean): Promise<string> {
    const token = randomToken();
    await this.store.db.prepare('INSERT INTO admin_sessions(token_hash,expires_at) VALUES(?,unixepoch()+?)')
      .bind(await digest(token), SESSION_TTL).run();
    return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL}${https ? '; Secure' : ''}`;
  }
  async verify(token: string | null): Promise<boolean> {
    return !!token && /^[a-f0-9]{64}$/.test(token) && !!await this.store.db.prepare(
      'SELECT 1 FROM admin_sessions WHERE token_hash=? AND expires_at>unixepoch()').bind(await digest(token)).first();
  }
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const store = new Store(env.DB, env.CDT_ENCRYPTION_KEY);
    // 首次运行自动建表（幂等，isolate 级缓存）
    await store.ensureSchema();
    const monitor = new Monitor(store);
    const url = new URL(request.url);
    const action = url.searchParams.get('action') || '';

    if (url.pathname.startsWith('/api/v1/')) {
      return widgetRequest(request, store, monitor, ctx);
    }
    if (url.pathname === '/healthz') return json({ status: 'ok' });
    // 静态资源（无 action 参数的请求全部尝试 assets，未命中再 fallback）
    if (!action) {
      const assetRes = await serveAsset(env, request);
      if (assetRes) return assetRes;
    }

    // 仅保留 ?action= 路由（兼容原版前端模板）
    const auth = new Auth(store);
    if (!['check_init', 'check_login', 'get_status', 'get_config', 'get_history', 'get_logs', 'list_keys', 'list_passkeys'].includes(action)) {
      if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405);
      const origin = request.headers.get('Origin');
      if ((origin && origin !== url.origin) || request.headers.get('Sec-Fetch-Site') === 'cross-site') {
        return json({ error: 'Origin mismatch' }, 403);
      }
    }

    try {
      // ---- 公开接口 ----
      const issueCookie = () => auth.createSession(url.protocol === 'https:');
      if (['login_passkey_begin', 'login_passkey_complete'].includes(action)) {
        return passkeyRequest(request, store, action, clientIp(request), issueCookie);
      }
      if (action === 'check_init') {
        try {
          const settings = await store.getAllSettings();
          const initialized = store.isInitialized(settings);
          return json({ initialized });
        } catch (e: any) {
          return json({ error: '数据库连接失败: ' + (e?.message || e) + ' (请确认 D1 数据库已创建且 wrangler.toml 的 database_id 已正确填写)' }, 500);
        }
      }

      if (action === 'setup') {
        const settings = await store.getAllSettings();
        if (store.isInitialized(settings)) {
          return json({ success: false, message: 'System already initialized' }, 403);
        }
        const data: any = await request.json();
        try {
          await saveConfig(store, data, true);
          const token = await auth.createSession(url.protocol === 'https:');
          return json({ success: true }, 200, { 'Set-Cookie': token });
        } catch (e: any) {
          return json({ success: false, message: e?.message || 'Setup failed' });
        }
      }

      if (action === 'login') {
        const ip = clientIp(request);
        const attempts = await store.getRecentFailedAttempts(ip, 900);
        if (attempts >= 5) {
          await store.addLog('warning', `登录被锁定: IP ${ip} 尝试次数过多`);
          return json({ success: false, message: '错误次数过多，请 15 分钟后再试。' });
        }
        const { password } = (await request.json()) as any;
        const settings = await store.getAllSettings();
        const adminPass = settings['admin_password'] || '';
        const savedHash = settings['admin_password_hash'];
        const valid = typeof password === 'string' && (savedHash ? await checkPassword(password, savedHash) : !!adminPass && password === adminPass);
        if (valid) {
          if (!savedHash) {
            const migrated = await hashPassword(password);
            // Compare-and-set so a concurrent password change cannot be overwritten.
            await store.db.batch([
              store.db.prepare("INSERT OR IGNORE INTO settings(key,value) SELECT 'admin_password_hash',? FROM settings WHERE key='admin_password' AND value=?").bind(migrated, password),
              store.db.prepare("DELETE FROM settings WHERE key='admin_password' AND value=?").bind(password),
            ]);
          }
          await store.clearLoginAttempts(ip);
          await store.addLog('info', `管理员登录成功 [IP: ${ip}]`);
          const token = await auth.createSession(url.protocol === 'https:');
          return json({ success: true }, 200, { 'Set-Cookie': token });
        }
        await store.recordLoginAttempt(ip);
        await store.addLog('warning', `管理员登录失败 [IP: ${ip}]`);
        return json({ success: false, message: '密码错误' });
      }

      if (action === 'check_login') {
        const cookie = getCookie(request, COOKIE_NAME);
        return json({ logged_in: await auth.verify(cookie) });
      }

      if (action === 'get_status') {
        return json(await monitor.getStatusForFrontend(await auth.verify(getCookie(request, COOKIE_NAME))));
      }

      // ---- 需鉴权接口 ----
      const cookie = getCookie(request, COOKIE_NAME);
      if (!(await auth.verify(cookie))) {
        return json({ error: 'Unauthorized' }, 403);
      }

      switch (action) {
        case 'register_passkey_begin':
        case 'register_passkey_complete':
        case 'list_passkeys':
        case 'remove_passkey':
          return passkeyRequest(request, store, action, cookie!, issueCookie);
        case 'list_keys':
        case 'create_key':
        case 'revoke_key':
          return manageKeys(request, store, action);
        case 'preview_cron': {
          const { expression } = await request.json<{ expression: string }>();
          try { return json({ occurrences: preview(expression) }); }
          catch { return json({ error: 'Cron 表达式无效' }, 400); }
        }
        case 'control_instance': {
          const { id, action: act } = (await request.json()) as any;
          if (!id || !act) return json({ success: false, message: '参数缺失' });
          const r = await monitor.controlInstance(id, act);
          return json(r);
        }
        case 'get_config': {
          return json(await getConfigForFrontend(store));
        }
        case 'save_config': {
          const data = await request.json();
          try {
            await saveConfig(store, data);
            return json({ success: true });
          } catch (err: any) {
            return json({ success: false, message: err?.message || '保存失败' }, 400);
          }
        }
        case 'send_test_daily_report': {
          const { notification } = await request.json<any>();
          const saved = await store.getAllSettings();
          const current = { ...saved, ...notificationSettings(notification || {}, saved) };
          const enabled = (current.notify_email_enabled === '1' && current.notify_email)
            || (current.notify_tg_enabled === '1' && current.notify_tg_chat_id)
            || (current.notify_wh_enabled === '1' && current.notify_wh_url);
          if (!enabled) return json({ success: false, message: '请先配置并启用通知渠道' });
          const result = await monitor.dailyReport(new Notifier(current));
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'send_test_email': {
          const { email, smtp } = (await request.json()) as any;
          const settings = await store.getAllSettings();
          const notifier = new Notifier(settings);
          const result = await notifier.sendTestEmail(email || '', smtp);
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'send_test_telegram': {
          const { telegram } = (await request.json()) as any;
          const settings = await store.getAllSettings();
          const notifier = new Notifier(settings);
          const result = await notifier.sendTestTelegram(telegram || {});
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'send_test_webhook': {
          const { webhook } = (await request.json()) as any;
          const settings = await store.getAllSettings();
          const notifier = new Notifier(settings);
          const result = await notifier.sendTestWebhook(webhook || {});
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'refresh_account': {
          const { id } = (await request.json()) as any;
          const result = await monitor.refreshAccount(Number(id));
          if (result === false) return json({ success: false, message: 'Refresh failed' });
          if (typeof result === 'object') return json(result);
          return json({ success: true });
        }
        case 'get_logs': {
          const tab = url.searchParams.get('tab') || 'action';
          const types = tab === 'heartbeat' ? ['heartbeat'] : ['info', 'warning', 'error'];
          const logs = await store.getLogsByTypes(types, 20);
          return json({ data: logs });
        }
        case 'clear_logs': {
          const { tab } = (await request.json()) as any;
          const types = tab === 'heartbeat' ? ['heartbeat'] : ['info', 'warning', 'error'];
          await store.clearLogsByTypes(types);
          return json({ success: true });
        }
        case 'get_history': {
          const id = Number(url.searchParams.get('id') || 0);
          const data = await monitor.getAccountHistory(id);
          return json({ data });
        }
        case 'logout': {
          await store.db.prepare('DELETE FROM admin_sessions WHERE token_hash=?').bind(await digest(cookie!)).run();
          return json({ success: true }, 200, { 'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; Max-Age=0` });
        }
        default:
          return json({ error: 'Not Found', message: `Unknown action: ${action}` }, 404);
      }
    } catch (e: any) {
      const msg = e?.message || String(e);
      return json({ error: `Internal Serverless Error: ${msg}` }, 500);
    }
  },

  /** 每分钟触发 — 对应原版 cron monitor.php */
  async scheduled(_event: any, env: Env, ctx: any): Promise<void> {
    ctx.waitUntil(runMonitor(env));
  },
};

async function runMonitor(env: Env): Promise<void> {
  const store = new Store(env.DB, env.CDT_ENCRYPTION_KEY);
  await store.ensureSchema();
  const monitor = new Monitor(store);
  try {
    const output = await monitor.monitor();
    console.log('[monitor]', output.replace(/\n/g, ' | ').slice(0, 2000));
  } catch (e: any) {
    console.error('[monitor] error:', e?.message || e);
    try {
      await store.addLog('error', `监控任务异常: ${e?.message || e}`);
    } catch {}
  }
}

function getCookie(request: Request, name: string): string | null {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

/** 读取静态资源（通过 assets 绑定）。成功返回 Response，未命中返回 null */
async function serveAsset(env: Env, request: Request): Promise<Response | null> {
  if (env.ASSETS) {
    const res = await env.ASSETS.fetch(request);
    if (res.ok) return res;
    if (res.status !== 404) {
      return res;
    }
  }
  return null;
}

async function getConfigForFrontend(store: Store): Promise<any> {
  const settings = await store.getAllSettings();
  const accounts = await store.getAccounts();

  const config: any = {
    admin_password: '',
    traffic_threshold: parseInt(settings['traffic_threshold'] || '95', 10) || 95,
    enable_schedule_email: settings['enable_schedule_email'] === '1',
    shutdown_mode: settings['shutdown_mode'] || 'KeepCharging',
    threshold_action: settings['threshold_action'] || 'stop_and_notify',
    keep_alive: settings['keep_alive'] === '1',
    api_interval: parseInt(settings['api_interval'] || '600', 10) || 600,
    enable_daily_report: settings.enable_daily_report === '1',
    daily_report_time: settings.daily_report_time || '22:00',
    enable_billing: settings['enable_billing'] === '1',
    Notification: {
      email_enabled: settings['notify_email_enabled'] !== '0',
      email: settings['notify_email'] || '',
      host: settings['notify_host'] || '',
      port: parseInt(settings['notify_port'] || '465', 10),
      username: settings['notify_username'] || '',
      password: '',
      secure: settings['notify_secure'] || 'ssl',
      telegram: {
        enabled: settings['notify_tg_enabled'] === '1',
        token: '',
        chat_id: settings['notify_tg_chat_id'] || '',
        proxy_type: settings['notify_tg_proxy_type'] || 'none',
        proxy_url: settings['notify_tg_proxy_url'] || '',
        proxy_ip: settings['notify_tg_proxy_ip'] || '',
        proxy_port: settings['notify_tg_proxy_port'] || '',
        proxy_user: settings['notify_tg_proxy_user'] || '',
        proxy_pass: '',
      },
      webhook: {
        enabled: settings['notify_wh_enabled'] === '1',
        url: settings['notify_wh_url'] || '',
        method: settings['notify_wh_method'] || 'GET',
        request_type: settings['notify_wh_request_type'] || 'JSON',
        headers: '',
        body: settings['notify_wh_body'] || '',
      },
    },
    Accounts: [],
  };

  for (const row of accounts) {
    config.Accounts.push({
      AccessKeyId: row.access_key_id,
      AccessKeySecret: '',
      regionId: row.region_id,
      instanceId: row.instance_id,
      maxTraffic: row.max_traffic,
      schedule: {
        enabled: row.schedule_enabled == 1,
        startTime: row.start_time,
        stopTime: row.stop_time,
      },
      remark: row.remark || '',
      policy: row.policy,
      siteType: row.site_type || 'china',
    });
  }
  return config;
}

async function saveConfig(store: Store, data: any, setup = false): Promise<void> {
  if (!Array.isArray(data?.Accounts)) throw new Error('缺少账号列表');
  const settings: ReturnType<typeof store.db.prepare>[] = [];
  const put = (key: string, value: string | number) =>
    settings.push(store.db.prepare('INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)').bind(key, String(value)));
  if (setup) {
    if (!data.admin_password) throw new Error('请设置管理员密码');
    settings.push(store.db.prepare("INSERT INTO settings(key,value) VALUES('setup_complete','1')"));
  }
  const interval = Number(data.api_interval ?? 600);
  if (!Number.isInteger(interval) || interval < 30 || interval > 86400) throw new Error('调用间隔范围为 30–86400 秒');
  const threshold = Number(data.traffic_threshold ?? 95);
  if (!Number.isFinite(threshold) || threshold <= 0 || threshold > 100) throw new Error('流量阈值必须在 0 到 100 之间');
  if (data.admin_password) {
    put('admin_password_hash', await hashPassword(data.admin_password));
    settings.push(store.db.prepare("DELETE FROM settings WHERE key='admin_password'"), store.db.prepare('DELETE FROM admin_sessions'));
  }
  // 全局设置
  put('traffic_threshold', data.traffic_threshold ?? 95);
  put('enable_schedule_email', data.enable_schedule_email ? '1' : '0');
  put('shutdown_mode', data.shutdown_mode || 'KeepCharging');
  put('threshold_action', data.threshold_action || 'stop_and_notify');
  put('keep_alive', data.keep_alive ? '1' : '0');
  put('api_interval', data.api_interval ?? 600);
  const reportTime = data.daily_report_time ?? '22:00';
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(reportTime)) throw new Error('日报时间无效');
  put('enable_daily_report', data.enable_daily_report ? '1' : '0');
  put('daily_report_time', reportTime);
  put('enable_billing', data.enable_billing ? '1' : '0');

  const merged = notificationSettings(data.Notification || {}, await store.getAllSettings());
  for (const [key, value] of Object.entries(merged)) {
    put(key, secretSettings.has(key) ? await store.cipher.seal(value) : value);
  }
  // 账号同步
  await store.db.batch([...settings, ...await store.accountStatements(data.Accounts)]);
}

function notificationSettings(N: any, saved: Record<string, string>) {
  const merged: Record<string, string> = {};
  const write = (key: string, value: string | number) => { merged[key] = String(value); };
  write('notify_email_enabled', N.email_enabled ? '1' : '0');
  write('notify_email', N.email || '');
  write('notify_host', N.host || '');
  write('notify_port', N.port ?? 465);
  write('notify_username', N.username || '');
  write('notify_secure', N.secure || 'ssl');

  const tg = N.telegram || {};
  write('notify_tg_enabled', tg.enabled ? '1' : '0');
  write('notify_tg_chat_id', tg.chat_id || '');
  write('notify_tg_proxy_type', tg.proxy_type || 'none');
  write('notify_tg_proxy_url', tg.proxy_url || '');
  write('notify_tg_proxy_ip', tg.proxy_ip || '');
  write('notify_tg_proxy_port', tg.proxy_port || '');
  write('notify_tg_proxy_user', tg.proxy_user || '');

  const wh = N.webhook || {};
  write('notify_wh_enabled', wh.enabled ? '1' : '0');
  write('notify_wh_url', wh.url || '');
  write('notify_wh_method', wh.method || 'GET');
  write('notify_wh_request_type', wh.request_type || 'JSON');
  write('notify_wh_body', wh.body || '');

  const incoming: Record<string, string> = { notify_password: N.password, notify_tg_token: tg.token,
    notify_tg_proxy_pass: tg.proxy_pass, notify_wh_headers: wh.headers };
  for (const key of secretSettings) {
    const value = incoming[key] || saved[key];
    if (value) write(key, value);
  }
  return merged;
}
