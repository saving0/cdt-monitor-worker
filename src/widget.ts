import type { Store } from './store';
import type { Monitor } from './monitor';
import { digest, randomToken } from './security';

const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
const error = (status: number, message: string) => json({ error: { message } }, status);
const iso = (seconds: number) => seconds ? new Date(seconds * 1000).toISOString() : '';

export async function manageKeys(request: Request, store: Store, action: string) {
  if (action === 'list_keys') {
    const { results } = await store.db.prepare('SELECT id,name,can_control,created_at FROM widget_keys ORDER BY id DESC').all();
    return json({ keys: results });
  }
  const body = await request.json<{ name?: string; can_control?: boolean; id?: number }>();
  if (action === 'revoke_key') {
    await store.db.prepare('DELETE FROM widget_keys WHERE id=?').bind(Number(body.id)).run();
    return json({ success: true });
  }
  const name = body.name?.trim();
  if (!name || name.length > 100) return error(400, '请填写 1–100 字的名称');
  const token = 'cdt_' + randomToken();
  await store.db.prepare('INSERT INTO widget_keys(name,token_hash,can_control,created_at) VALUES(?,?,?,unixepoch())')
    .bind(name, await digest(token), body.can_control === true ? 1 : 0).run();
  return json({ token }, 201);
}

async function runJob(store: Store, monitor: Monitor, id: string, account: number, action: string) {
  let message = '';
  try {
    if (action === 'refresh') {
      const outcome = await monitor.refreshAccount(account);
      if (!outcome || (typeof outcome === 'object' && !outcome.success)) message = '实例刷新失败，请检查监控日志';
    } else {
      const outcome = await monitor.controlInstance(account, action);
      if (!outcome.success) message = outcome.message;
    }
  } catch (err) {
    message = err instanceof Error ? err.message : '任务失败';
  }
  await store.db.prepare('UPDATE widget_jobs SET status=?,error=? WHERE id=?')
    .bind(message ? 'failed' : 'completed', message, id).run();
}

export async function widgetRequest(request: Request, store: Store, monitor: Monitor, ctx: ExecutionContext) {
  const token = request.headers.get('Authorization')?.match(/^Bearer (cdt_[a-f0-9]{64})$/i)?.[1];
  const key = token && await store.db.prepare('SELECT can_control FROM widget_keys WHERE token_hash=?')
    .bind(await digest(token)).first<{ can_control: number }>();
  if (!key) return error(401, 'API Key 无效或已撤销');
  const path = new URL(request.url).pathname.slice('/api/v1'.length);
  if (request.method === 'GET' && ['/status', '/widget/summary'].includes(path)) {
    const { data, system_last_run } = await monitor.getStatusForFrontend(true);
    if (path === '/widget/summary') return json({
      updated_at: iso(system_last_run),
      accounts: data.map((a: any) => ({ id: a.id, name: a.remark || a.account, status: a.instanceStatus,
        used: a.flow_used, total: a.flow_total, percentage: a.percentageOfUse, updated_at: iso(a.updated_at) })),
    });
    return json({ system_last_run: iso(system_last_run), accounts: data.map((a: any) => ({
      id: a.id, account: a.account, remark: a.remark, region: a.region, region_name: a.regionName,
      flow_total: a.flow_total, flow_used: a.flow_used, percentage: a.percentageOfUse, threshold: a.threshold,
      over_threshold: a.rate95, instance_status: a.instanceStatus, public_ip: a.public_ip, public_ipv6: a.public_ipv6,
      last_updated: iso(a.updated_at), schedule_enabled: a.schedule_enabled, start_time: a.start_time, stop_time: a.stop_time,
      monthly_cost: a.cost?.monthly_cost, balance: a.cost?.balance == null ? null : Number(String(a.cost.balance).replace(/,/g, '')),
      currency: a.cost?.currency,
    })) });
  }
  const job = path.match(/^\/jobs\/([0-9a-f-]{36})$/);
  if (job && request.method === 'GET') {
    const row = await store.db.prepare('SELECT id,status,error FROM widget_jobs WHERE id=?').bind(job[1]).first();
    return row ? json(row) : error(404, '任务不存在');
  }
  const match = path.match(/^\/accounts\/(\d+)\/(history|refresh|actions\/(start|stop))$/);
  if (!match) return error(404, '接口不存在');
  const account = Number(match[1]);
  if (match[2] === 'history' ? request.method !== 'GET' : request.method !== 'POST') return error(405, '请求方法错误');
  if (match[2] !== 'history' && !key.can_control) return error(403, '需要 instance:control 权限');
  if (!await store.getAccountById(account)) return error(404, '实例不存在');
  if (match[2] === 'history') {
    const [hourly, daily] = await Promise.all([store.getHourlyStats(account), store.getDailyStats(account)]);
    const point = (row: { traffic: number; recorded_at: number }) => ({ traffic: row.traffic, at: iso(row.recorded_at) });
    return json({ hourly: hourly.map(point), daily: daily.map(point) });
  }
  const id = crypto.randomUUID();
  const action = match[3] || 'refresh';
  const inserted = await store.db.prepare("INSERT INTO widget_jobs(id,account_id,action,status,created_at) " +
    "SELECT ?,?,?,'running',unixepoch() WHERE NOT EXISTS(SELECT 1 FROM widget_jobs WHERE account_id=? AND status='running' AND created_at>unixepoch()-300)")
    .bind(id, account, action, account).run();
  if (!inserted.meta?.changes) return error(409, '该实例已有任务正在运行');
  ctx.waitUntil(runJob(store, monitor, id, account, action));
  return json({ id, status: 'running' }, 202);
}
