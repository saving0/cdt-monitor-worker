import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

test('Workers upgrade and widget flow on local D1', async t => {
  const out = mkdtempSync(join(tmpdir(), 'cdt-check-'));
  t.after(() => rmSync(out, { recursive: true, force: true }));
  execFileSync('node', ['node_modules/wrangler/bin/wrangler.js', 'deploy', '--dry-run', '--outdir', out]);
  const calls = [];
  let denyENI = false;
  let transientTraffic = true;
  const mf = new Miniflare(convertV4MiniflareOptions({
    name: 'cdt-test', modules: [{ type: 'ESModule', path: 'index.mjs', contents: readFileSync(join(out, 'index.js'), 'utf8') }], compatibilityDate: '2026-08-01',
    compatibilityFlags: ['nodejs_compat'], d1Databases: ['DB'],
    bindings: { CDT_ENCRYPTION_KEY: Buffer.alloc(32, 10).toString('base64') },
    outboundService: async request => {
      const p = new URLSearchParams(await request.text());
      const action = p.get('Action');
      calls.push(action);
      switch (action) {
        case 'ListCdtInternetTraffic':
          if (transientTraffic) { transientTraffic = false; return Response.json({Code:'InvalidTimeStamp.Expired'}, {status:400}); }
          return Response.json({ Code: 'OK', Data: { TrafficDetails: [{ BusinessRegionId: 'cn-hongkong', Traffic: 2147483648 }] } });
        case 'DescribeInstances': return Response.json({ Instances: { Instance: [{ InstanceId: 'i-test', Status: 'Running', PublicIpAddress: { IpAddress: ['192.0.2.1'] } }] } });
        case 'DescribeNetworkInterfaces': {
          if (denyENI) return Response.json({ Code: 'Forbidden' }, { status: 403 });
          return Response.json({ NetworkInterfaceSets: { NetworkInterfaceSet: [{ Type: 'Primary', Ipv6Sets: { Ipv6Set: [{ Ipv6Address: '2001:db8::2' }] } }] } });
        }
        case 'QueryAccountBalance': return Response.json({ Data: { AvailableAmount: '2.50', Currency: 'USD' } });
        case 'DescribeInstanceBill': return Response.json({ Data: { Items: { Item: [{ PretaxAmount: '1.25' }] } } });
        default: throw Error('Unexpected outbound request: ' + request.url + ' ' + action);
      }
    },
  }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  // Populate tables as they existed before the upgrade. Runtime creates the new tables.
  await db.prepare("CREATE TABLE accounts(id INTEGER PRIMARY KEY AUTOINCREMENT,access_key_id TEXT,access_key_secret TEXT,region_id TEXT,instance_id TEXT,max_traffic REAL,schedule_enabled INTEGER DEFAULT 0,start_time TEXT,stop_time TEXT,traffic_used REAL DEFAULT 0,instance_status TEXT DEFAULT 'Unknown',updated_at INTEGER DEFAULT 0,last_keep_alive_at INTEGER DEFAULT 0,remark TEXT DEFAULT '',site_type TEXT DEFAULT 'china')").run();
  await db.prepare("INSERT INTO accounts(id,access_key_id,access_key_secret,region_id,instance_id,max_traffic) VALUES(42,'test-ak','test-secret','cn-hongkong','i-test',200)").run();
  await db.prepare('CREATE TABLE traffic_daily(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id INTEGER,traffic REAL,recorded_at INTEGER)').run();
  await db.prepare('INSERT INTO traffic_daily(account_id,traffic,recorded_at) VALUES(42,1.5,1700000000)').run();
  await db.prepare('CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT)').run();
  await db.prepare("INSERT INTO settings VALUES ('admin_password','legacy-password')").run();
  const api = (action, payload, cookie) => mf.dispatchFetch('https://cdt.example/?action=' + action, {
    method: payload === undefined ? 'GET' : 'POST', body: payload === undefined ? undefined : JSON.stringify(payload),
    headers: cookie ? { Cookie: cookie } : {},
  });
  const login = async password => {
    const r = await api('login', { password });
    assert.equal((await r.json()).success, true);
    return r.headers.get('set-cookie').split(';')[0];
  };
  const cookie = await login('legacy-password');
  assert.equal((await api('get_config')).status, 403);
  assert.equal(await db.prepare("SELECT value FROM settings WHERE key='admin_password'").first(), null);
  assert.ok(await db.prepare("SELECT value FROM settings WHERE key='admin_password_hash'").first());
  const config = await (await api('get_config', undefined, cookie)).json();
  const acc = { AccessKeyId:'test-ak', AccessKeySecret:'test-secret', instanceId:'i-test', regionId:'cn-hongkong',
    maxTraffic:200, siteType:'international', schedule:{enabled:false}, policy:{mode:'simple'} };
  config.Accounts = [acc]; config.enable_billing = true;
  assert.equal((await (await api('save_config', config, cookie)).json()).success, true);
  const stored = await db.prepare('SELECT id,access_key_secret FROM accounts').first();
  assert.match(stored.access_key_secret, /^cdt-aes-gcm:v1:/);
  const redacted = await (await api('get_config', undefined, cookie)).json();
  assert.equal(redacted.Accounts[0].AccessKeySecret, '');
  assert.equal((await (await api('save_config', redacted, cookie)).json()).success, true);
  const refresh = () => api('refresh_account', {id:stored.id}, cookie).then(r => r.json());
  assert.equal((await refresh()).success, true);
  denyENI = true;
  assert.equal((await refresh()).success, true);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM accounts').first()).n, 1);
  assert.equal(stored.id, 42);
  assert.equal((await db.prepare('SELECT traffic FROM traffic_daily WHERE recorded_at=1700000000').first()).traffic, 1.5);
  const history = await db.prepare('SELECT traffic FROM traffic_daily WHERE account_id=? ORDER BY recorded_at DESC LIMIT 1').bind(stored.id).first();
  assert.equal(history.traffic, 2);
  const count = calls.length;
  const status = await (await api('get_status', undefined, cookie)).json();
  assert.equal(status.data[0].public_ipv6, '2001:db8::2');
  assert.equal(status.data[0].cost.monthly_cost, 1.25);
  assert.equal((await (await api('get_status')).json()).data[0].public_ipv6, undefined);
  assert.equal(calls.length, count);
  const key = await (await api('create_key', { name:'mobile' }, cookie)).json();
  const widget = (path, method = 'GET') => mf.dispatchFetch('https://cdt.example/api/v1/' + path,
    { method, headers: { Authorization: 'Bearer ' + key.token } });
  assert.equal((await (await widget('widget/summary')).json()).accounts[0].used, 2);
  assert.equal((await (await widget('accounts/' + stored.id + '/history')).json()).daily.at(-1).traffic, 2);
  assert.equal((await widget('accounts/' + stored.id + '/actions/stop', 'POST')).status, 403);
  const keys = await (await api('list_keys', undefined, cookie)).json();
  await api('revoke_key', {id:keys.keys[0].id}, cookie);
  assert.equal((await widget('status')).status, 401);
  const cron = await (await api('preview_cron', {expression:'0 8 * * 1-5'}, cookie)).json();
  assert.equal(cron.occurrences.length, 5);
  const registration = await (await api('register_passkey_begin', {label:'test'}, cookie)).json();
  assert.equal(registration.options.rp.id, 'cdt.example');
  const controlKey = await (await api('create_key', {name:'controller',can_control:true}, cookie)).json();
  const controlRequest = (path,method='GET') => mf.dispatchFetch('https://cdt.example/api/v1/' + path,
    {method,headers:{Authorization:'Bearer ' + controlKey.token}});
  const job = await (await controlRequest('accounts/42/refresh','POST')).json();
  assert.ok(job.id);
  let jobStatus;
  for (let i = 0; i < 60; i++) {
    jobStatus = await (await controlRequest('jobs/' + job.id)).json();
    if (jobStatus.status !== 'running') break;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(jobStatus.status, 'completed');
  const badConfig = structuredClone(redacted);
  badConfig.traffic_threshold = 40;
  badConfig.Accounts[0].policy = { mode:'advanced',startCron:'invalid' };
  assert.equal((await api('save_config', badConfig, cookie)).status, 400);
  assert.equal((await (await api('get_config', undefined, cookie)).json()).traffic_threshold, 95);
  await (await mf.getWorker()).scheduled();
  assert.ok(await db.prepare("SELECT value FROM settings WHERE key='last_monitor_run'").first());
  await api('logout', {}, cookie);
  assert.equal((await api('get_config', undefined, cookie)).status, 403);
  await login('legacy-password');
});
