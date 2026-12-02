/**
 * 核心监控逻辑 — 对应原版 AliyunTrafficCheck.php
 */
import type { Account } from './aliyun';
import { AliyunClient } from './aliyun';
import { Store, shanghaiTimeStr, shanghaiHourMinute, shanghaiMonth, shanghaiHM, shanghaiDate, fmtTime } from './store';
import { occurrence } from './schedule';
import { Notifier } from './notify';

const REGION_NAMES: Record<string, string> = {
  'cn-hongkong': '中国香港',
  'ap-southeast-1': '新加坡',
  'us-west-1': '美国(硅谷)',
  'us-east-1': '美国(弗吉尼亚)',
  'cn-hangzhou': '华东1(杭州)',
  'cn-shanghai': '华东2(上海)',
  'cn-qingdao': '华北1(青岛)',
  'cn-beijing': '华北2(北京)',
  'cn-zhangjiakou': '华北3(张家口)',
  'cn-huhehaote': '华北5(呼和浩特)',
  'cn-wulanchabu': '华北6(乌兰察布)',
  'cn-shenzhen': '华南1(深圳)',
  'cn-heyuan': '华南2(河源)',
  'cn-guangzhou': '华南3(广州)',
  'cn-chengdu': '西南1(成都)',
  'ap-northeast-2': '韩国(首尔)',
  'ap-northeast-1': '日本(东京)',
};

const TRANSIENT_STATES = ['Starting', 'Stopping', 'Pending', 'Unknown'];

function scheduleTimes(account: Account, now: number) {
  const p = account.policy;
  const advanced = p.mode === 'advanced';
  return {
    start: occurrence(account.start_time, p.startCron, advanced, now),
    stop: occurrence(account.stop_time, p.stopCron, advanced, now),
  };
}

function keepAliveActive(account: Account, settings: Record<string, string>, now: number) {
  const enabled = account.policy.keepAlive ? account.policy.keepAlive === 'on' : settings.keep_alive === '1';
  if (!enabled || !account.schedule_enabled) return enabled;
  const { start, stop } = scheduleTimes(account, now);
  return start > stop;
}

export class Monitor {
  private client = new AliyunClient();

  constructor(private store: Store) {}

  private async logNotificationResult(result: true | string | undefined, key: string) {
    if (result === true) {
      await this.store.addLog('info', `通知推送成功 [${key}]`);
    } else if (typeof result === 'string' && result !== '') {
      await this.store.addLog('warning', `通知推送异常/失败 [${key}]: ${result}`);
    }
  }

  private async safeGetTraffic(account: Account): Promise<number> {
    try {
      return await this.client.getTraffic(account);
    } catch (e: any) {
      const msg = String(e?.message || e);
      if (e?.Code) await this.store.addLog('error', `流量查询配置错误: ${e.Code}`);
      else if (/超时|timeout|abort/i.test(msg)) await this.store.addLog('error', '流量查询失败: 阿里云接口超时');
      else await this.store.addLog('error', '流量查询失败: 系统未知错误');
      return -1;
    }
  }

  private async safeGetInstanceStatus(account: Account): Promise<string> {
    if (account.instance_id) {
      try {
        const { status, publicIP, ipv6, warning } = await this.client.getInstanceDetails(account);
        await this.store.db.prepare(
          "INSERT INTO account_network(account_id,public_ip,public_ipv6) VALUES(?,?,COALESCE(?,'')) " +
          "ON CONFLICT(account_id) DO UPDATE SET public_ip=excluded.public_ip, public_ipv6=COALESCE(?,public_ipv6)"
        ).bind(account.id, publicIP, ipv6, ipv6).run();
        if (warning) await this.store.addLog('warning', warning);
        return status;
      } catch (err: any) {
        await this.store.addLog('warning', 'ecs:DescribeInstances: ' + (err?.Code || err?.message));
      }
    }
    try {
      return await this.client.getInstanceStatus(account);
    } catch (e: any) {
      if (e?.Code) await this.store.addLog('error', `实例状态查询配置错误: 鉴权失败`);
      return 'Unknown';
    }
  }

  private async safeControlInstance(account: Account, action: 'start' | 'stop', shutdownMode = 'KeepCharging'): Promise<boolean> {
    try {
      return await this.client.controlInstance(account, action, shutdownMode);
    } catch (e: any) {
      await this.store.addLog('error', `实例操作失败 [${action}]: ${e?.Code ? '权限不足或配置错误' : e?.message || '无法连接API'}`);
      return false;
    }
  }

  /** 每分钟 cron 入口 — 对应原版 monitor() */
  async monitor(): Promise<string> {
    const holder = crypto.randomUUID();
    const lease = await this.store.db.prepare(
      "INSERT INTO monitor_lease VALUES('cron',?,unixepoch()+900) ON CONFLICT(name) DO UPDATE " +
      "SET holder=excluded.holder,expires_at=excluded.expires_at WHERE expires_at<=unixepoch()"
    ).bind(holder).run();
    if (!lease.meta?.changes) return '';
    try {
      return await this.runMonitor();
    } finally {
      await this.store.db.prepare("DELETE FROM monitor_lease WHERE name='cron' AND holder=?").bind(holder).run();
    }
  }

  private async runMonitor(): Promise<string> {
    const settings = await this.store.getAllSettings();
    const notifier = new Notifier(settings);

    const minute = Math.floor(Date.now() / 60000);
    const claim = await this.store.db.prepare('INSERT OR IGNORE INTO cron_events(name,expires_at) VALUES(?,unixepoch()+86400)')
      .bind('cron:' + minute).run();
    if (!claim.meta?.changes) return '';
    // 清理
    await this.store.pruneLogs();
    await this.store.pruneStats();
    await this.store.pruneBillingCache();

    // 每天 04:00 清理旧登录尝试（对应原版 VACUUM 时机的近似）
    const { h, m } = shanghaiHourMinute();
    await this.store.db.prepare("UPDATE widget_jobs SET status='failed',error='任务已超时' WHERE status='running' AND created_at<unixepoch()-300").run();
    if (h === '04' && m === '00') {
      await this.store.db.batch([
        this.store.db.prepare('DELETE FROM cron_events WHERE expires_at<unixepoch()'),
        this.store.db.prepare('DELETE FROM passkey_challenges WHERE expires_at<unixepoch()'),
        this.store.db.prepare('DELETE FROM admin_sessions WHERE expires_at<unixepoch()'),
        this.store.db.prepare('DELETE FROM widget_jobs WHERE created_at<unixepoch()-86400'),
      ]);
      await this.store.db.prepare('DELETE FROM login_attempts WHERE attempt_time < ?').bind(Math.floor(Date.now() / 1000) - 7 * 86400).run();
    }

    const currentUserTime = shanghaiTimeStr();
    const currentTime = Math.floor(Date.now() / 1000);
    const threshold = parseInt(settings['traffic_threshold'] || '95', 10) || 95;
    const thresholdAction = settings['threshold_action'] || 'stop_and_notify';
    const userInterval = parseInt(settings['api_interval'] || '600', 10) || 600;

    const accounts = await this.store.getAccounts();
    const logs: string[] = [];

    for (const account of accounts) {
      const shutdownMode = account.policy.shutdownMode || settings.shutdown_mode || 'KeepCharging';
      const logPrefix = `[实例 ${account.id}]`;
      const actions: string[] = [];
      let forceRefresh = false;
      let statusTransformed = false;
      let traffic = account.traffic_used;
      let status = account.instance_status || 'Unknown';
      let apiStatusLog = '';
      let lastUpdate = account.updated_at || 0;

      // ---- 1. 定时任务（按 Asia/Shanghai 时间）----
      if (account.schedule_enabled == 1) {
        const { start, stop } = scheduleTimes(account, currentTime);
        const stopDue = stop > 0 && currentTime - stop <= 600;
        const startDue = start > 0 && currentTime - start <= 600;
        const action = stopDue ? 'stop' : 'start';
        const allowed = action === 'stop' || account.max_traffic <= 0 || traffic * 100 < threshold * account.max_traffic;
        if ((stopDue || startDue) && allowed) {
          const at = stopDue ? stop : start;
          const event = await this.store.db.prepare('INSERT OR IGNORE INTO cron_events(name,expires_at) VALUES(?,unixepoch()+86400)')
            .bind(`schedule:${account.id}:${action}:${at}`).run();
          if (event.meta?.changes && await this.safeControlInstance(account, action, shutdownMode)) {
            const label = stopDue ? '定时停止' : '定时启动';
            actions.push(label);
            await this.store.addLog('info', label + ' [' + account.instance_id + ']');
            const result = await notifier.notifySchedule(label, account, '计划任务已触发。');
            await this.logNotificationResult(result, String(account.id));
            forceRefresh = true;
            statusTransformed = true;
          }
        }
      }

      // ---- 2. 自适应心跳 ----
      const isTransientState = TRANSIENT_STATES.includes(status);
      const currentInterval = isTransientState || statusTransformed ? 60 : userInterval;
      let shouldCheckApi = forceRefresh || currentTime - lastUpdate >= currentInterval;
      const mm = shanghaiHourMinute().m;
      if (mm === '00') shouldCheckApi = true;

      let newUpdateTime = currentTime;

      if (shouldCheckApi) {
        const newTraffic = await this.safeGetTraffic(account);
        let newStatus = await this.safeGetInstanceStatus(account);
        if (newStatus === 'Unknown') {
          await new Promise((r) => setTimeout(r, 500));
          newStatus = await this.safeGetInstanceStatus(account);
        }

        if (newTraffic < 0) {
          apiStatusLog = '流量API异常';
          newUpdateTime = lastUpdate;
        } else {
          traffic = newTraffic;
          apiStatusLog = '已更新';
          await this.store.addHourlyStat(account.id, traffic);
          await this.store.addDailyStat(account.id, traffic);
        }

        if (newStatus === 'Unknown') {
          newUpdateTime = lastUpdate;
          apiStatusLog += '(状态Unknown)';
        } else {
          status = newStatus;
          apiStatusLog += TRANSIENT_STATES.includes(newStatus) ? ' [过渡态]' : ' [稳定态]';
        }

        await this.store.updateAccountStatus(account.id, traffic, status, newUpdateTime);
        if (settings.enable_billing === '1') await this.refreshBilling(account);
      } else {
        const timeLeft = currentInterval - (currentTime - lastUpdate);
        apiStatusLog = `缓存(${timeLeft}s)`;
      }

      // ---- 3. 流量熔断 ----
      const maxTraffic = account.max_traffic;
      const usagePercent = maxTraffic > 0 ? Math.round((traffic / maxTraffic) * 10000) / 100 : 0;
      let trafficDesc = `流量:${usagePercent}%`;
      const isOverThreshold = usagePercent >= threshold;

      const thresholdKey = 'threshold:' + account.id;
      if (!isOverThreshold && shouldCheckApi) {
        await this.store.db.prepare('DELETE FROM cron_events WHERE name=?').bind(thresholdKey).run();
      }
      if (isOverThreshold) {
        trafficDesc += '[警告]';
        if (shouldCheckApi) {
          if (thresholdAction === 'stop_and_notify') {
            if (status === 'Running') {
              if (await this.safeControlInstance(account, 'stop', shutdownMode)) {
                actions.push('超限关机');
                await this.store.addLog('warning', `流量超限自动关机 [实例 ${account.id}] 使用率:${usagePercent}%`);
                await this.store.updateAccountStatus(account.id, traffic, 'Stopping', currentTime);
                status = 'Stopping';
              }
            }
          } else {
            actions.push('超限告警');
            await this.store.addLog('warning', `流量超限触发告警 [实例 ${account.id}] 使用率:${usagePercent}%`);
          }
          const firstAlert = await this.store.db.prepare('INSERT OR IGNORE INTO cron_events(name,expires_at) VALUES(?,?)')
            .bind(thresholdKey, 253402300799).run();
          if (firstAlert.meta?.changes) {
            const mailRes = await notifier.sendTrafficWarning(account, traffic, usagePercent, actions.join(',') || '超限', threshold);
            await this.logNotificationResult(mailRes, String(account.id));
          }
        }
      }

      // ---- 4. 保活逻辑 ----
      if (!isOverThreshold && !statusTransformed) {
        if (keepAliveActive(account, settings, currentTime)) {
          if (status === 'Stopped') {
            if (await this.safeControlInstance(account, 'start')) {
              actions.push('保活启动');
              await this.store.addLog('info', `执行保活启动 [实例 ${account.id}]`);
              const mailRes = await notifier.notifySchedule('保活启动', account, '检测到实例在工作时段非预期关机，已尝试自动启动。');
              await this.logNotificationResult(mailRes, String(account.id));
              await this.store.updateAccountStatus(account.id, traffic, 'Starting', currentTime);
              status = 'Starting';
            } else {
              apiStatusLog += ' [保活启动失败,下次重试]';
            }
          }
        }
      }

      if (statusTransformed && !actions.includes('超限关机')) {
        const tempStatus = actions.includes('定时启动') ? 'Starting' : 'Stopping';
        await this.store.updateAccountStatus(account.id, traffic, tempStatus, currentTime);
        apiStatusLog += ' -> 强制过渡态';
      }

      const actionLog = actions.length ? actions.join(', ') : '无动作';
      const logLine = `${logPrefix} ${actionLog} | ${trafficDesc} | ${status} | ${apiStatusLog}`;
      // 心跳日志降频：有动作立即记；无动作时 5 分钟记一条（原版每分钟记，但 D1 按行计费，降频可大幅减少读写量）
      const lastHb = await this.store.getLastHeartbeatTime();
      if (actions.length > 0 || currentTime - lastHb >= 300) {
        await this.store.addLog('heartbeat', logLine);
      }
      logs.push(logLine);
    }

    const dueReports = accounts.filter(a => {
      const enabled = a.policy.report ? a.policy.report === 'on' : settings.enable_daily_report === '1';
      return enabled && currentUserTime === (a.policy.reportTime || settings.daily_report_time || '22:00');
    });
    if (dueReports.length) {
      const result = await this.dailyReport(notifier, dueReports);
      await this.logNotificationResult(result, '日报');
    }
    await this.store.updateLastRunTime(currentTime);
    return logs.join('\n');
  }

  async dailyReport(notifier: Notifier, accounts?: Account[]): Promise<true | string> {
    const selected = accounts ?? await this.store.getAccounts();
    if (!selected.length) return '尚未配置实例';
    const details = [];
    const now = Math.floor(Date.now() / 1000);
    const startHour = Math.floor(now / 3600) * 3600 - 86400;
    for (const account of selected) {
      const history = await this.store.getHourlyStats(account.id);
      const points = history.filter(row => row.recorded_at >= startHour);
      let change = '暂无完整的 24 小时记录';
      if (points[0]?.recorded_at === startHour && points.at(-1)!.recorded_at >= now - 3600) {
        let used = 0;
        for (let i = 1; i < points.length; i++) {
          const delta = points[i].traffic - points[i - 1].traffic;
          used += delta >= 0 ? delta : points[i].traffic;
        }
        change = used.toFixed(3) + ' GB';
      }
      const latest = points.at(-1)?.traffic ?? account.traffic_used;
      details.push({ label: account.remark || account.instance_id || '实例 ' + account.id,
        value: `近 24 小时：${change}，本月 ${latest.toFixed(2)} / ${account.max_traffic} GB` });
    }
    const text = details.map(d => d.label + '：' + d.value).join('\n');
    return notifier.dispatch('CDT 流量日报', text, details, 'info', text);
  }

  /** 前端状态卡片 — 对应 getStatusForFrontend */
  async getStatusForFrontend(privateFields = false): Promise<any> {
    const settings = await this.store.getAllSettings();
    const threshold = parseInt(settings['traffic_threshold'] || '95', 10) || 95;
    const accounts = await this.store.getAccounts();
    const billingCycle = shanghaiMonth();
    const data = [];
    for (const account of accounts) {
      const lastUpdate = account.updated_at;
      const traffic = account.traffic_used;
      const status = account.instance_status;

      const usagePercent = account.max_traffic > 0 ? Math.round((traffic / account.max_traffic) * 10000) / 100 : 0;
      const item: any = {
        id: account.id,
        account: String(account.access_key_id).slice(0, 7) + '***',
        flow_total: account.max_traffic,
        flow_used: Math.round(traffic * 100) / 100,
        percentageOfUse: usagePercent,
        region: account.region_id,
        regionName: REGION_NAMES[account.region_id] || account.region_id,
        rate95: usagePercent >= threshold,
        threshold,
        instanceStatus: status,
        lastUpdated: lastUpdate ? fmtTime(lastUpdate) : '待刷新',
        remark: account.remark || '',
      };

      if (privateFields) {
        Object.assign(item, { public_ip: account.public_ip || '', public_ipv6: account.public_ipv6 || '',
          updated_at: lastUpdate, schedule_enabled: !!account.schedule_enabled,
          start_time: account.start_time, stop_time: account.stop_time });
        if (settings.enable_billing === '1') {
          const balance = await this.store.getBillingCache(account.id, 'balance', '', Infinity);
          const bill = await this.store.getBillingCache(account.id, 'instance_bill', billingCycle, Infinity);
          item.cost = { enabled: true, balance: balance?.AvailableAmount ?? null,
            currency: balance?.Currency || (account.site_type === 'international' ? 'USD' : 'CNY'),
            monthly_cost: bill?.TotalCost ?? null };
        }
      }
      data.push(item);
    }

    return { data, system_last_run: await this.store.getLastRunTime() };
  }

  /** 手动刷新单个账号 — 对应 refreshAccount */
  async refreshAccount(id: number): Promise<boolean | { success: boolean; billing_error: string }> {
    const target = await this.store.getAccountById(id);
    if (!target) return false;

    const currentTime = Math.floor(Date.now() / 1000);
    const traffic = await this.safeGetTraffic(target);
    const status = await this.safeGetInstanceStatus(target);
    let finalTraffic = traffic;
    if (traffic < 0) {
      finalTraffic = target.traffic_used;
    } else {
      await this.store.addHourlyStat(id, traffic);
      await this.store.addDailyStat(id, traffic);
    }
    await this.store.updateAccountStatus(id, finalTraffic, status === 'Unknown' ? target.instance_status : status,
      traffic < 0 || status === 'Unknown' ? target.updated_at : currentTime);

    const settings = await this.store.getAllSettings();
    const billingEnabled = settings['enable_billing'] === '1';
    if (billingEnabled) {
      const billingError = await this.refreshBilling(target);
      if (billingError) return { success: traffic >= 0 && status !== 'Unknown', billing_error: billingError };
    }
    return traffic >= 0 && status !== 'Unknown';
  }

  private async refreshBilling(target: Account): Promise<string | null> {
    const id = target.id;

    const billingCycle = shanghaiMonth();
    let billingError: string | null = null;

    const balanceCache = await this.store.getBillingCache(id, 'balance', '', 21600);
    if (!balanceCache) {
      try {
        const balance = await this.client.getAccountBalance(target);
        await this.store.setBillingCache(id, 'balance', '', balance);
      } catch (e: any) {
        billingError = '余额查询失败: ' + e?.message;
      }
    }

    if (target.instance_id) {
      const billCache = await this.store.getBillingCache(id, 'instance_bill', billingCycle, 21600);
      if (!billCache) {
        try {
          const bill = await this.client.getInstanceBill(target, billingCycle);
          await this.store.setBillingCache(id, 'instance_bill', billingCycle, bill);
        } catch (e: any) {
          billingError = (billingError ? billingError + '; ' : '') + '账单查询失败: ' + e?.message;
        }
      }
    }

    if (billingError) {
      await this.store.addLog('warning', `账单刷新异常 [实例 ${target.id}]: ${billingError}`);
    }
    return billingError;
  }

  /** 手动控制实例 — 对应 controlInstance */
  async controlInstance(id: number, action: string): Promise<{ success: boolean; message: string }> {
    const account = await this.store.getAccountById(id);
    if (!account) return { success: false, message: '账户配置未找到' };

    if (!['start', 'stop'].includes(action.toLowerCase())) return { success: false, message: '无效的实例操作' };
    const currentStatus = account.instance_status || 'Unknown';
    if (['Pending', 'Starting', 'Stopping'].includes(currentStatus)) {
      return { success: false, message: `实例状态更新中 (${currentStatus})，请稍后刷新页面查看最新状态，不要重复操作。` };
    }

    const settings = await this.store.getAllSettings();
    if (action.toLowerCase() === 'stop' && keepAliveActive(account, settings, Math.floor(Date.now() / 1000))) {
      return { success: false, message: '当前保活时段内无法手动关机' };
    }
    const shutdownMode = account.policy.shutdownMode || settings.shutdown_mode || 'KeepCharging';
    const result = await this.safeControlInstance(account, action.toLowerCase() as 'start' | 'stop', shutdownMode);
    if (result === true) {
      await this.store.updateAccountStatus(id, account.traffic_used, action.toLowerCase() === 'start' ? 'Starting' : 'Stopping', Math.floor(Date.now() / 1000));
      await this.store.addLog('info', `手动控制实例 [实例 ${account.id}] 执行: ${action}`);
      return { success: true, message: '指令发送成功' };
    }
    return { success: false, message: `操作执行失败: ${result}` };
  }

  /** 账户历史图表数据 — 对应 getAccountHistory */
  async getAccountHistory(id: number): Promise<any> {
    const account = await this.store.getAccountById(id);
    if (!account) return { error: 'Account not found' };

    const rawHourly = await this.store.getHourlyStats(id);
    const chartHourly = rawHourly.map((r) => ({
      time: shanghaiHM(r.recorded_at),
      full_time: fmtTime(r.recorded_at),
      value: Math.round(r.traffic * 1000) / 1000,
    }));

    const rawDaily = await this.store.getDailyStats(id);
    const chartDaily = rawDaily.map((r) => ({
      date: shanghaiDate(r.recorded_at),
      value: Math.round(r.traffic * 1000) / 1000,
    }));

    return { history_24h: chartHourly, history_30d: chartDaily };
  }

}
