import { CronExpressionParser } from 'cron-parser';

export interface Policy {
  mode?: 'simple' | 'advanced';
  startCron?: string;
  stopCron?: string;
  keepAlive?: '' | 'on' | 'off';
  shutdownMode?: '' | 'KeepCharging' | 'StopCharging';
  report?: '' | 'on' | 'off';
  reportTime?: string;
}

function parse(expression: string, at: number) {
  if (expression.trim().split(/\s+/).length !== 5) throw new Error('Cron 表达式需要五个字段');
  return CronExpressionParser.parse(expression, { tz: 'Asia/Shanghai', currentDate: new Date(at) });
}

export function preview(expression: string) {
  return parse(expression, Date.now()).take(5).map(point => point.toISOString());
}

export function validatePolicy(policy: Policy) {
  if (policy.mode === 'advanced') {
    if (!policy.startCron && !policy.stopCron) throw new Error('请填写开机或关机 Cron');
    for (const expr of [policy.startCron, policy.stopCron]) if (expr) preview(expr);
  }
  if (policy.reportTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(policy.reportTime)) throw new Error('日报时间无效');
}

export function occurrence(time: string, cron: string | undefined, advanced: boolean, now: number) {
  if (advanced) return cron ? parse(cron, now * 1000 + 1).prev().getTime() / 1000 : 0;
  const match = /^(\d{1,2}):(\d{2})$/.exec((time || '').replace('：', ':'));
  if (!match) return 0;
  const hour = Number(match[1]), minute = Number(match[2]);
  if (hour > 24 || minute >= 60 || (hour === 24 && minute !== 0)) return 0;
  const start = Math.floor((now + 28800) / 86400) * 86400 - 28800;
  const target = start + (hour % 24) * 3600 + minute * 60;
  return target <= now ? target : target - 86400;
}
