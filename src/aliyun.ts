/**
 * 阿里云 RPC 风格 OpenAPI 客户端 (Workers 版)
 * 对应原版 AliyunService.php，使用标准 RPC 签名 V1 (HMAC-SHA1)
 */

import type { Policy } from './schedule';

export interface Account {
  policy: Policy;
  id: number;
  access_key_id: string;
  access_key_secret: string;
  region_id: string;
  instance_id: string;
  max_traffic: number;
  schedule_enabled: number;
  start_time: string;
  stop_time: string;
  traffic_used: number;
  instance_status: string;
  public_ip?: string;
  public_ipv6?: string;
  updated_at: number;
  last_keep_alive_at: number;
  remark: string;
  site_type: string;
}

export interface RpcRequest {
  product: string;
  version: string;
  action: string;
  host: string;
  regionId: string;
  query?: Record<string, string | number>;
  timeout?: number;
}

/** URL 编码（阿里云要求：空格 %20，非 RFC3986 的 +） */
function percentEncode(s: string): string {
  return encodeURIComponent(s)
    .replace(/\+/g, '%20')
    .replace(/\*/g, '%2A')
    .replace(/%7E/g, '~');
}

async function hmacSha1(key: string, data: string): Promise<string> {
  const keyBuf = new TextEncoder().encode(key);
  const dataBuf = new TextEncoder().encode(data);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, dataBuf);
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

function items(value: any): any[] {
  if (Array.isArray(value)) return value;
  if (Array.isArray(value?.Item)) return value.Item;
  return value?.Item && typeof value.Item === 'object' ? [value.Item] : [];
}

function trafficDetails(response: any): any[] {
  const direct = items(response.TrafficDetails);
  return direct.length ? direct : items(response.Data?.TrafficDetails);
}

function firstAddress(value: any): string {
  if (typeof value === 'string') return value.trim();
  if (Array.isArray(value)) return value.map(firstAddress).find(Boolean) || '';
  if (!value || typeof value !== 'object') return '';
  return firstAddress(value.IpAddress) || firstAddress(value.Ipv6Address) || firstAddress(value.Address);
}

function interfaceIPv6(interfaces: any[]): string {
  for (const primary of [true, false]) {
    for (const nic of interfaces) {
      if (!nic || (nic.Type === 'Primary') !== primary) continue;
      const addresses = items(nic.Ipv6Sets?.Ipv6Set);
      const ip = firstAddress(addresses.find(entry => entry.Primary === true)) || firstAddress(addresses);
      if (ip) return ip;
    }
  }
  return '';
}

/** 指数退避重试（对应原版 executeWithRetry） */
async function executeWithRetry<T>(
  fn: () => Promise<T>,
  maxRetries = 3,
): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < maxRetries; attempt++) {
    try {
      return await fn();
    } catch (e: any) {
      lastErr = e;
      const code = String(e?.Code || e?.code || '');
      const message = (code + String(e?.message || '')).toLowerCase().replace(/\s/g, '');
      const clockError = message.includes('timestamp') && /expired|notsupplied|missing/.test(message);
      if (e?.statusCode && e.statusCode < 500 && e.statusCode !== 429 &&
          !/throttl/i.test(code) && !clockError && code !== 'EmptyTrafficDetails') throw e;
      if (attempt < maxRetries - 1) {
        const base = Math.pow(2, attempt + 1) * 1000;
        const wait = base + Math.random() * 500;
        await new Promise((r) => setTimeout(r, wait));
      }
    }
  }
  throw lastErr;
}

export class AliyunClient {
  private trafficCache = new Map<string, { value: number; at: number }>();

  async rpc(req: RpcRequest, accessKeyId: string, accessKeySecret: string): Promise<any> {
    if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.aliyuncs\.com$/.test(req.host)) throw new Error('无效的阿里云端点');
    return executeWithRetry(async () => {
      const params: Record<string, string> = {
        AccessKeyId: accessKeyId,
        Action: req.action,
        Format: 'JSON',
        RegionId: req.regionId,
        SignatureMethod: 'HMAC-SHA1',
        SignatureNonce: crypto.randomUUID(),
        SignatureVersion: '1.0',
        Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        Version: req.version,
        ...Object.fromEntries(
          Object.entries(req.query || {}).map(([k, v]) => [k, String(v)]),
        ),
      };

      const sortedKeys = Object.keys(params).sort();
      const canonicalQuery = sortedKeys
        .map((k) => `${percentEncode(k)}=${percentEncode(params[k])}`)
        .join('&');

      const stringToSign = `POST&${percentEncode('/')}&${percentEncode(canonicalQuery)}`;
      const signature = await hmacSha1(`${accessKeySecret}&`, stringToSign);
      params.Signature = signature;

      const body = new URLSearchParams(params).toString();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), req.timeout || 10000);

      let resp: Response;
      let text: string;
      try {
        resp = await fetch(`https://${req.host}/`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body,
          signal: controller.signal,
        });
        text = await resp.text();
      } finally {
        clearTimeout(timer);
      }


      let json: any = {};
      try {
        json = JSON.parse(text);
      } catch {
        throw Object.assign(new Error(`Aliyun API 非 JSON 响应 (${resp.status})`), { statusCode: resp.status });
      }

      // BSS 等 API 成功响应也带 Code 字段（如 Code:"Success", Message:"Successful!"），
      // 只有 Code 存在且不是 Success/200 才视为错误
      const code = json.Code;
      const okCode =
        code === undefined ||
        code === null ||
        /^(success|ok|200)$/i.test(String(code).trim());
      if (!resp.ok || !okCode) {
        const err: any = new Error(json.Message || `HTTP ${resp.status}`);
        err.Code = code;
        err.statusCode = resp.status;
        throw err;
      }
      if (req.action === 'ListCdtInternetTraffic' && !trafficDetails(json).length) {
        throw Object.assign(new Error('阿里云未返回流量明细'), { Code: 'EmptyTrafficDetails' });
      }
      return json;
    });
  }

  private isOverseas(regionId: string): boolean {
    return !(regionId.startsWith('cn-') && regionId !== 'cn-hongkong');
  }

  /** 获取 CDT 流量 (GB)。国内/海外流量按目标实例区域属性过滤 */
  async getTraffic(account: Account): Promise<number> {
    const cacheKey = account.access_key_id + ':' + this.isOverseas(account.region_id);
    const cached = this.trafficCache.get(cacheKey);
    if (cached && Date.now() - cached.at < 45000) return cached.value;
    const result = await this.rpc(
      {
        product: 'CDT',
        version: '2021-08-13',
        action: 'ListCdtInternetTraffic',
        host: 'cdt.aliyuncs.com',
        regionId: 'cn-hongkong',
      },
      account.access_key_id,
      account.access_key_secret,
    );

    const details = trafficDetails(result);
    const isTargetOverseas = this.isOverseas(account.region_id);
    let total = 0;
    for (const d of details) {
      const region = d.BusinessRegionId || '';
      if (this.isOverseas(region) === isTargetOverseas) {
        total += Number(d.Traffic || 0);
      }
    }
    const value = total / (1024 * 1024 * 1024);
    if (!Number.isFinite(value)) throw new Error('阿里云返回无效的流量');
    this.trafficCache.set(cacheKey, { at: Date.now(), value });
    return value;
  }

  /** 获取 ECS 实例状态 */
  async getInstanceStatus(account: Account): Promise<string> {
    const query: Record<string, string | number> = { RegionId: account.region_id };
    if (account.instance_id) query.InstanceId = account.instance_id;

    const result = await this.rpc(
      {
        product: 'Ecs',
        version: '2014-05-26',
        action: 'DescribeInstanceStatus',
        host: `ecs.${account.region_id}.aliyuncs.com`,
        regionId: account.region_id,
        query,
      },
      account.access_key_id,
      account.access_key_secret,
    );

    const status = result.InstanceStatuses?.InstanceStatus?.[0]?.Status;
    if (!status) throw new Error('API 响应未找到实例状态 (请检查 Instance ID)');
    return status;
  }

  async getInstanceDetails(account: Account) {
    const query = (action: string, params: Record<string, string>, timeout = 10000) =>
      this.rpc({ product: 'Ecs', action, version: '2014-05-26', host: `ecs.${account.region_id}.aliyuncs.com`,
        regionId: account.region_id, query: params, timeout }, account.access_key_id, account.access_key_secret);
    const response = await query('DescribeInstances', {
      InstanceIds: JSON.stringify([account.instance_id]), 'AdditionalAttributes.1': 'NETWORK_PRIMARY_ENI_IP',
    });
    const raw = response.Instances?.Instance;
    const instance = Array.isArray(raw) ? raw.find(item => item.InstanceId === account.instance_id) : raw;
    if (!instance?.Status || (instance.InstanceId && instance.InstanceId !== account.instance_id)) {
      throw new Error('未找到目标实例');
    }
    const publicIP = firstAddress(instance.EipAddress) || firstAddress(instance.PublicIpAddress);
    let ipv6: string | null = firstAddress(instance.Ipv6Address) || firstAddress(instance.Ipv6Addresses)
      || interfaceIPv6([...items(instance.NetworkInterface), ...items(instance.NetworkInterfaces?.NetworkInterface)]);
    let warning = '';
    if (!ipv6) {
      try {
        const interfaces: any[] = [];
        const seen = new Set<string>();
        let token = '';
        do {
          const page = await query('DescribeNetworkInterfaces', { InstanceId: account.instance_id,
            MaxResults: '100', ...(token ? { NextToken: token } : {}) }, 3000);
          const entries = page.NetworkInterfaceSets?.NetworkInterfaceSet;
          if (!Array.isArray(entries)) throw new Error('网卡响应格式无效');
          interfaces.push(...entries.filter(nic => !nic.InstanceId || nic.InstanceId === account.instance_id));
          token = page.NextToken || '';
          if (token && seen.has(token)) throw new Error('网卡分页标记重复');
          seen.add(token);
        } while (token);
        ipv6 = interfaceIPv6(interfaces);
      } catch (err: any) {
        warning = 'ecs:DescribeNetworkInterfaces: ' + (err?.Code || err?.message || '查询失败');
        ipv6 = null;
      }
    }
    return { status: String(instance.Status), publicIP, ipv6, warning };
  }

  /** 控制实例开关机 */
  async controlInstance(account: Account, action: 'start' | 'stop', shutdownMode = 'KeepCharging'): Promise<boolean> {
    if (!account.instance_id) throw new Error('未配置 Instance ID');

    const query: Record<string, string | number> = {
      RegionId: account.region_id,
      InstanceId: account.instance_id,
    };
    if (action === 'stop') query.StoppedMode = shutdownMode;

    await this.rpc(
      {
        product: 'Ecs',
        version: '2014-05-26',
        action: action === 'stop' ? 'StopInstance' : 'StartInstance',
        host: `ecs.${account.region_id}.aliyuncs.com`,
        regionId: account.region_id,
        query,
        timeout: 15000,
      },
      account.access_key_id,
      account.access_key_secret,
    );
    return true;
  }

  private getBssEndpoint(siteType: string): { regionId: string; host: string } {
    if (siteType === 'international') {
      return { regionId: 'ap-southeast-1', host: 'business.ap-southeast-1.aliyuncs.com' };
    }
    return { regionId: 'cn-hangzhou', host: 'business.aliyuncs.com' };
  }

  /** 查询账户可用余额 */
  async getAccountBalance(account: Account): Promise<{ AvailableAmount: string; Currency: string }> {
    const bss = this.getBssEndpoint(account.site_type || 'china');
    const result = await this.rpc(
      {
        product: 'BssOpenApi',
        version: '2017-12-14',
        action: 'QueryAccountBalance',
        host: bss.host,
        regionId: bss.regionId,
      },
      account.access_key_id,
      account.access_key_secret,
    );
    return {
      AvailableAmount: result.Data?.AvailableAmount ?? '0',
      Currency: result.Data?.Currency ?? 'CNY',
    };
  }

  /** 查询指定实例当月账单 */
  async getInstanceBill(account: Account, billingCycle: string): Promise<{ TotalCost: number; Items: any[] }> {
    const bss = this.getBssEndpoint(account.site_type || 'china');
    const result = await this.rpc(
      {
        product: 'BssOpenApi',
        version: '2017-12-14',
        action: 'DescribeInstanceBill',
        host: bss.host,
        regionId: bss.regionId,
        query: { BillingCycle: billingCycle, InstanceID: account.instance_id, Granularity: 'MONTHLY' },
        timeout: 15000,
      },
      account.access_key_id,
      account.access_key_secret,
    );

    const billItems = items(result.Data?.Items);
    let total = 0;
    const details = billItems.map((item: any) => {
      const cost = Number(item.PretaxAmount || 0);
      total += cost;
      return {
        ProductName: item.ProductName || '',
        ProductCode: item.ProductCode || '',
        BillingType: item.BillingType || '',
        PretaxAmount: cost,
        DeductedByCashCoupons: Number(item.DeductedByCashCoupons || 0),
        DeductedByPrepaidCard: Number(item.DeductedByPrepaidCard || 0),
        PaymentAmount: Number(item.PaymentAmount || 0),
      };
    });
    return { TotalCost: Math.round(total * 100) / 100, Items: details };
  }

  /** 查询账单总览（按产品分类） */
  async getBillOverview(account: Account, billingCycle: string): Promise<{ TotalCost: number; Products: any[] }> {
    const bss = this.getBssEndpoint(account.site_type || 'china');
    const result = await this.rpc(
      {
        product: 'BssOpenApi',
        version: '2017-12-14',
        action: 'QueryBillOverview',
        host: bss.host,
        regionId: bss.regionId,
        query: { BillingCycle: billingCycle },
        timeout: 15000,
      },
      account.access_key_id,
      account.access_key_secret,
    );

    const items = result.Data?.Items?.Item || [];
    let total = 0;
    const products = [];
    for (const item of items) {
      const cost = Number(item.PretaxAmount || 0);
      if (cost <= 0) continue;
      total += cost;
      products.push({
        ProductName: item.ProductName || '',
        ProductCode: item.ProductCode || '',
        PretaxAmount: Math.round(cost * 100) / 100,
        PaymentAmount: Math.round(Number(item.PaymentAmount || 0) * 100) / 100,
      });
    }
    products.sort((a, b) => b.PretaxAmount - a.PretaxAmount);
    return { TotalCost: Math.round(total * 100) / 100, Products: products };
  }
}
