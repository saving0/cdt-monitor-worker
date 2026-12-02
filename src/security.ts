const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
export const randomToken = () => hex(crypto.getRandomValues(new Uint8Array(32)));
export async function digest(value: string) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value))));
}
async function derive(password: string, salt: string) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(new Uint8Array(await crypto.subtle.deriveBits({
    name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(salt), iterations: 100000,
  }, key, 256)));
}
export async function hashPassword(password: string) {
  const salt = randomToken();
  return salt + ':' + await derive(password, salt);
}
export async function checkPassword(password: string, stored: string) {
  const [salt, expected] = stored.split(':');
  if (!salt || !expected || expected.length !== 64) return false;
  const actual = await derive(password, salt);
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

const prefix = 'cdt-aes-gcm:v1:';
export const secretSettings = new Set(['notify_password', 'notify_tg_token', 'notify_tg_proxy_pass', 'notify_wh_headers']);

export class CredentialCipher {
  private key?: Promise<CryptoKey>;
  constructor(private encodedKey?: string) {}
  private encryptionKey() {
    if (!this.encodedKey) throw new Error('读取已加密凭据需要 CDT_ENCRYPTION_KEY');
    const raw = Uint8Array.from(atob(this.encodedKey), c => c.charCodeAt(0));
    if (raw.byteLength !== 32) throw new Error('CDT_ENCRYPTION_KEY 需要 Base64 编码的 32 字节密钥');
    return this.key ??= crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }
  async open(value: string) {
    if (!value?.startsWith(prefix)) return value;
    const [iv, body] = value.slice(prefix.length).split('.');
    return new TextDecoder().decode(await crypto.subtle.decrypt({
      name: 'AES-GCM', iv: Uint8Array.from(Buffer.from(iv, 'base64')),
    }, await this.encryptionKey(), Uint8Array.from(Buffer.from(body, 'base64'))));
  }
  async seal(value: string) {
    if (!value || !this.encodedKey) return value;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await this.encryptionKey(), encoder.encode(value));
    return prefix + Buffer.from(iv).toString('base64') + '.' + Buffer.from(ciphertext).toString('base64');
  }
}
