import { generateRegistrationOptions, generateAuthenticationOptions, verifyRegistrationResponse,
  verifyAuthenticationResponse } from '@simplewebauthn/server';
import { digest } from './security';
import type { Store } from './store';

export async function passkeyRequest(request: Request, store: Store, action: string, owner: string,
    sessionCookie: () => Promise<string>) {
  const json = (data: unknown, status = 200) => Response.json(data, { status, headers: { 'Cache-Control': 'no-store' } });
  const url = new URL(request.url);
  const rpID = url.hostname;
  const db = store.db;
  if (action === 'list_passkeys') return json({ keys: (await db.prepare('SELECT id,label FROM passkeys ORDER BY created_at').all()).results });
  const body = await request.json<any>();
  if (action === 'remove_passkey') {
    await db.prepare('DELETE FROM passkeys WHERE id=?').bind(body.id).run();
    return json({ success: true });
  }
  const register = action.startsWith('register');
  const purpose = register ? 'register' : 'login';
  const ownerHash = await digest(owner);
  if (action.endsWith('begin')) {
    const credentials = (await db.prepare('SELECT id FROM passkeys').all<{ id: string }>()).results;
    if (!register && !credentials.length) return json({ error: '尚未登记通行密钥' }, 404);
    const options = register ? await generateRegistrationOptions({
      rpID, rpName: 'CDT Monitor', userName: 'admin', userID: Uint8Array.from(new TextEncoder().encode('cdt-admin')),
      excludeCredentials: credentials, attestationType: 'none',
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    }) : await generateAuthenticationOptions({ rpID, allowCredentials: credentials, userVerification: 'required' });
    const id = crypto.randomUUID();
    const inserted = await db.prepare('INSERT INTO passkey_challenges(id,challenge,purpose,owner,label,expires_at) ' +
      'SELECT ?,?,?,?,?,unixepoch()+180 WHERE (SELECT count(*) FROM passkey_challenges WHERE owner=? AND expires_at>unixepoch())<10')
      .bind(id, options.challenge, purpose, ownerHash, String(body.label || '通行密钥').slice(0, 100), ownerHash).run();
    return inserted.meta?.changes ? json({ options, id }) : json({ error: '请稍后重试' }, 429);
  }
  const challenge = await db.prepare('DELETE FROM passkey_challenges WHERE id=? AND purpose=? AND owner=? AND expires_at>unixepoch() RETURNING challenge,label')
    .bind(body.id, purpose, ownerHash).first<{ challenge: string; label: string }>();
  if (!challenge) return json({ error: '验证请求已过期' }, 400);
  try {
    const expected = { expectedOrigin: url.origin, expectedRPID: rpID, expectedChallenge: challenge.challenge, requireUserVerification: true };
    if (register) {
      const result = await verifyRegistrationResponse({ ...expected, response: body.response });
      if (!result.verified) return json({ error: '验证失败' }, 403);
      const c = result.registrationInfo.credential;
      await db.prepare('INSERT INTO passkeys VALUES(?,?,?,?,unixepoch())')
        .bind(c.id, challenge.label, Buffer.from(c.publicKey).toString('base64url'), c.counter).run();
      return json({ success: true });
    }
    const key = await db.prepare('SELECT * FROM passkeys WHERE id=?').bind(body.response.id).first<{ id: string; public_key: string; counter: number }>();
    if (key) {
      const result = await verifyAuthenticationResponse({ ...expected, response: body.response, credential: {
        id: key.id, publicKey: Uint8Array.from(Buffer.from(key.public_key, 'base64url')), counter: key.counter } });
      if (result.verified) {
        const updated = await db.prepare('UPDATE passkeys SET counter=? WHERE id=? AND counter=?').bind(result.authenticationInfo.newCounter, key.id, key.counter).run();
        if (updated.meta?.changes) return Response.json({ success: true }, { headers: { 'Cache-Control': 'no-store', 'Set-Cookie': await sessionCookie() } });
      }
    }
  } catch { /* Invalid or expired credentials are rejected uniformly. */ }
  return json({ error: '通行密钥验证失败' }, 403);
}
