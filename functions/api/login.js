function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function signToken(payloadB64, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payloadB64));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return `${payloadB64}.${sigB64}`;
}

export async function onRequestPost(context) {
  const { request, env } = context;

  if (!env.AUTH_SECRET) {
    return new Response(JSON.stringify({ error: 'Clé AUTH_SECRET manquante dans Cloudflare.' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return new Response(JSON.stringify({ error: 'Requête invalide.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const username = String(body.username || '').trim();
  const password = String(body.password || '');

  let users = [];
  if (env.ALLOWED_USERS_JSON) {
    try {
      users = JSON.parse(env.ALLOWED_USERS_JSON);
    } catch (_) {
      return new Response(JSON.stringify({ error: 'Format ALLOWED_USERS_JSON invalide.' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' }
      });
    }
  } else if (env.ADMIN_USER && env.ADMIN_PASS) {
    users = [{ username: env.ADMIN_USER, password: env.ADMIN_PASS }];
  }

  const matched = users.find(
    (u) =>
      timingSafeEqual(username, String(u.username || '')) &&
      timingSafeEqual(password, String(u.password || ''))
  );

  if (!matched) {
    return new Response(JSON.stringify({ error: 'Nom d’utilisateur ou mot de passe incorrect.' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const exp = Date.now() + 1000 * 60 * 60 * 24 * 7;
  const payloadB64 = btoa(JSON.stringify({ user: matched.username, exp }))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  const token = await signToken(payloadB64, env.AUTH_SECRET);

  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Set-Cookie': `edito_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
    }
  });
}