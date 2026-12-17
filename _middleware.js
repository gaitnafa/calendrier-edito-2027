async function verifyToken(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [payloadB64, sigB64] = token.split('.');
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const normSig = sigB64.replace(/-/g, '+').replace(/_/g, '/');
  const paddedSig = normSig + '='.repeat((4 - (normSig.length % 4)) % 4);
  let sigBytes;
  try {
    sigBytes = Uint8Array.from(atob(paddedSig), (c) => c.charCodeAt(0));
  } catch (_) {
    return null;
  }

  const valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payloadB64));
  if (!valid) return null;

  try {
    const normPayload = payloadB64.replace(/-/g, '+').replace(/_/g, '/');
    const paddedPayload = normPayload + '='.repeat((4 - (normPayload.length % 4)) % 4);
    const data = JSON.parse(atob(paddedPayload));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch (_) {
    return null;
  }
}

function renderLoginPage() {
  return `<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0">
  <title>Connexion • Calendrier Éditorial 2027</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Archivo+Black&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-dark: #0c0b1d;
      --bg-panel: #14132b;
      --bg-cell: #191836;
      --border-strong: rgba(255, 255, 255, 0.35);
      --text-white: #ffffff;
      --text-muted: #c2c2dc;
      --banner-pink: #d982ff;
      --cta-blue: #3b6ef6;
      --cta-blue-hover: #295ae0;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100dvh;
      background:
        radial-gradient(circle at 18% 18%, rgba(217, 130, 255, 0.16), transparent 42%),
        radial-gradient(circle at 82% 78%, rgba(59, 110, 246, 0.22), transparent 45%),
        var(--bg-dark);
      color: var(--text-white);
      font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
      display: flex;
      flex-direction: column;
    }
    .top-banner {
      background-color: var(--banner-pink);
      color: #11101d;
      text-align: center;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      padding: 0.28rem 0.75rem;
    }
    .auth-wrap {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1.25rem;
    }
    .auth-card {
      width: 100%;
      max-width: 410px;
      background: var(--bg-panel);
      border: 1px solid var(--border-strong);
      border-radius: 16px;
      padding: 1.7rem 1.55rem;
      box-shadow: 0 22px 55px rgba(0, 0, 0, 0.55);
    }
    .auth-badge {
      display: inline-block;
      background: rgba(217, 130, 255, 0.16);
      color: var(--banner-pink);
      border: 1px solid rgba(217, 130, 255, 0.4);
      border-radius: 999px;
      font-size: 0.64rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      padding: 0.22rem 0.65rem;
      margin-bottom: 0.75rem;
    }
    h1 {
      font-family: 'Archivo Black', sans-serif;
      font-size: 1.35rem;
      letter-spacing: -0.01em;
      margin-bottom: 0.35rem;
      text-transform: uppercase;
    }
    .subtitle {
      font-size: 0.8rem;
      color: var(--text-muted);
      line-height: 1.4;
      margin-bottom: 1.2rem;
    }
    label {
      display: block;
      font-size: 0.76rem;
      font-weight: 600;
      margin-bottom: 0.35rem;
      margin-top: 0.75rem;
    }
    label:first-of-type { margin-top: 0; }
    input {
      width: 100%;
      background: var(--bg-cell);
      border: 1px solid var(--border-strong);
      border-radius: 10px;
      padding: 0.64rem 0.82rem;
      color: var(--text-white);
      font-family: inherit;
      font-size: 0.88rem;
    }
    input:focus {
      outline: none;
      border-color: var(--cta-blue);
    }
    .error-msg {
      min-height: 1.15rem;
      margin-top: 0.65rem;
      font-size: 0.76rem;
      font-weight: 600;
      color: #fca5a5;
    }
    button {
      width: 100%;
      margin-top: 0.45rem;
      background: var(--cta-blue);
      color: var(--text-white);
      border: none;
      border-radius: 10px;
      padding: 0.7rem 1rem;
      font-family: inherit;
      font-weight: 700;
      font-size: 0.86rem;
      cursor: pointer;
      transition: background 0.15s;
    }
    button:hover { background: var(--cta-blue-hover); }
    button:disabled { opacity: 0.65; cursor: wait; }
  </style>
</head>
<body>
  <div class="top-banner">ACCÈS PRIVÉ • CALENDRIER ÉDITORIAL 2027</div>
  <div class="auth-wrap">
    <div class="auth-card">
      <div class="auth-badge">ESPACE SÉCURISÉ</div>
      <h1>CONNEXION</h1>
      <p class="subtitle">Entrez votre nom d'utilisateur et votre mot de passe pour accéder au planning.</p>
      <form id="loginForm">
        <label for="username">Nom d'utilisateur</label>
        <input type="text" id="username" name="username" autocomplete="username" placeholder="Votre identifiant" required>

        <label for="password">Mot de passe</label>
        <input type="password" id="password" name="password" autocomplete="current-password" placeholder="••••••••••••" required>

        <p class="error-msg" id="errorMsg" role="alert"></p>
        <button type="submit" id="submitBtn">Se connecter</button>
      </form>
    </div>
  </div>
  <script>
    const form = document.getElementById('loginForm');
    const errorMsg = document.getElementById('errorMsg');
    const submitBtn = document.getElementById('submitBtn');

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errorMsg.textContent = '';
      submitBtn.disabled = true;
      submitBtn.textContent = 'Vérification...';

      try {
        const res = await fetch('/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify({
            username: document.getElementById('username').value.trim(),
            password: document.getElementById('password').value
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          errorMsg.textContent = data.error || 'Identifiant ou mot de passe incorrect.';
          submitBtn.disabled = false;
          submitBtn.textContent = 'Se connecter';
          return;
        }
        window.location.reload();
      } catch (_) {
        errorMsg.textContent = 'Erreur de connexion au serveur.';
        submitBtn.disabled = false;
        submitBtn.textContent = 'Se connecter';
      }
    });
  </script>
</body>
</html>`;
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);

  if (url.pathname === '/api/login' || url.pathname === '/api/logout') {
    return next();
  }

  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(/(?:^|;\s*)edito_session=([^;]+)/);
  const token = match ? decodeURIComponent(match[1]) : null;
  const session = env.AUTH_SECRET ? await verifyToken(token, env.AUTH_SECRET) : null;

  if (!session) {
    return new Response(renderLoginPage(), {
      status: 401,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store'
      }
    });
  }

  const response = await next();
  const newHeaders = new Headers(response.headers);
  newHeaders.set('Cache-Control', 'private, no-store');
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders
  });
}