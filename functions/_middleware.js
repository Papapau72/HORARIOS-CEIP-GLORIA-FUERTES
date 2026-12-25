// Acceso con contraseña comprobado en el SERVIDOR: sin sesión no se entrega ni la página ni los datos.
// Necesita el secreto CLAVE del proyecto de Cloudflare Pages, con el formato  iteraciones$sal$huella  (PBKDF2-SHA256).
// Para crearlo o cambiar la contraseña:  node tools/horarios_clave.js  (carpeta web-ceip-recursos, en el Mac de Jefatura).
// Al cambiar la contraseña se cierran todas las sesiones abiertas.
const DIAS = 7, NOMBRE = '__Host-gfh', MAX = 10, VENTANA = 900;
const enc = new TextEncoder();
const b64 = u => btoa(String.fromCharCode(...new Uint8Array(u)));
const un = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const igual = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };

async function firma(env, exp) {
  const k = await crypto.subtle.importKey('raw', enc.encode('sesion|' + env.CLAVE), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(await crypto.subtle.sign('HMAC', k, enc.encode(String(exp)))).replace(/=+$/, '');
}
async function claveBuena(env, clave) {
  const [it, sal, huella] = env.CLAVE.split('$');
  const k = await crypto.subtle.importKey('raw', enc.encode(clave.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return igual(b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: un(sal), iterations: +it }, k, 256)), huella);
}
async function conSesion(env, request) {
  const m = new RegExp('(?:^|;\\s*)' + NOMBRE + '=(\\d+)\\.([^;]+)').exec(request.headers.get('cookie') || '');
  return !!m && +m[1] > Date.now() && igual(m[2], await firma(env, m[1]));
}
const SEG = { 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff' };
function pagina(aviso, estado) {
  return new Response(`<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Horarios · Acceso</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#1a6b45;font:17px/1.45 system-ui,sans-serif;color:#0b1f14;padding:20px}form{background:#fff;border-radius:18px;padding:34px 30px;width:100%;max-width:380px}h1{font-size:1.45rem;line-height:1.2;margin:0 0 4px;color:#0f4a28}p{margin:0 0 20px;color:#4a5a50}label{display:block;font-weight:700;margin-bottom:6px}input,button{font:inherit;width:100%;min-height:50px;border-radius:12px;padding:0 14px}input{border:1.5px solid #7d9a88}button{margin-top:14px;border:0;background:#0f4a28;color:#fff;font-weight:700;cursor:pointer}:focus-visible{outline:3px solid #c98a00;outline-offset:2px}.a{background:#fde8e8;color:#8a1010;border-radius:12px;padding:12px 14px;margin:0 0 16px}</style></head><body><form method="post" action="/entrar"><h1>Horarios del profesorado</h1><p>CEIP Gloria Fuertes. Solo para el equipo docente.</p>${aviso ? `<p class="a" role="alert">${aviso}</p>` : ''}<label for="c">Contraseña</label><input id="c" name="clave" type="password" autocomplete="current-password" required autofocus><button>Entrar</button></form></body></html>`,
    { status: estado, headers: { ...SEG, 'content-type': 'text/html; charset=utf-8' } });
}
const ir = cookie => new Response(null, { status: 303, headers: { ...SEG, location: '/', 'set-cookie': `${NOMBRE}=${cookie}; Path=/; HttpOnly; Secure; SameSite=Strict` } });

export async function onRequest({ request, env, next }) {
  const ruta = new URL(request.url).pathname, api = ruta.startsWith('/api/');
  if (!env.CLAVE || env.CLAVE.split('$').length !== 3) return api ? new Response('{"error":"Falta configurar el acceso"}', { status: 503, headers: SEG }) : pagina('Falta configurar el acceso. Avisa a Jefatura de Estudios.', 503);
  if (ruta === '/salir') return ir('0; Max-Age=0');
  if (ruta === '/entrar' && request.method === 'POST') {
    const ip = 'intentos:' + (request.headers.get('cf-connecting-ip') || '?'), n = env.HORARIO_KV ? +(await env.HORARIO_KV.get(ip) || 0) : 0;
    if (n >= MAX) return pagina('Demasiados intentos. Espera 15 minutos.', 429);
    let clave = ''; try { clave = String((await request.formData()).get('clave') || '').slice(0, 200); } catch (e) { /* formulario no válido */ }
    if (!clave || !(await claveBuena(env, clave))) {
      if (env.HORARIO_KV) await env.HORARIO_KV.put(ip, String(n + 1), { expirationTtl: VENTANA });
      return pagina('La contraseña no es correcta.', 401);
    }
    const exp = Date.now() + DIAS * 864e5;
    return ir(`${exp}.${await firma(env, exp)}; Max-Age=${DIAS * 86400}`);
  }
  if (!(await conSesion(env, request))) return api ? new Response('{"error":"Sesión caducada"}', { status: 401, headers: { ...SEG, 'content-type': 'application/json; charset=utf-8' } }) : pagina('', 401);
  const r = await next(), s = new Response(r.body, r);
  Object.entries(SEG).forEach(([k, v]) => s.headers.set(k, v));
  return s;
}
