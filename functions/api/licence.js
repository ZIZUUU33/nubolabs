// Nubo Labs · Cloudflare Pages Function: /api/licence?session_id=cs_...
// After a Stripe payment, the "thanks" page asks here for the Nubo 4K key.
// It checks the payment with Stripe, then signs a key (Ed25519). The same payment always gives the same key.
// Secrets (Cloudflare > nubolabs > Settings > Variables, type "Secret"):
//   STRIPE_KEY = Stripe restricted key (read access to Checkout Sessions)
//   N4K_SIGN   = Nubo 4K signing key (PKCS8, base64)
//   N4K_LINK   = (optional) the Stripe Payment Link id plink_..., to refuse other products
const A = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
function b32(bytes) {
  let bits = 0, val = 0, out = '';
  for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += A[(val << (5 - bits)) & 31];
  return 'N4K-' + out.match(/.{1,8}/g).join('-');
}
export async function onRequestGet({ request, env }) {
  const sid = new URL(request.url).searchParams.get('session_id') || '';
  if (!/^cs_(test|live)_[A-Za-z0-9]{10,200}$/.test(sid)) return json({ error: 'Lien de paiement invalide.' }, 400);
  if (!env.STRIPE_KEY || !env.N4K_SIGN) return json({ error: 'Le site n’est pas encore prêt. Écris à nubolabs.fr@gmail.com.' }, 503);
  const r = await fetch('https://api.stripe.com/v1/checkout/sessions/' + encodeURIComponent(sid), { headers: { Authorization: 'Bearer ' + env.STRIPE_KEY } });
  const s = await r.json().catch(() => ({}));
  if (!r.ok) return json({ error: 'Paiement introuvable.' }, 404);
  if (s.payment_status !== 'paid' && s.payment_status !== 'no_payment_required') return json({ error: 'Le paiement n’est pas encore validé. Réessaie dans une minute.' }, 402);
  if (env.N4K_LINK && s.payment_link !== env.N4K_LINK) return json({ error: 'Ce paiement ne concerne pas Nubo 4K.' }, 403);
  const id = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('nubo4k:' + sid))).slice(0, 6);
  const pk = Uint8Array.from(atob(env.N4K_SIGN), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', pk, { name: 'Ed25519' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, new Uint8Array([...new TextEncoder().encode('N4K1'), ...id])));
  return json({ key: b32(new Uint8Array([...id, ...sig])), email: (s.customer_details && s.customer_details.email) || '' });
}
