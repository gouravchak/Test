/* Koyel's Collection — shared store (auth, cart, api) + customer shop page logic */

const API = {
  async req(path, opts = {}) {
    const token = localStorage.getItem('ruposhi_token');
    const res = await fetch(path, {
      ...opts,
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(opts.headers || {}) },
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  },
  get: (p) => API.req(p),
  post: (p, body) => API.req(p, { method: 'POST', body }),
  put: (p, body) => API.req(p, { method: 'PUT', body }),
  del: (p) => API.req(p, { method: 'DELETE' }),
};

const Auth = {
  token: () => localStorage.getItem('ruposhi_token'),
  user: () => JSON.parse(localStorage.getItem('ruposhi_user') || 'null'),
  save: (token, user) => { localStorage.setItem('ruposhi_token', token); localStorage.setItem('ruposhi_user', JSON.stringify(user)); },
  clear: () => { localStorage.removeItem('ruposhi_token'); localStorage.removeItem('ruposhi_user'); },
  isAdmin: () => !!Auth.user()?.is_admin,
};

const Cart = {
  key: 'ruposhi_cart',
  all: () => JSON.parse(localStorage.getItem(Cart.key) || '[]'),
  save: (items) => localStorage.setItem(Cart.key, JSON.stringify(items)),
  add: (product, size, qty = 1) => {
    const items = Cart.all();
    const found = items.find((i) => i.product_id === product.id && i.size === size);
    if (found) found.quantity += qty;
    else items.push({ product_id: product.id, name: product.name, size, quantity: qty, price: product.price, image: product.image });
    Cart.save(items);
    onCartChanged?.();
  },
  setQty: (idx, qty) => {
    const items = Cart.all();
    if (qty <= 0) items.splice(idx, 1); else items[idx].quantity = qty;
    Cart.save(items);
    onCartChanged?.();
  },
  remove: (idx) => { const items = Cart.all(); items.splice(idx, 1); Cart.save(items); onCartChanged?.(); },
  clear: () => { Cart.save([]); onCartChanged?.(); },
  count: () => Cart.all().reduce((n, i) => n + i.quantity, 0),
  total: () => Cart.all().reduce((n, i) => n + i.price * i.quantity, 0),
};

const money = (n) => `₹${Number(n).toLocaleString('en-IN', { minimumFractionDigits: 0 })}`;
const $ = (sel, el = document) => el.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let onCartChanged = null;
let waNumber = '919800000000';

let commonInit = null;
function initCommon() {
  if (!commonInit) commonInit = (async () => {
    try { waNumber = (await API.get('/api/config')).whatsappNumber || waNumber; } catch { /* keep default */ }
    document.querySelectorAll('[data-wa]').forEach((a) => {
      a.href = `https://wa.me/${waNumber}`;
      a.target = '_blank'; a.rel = 'noopener';
    });
    const u = Auth.user();
    const chip = $('#auth-chip');
    if (u) {
      if (chip) { chip.hidden = false; $('#auth-chip-name').textContent = `Hi, ${u.name.split(' ')[0]}`; }
      const sb = $('#signin-btn'); if (sb) sb.style.display = 'none';
    }
    const lb = $('#logout-btn');
    lb?.addEventListener('click', () => { Auth.clear(); location.href = '/'; });
  })();
  return commonInit;
}

/* ============ Shop page ============ */
let activeCategory = 'all';
let searchTimer = null;

async function loadProducts() {
  const grid = $('#product-grid');
  grid.innerHTML = '<p style="color:var(--ink-soft)">Loading the collection…</p>';
  const [products, cats] = await Promise.all([
    API.get(`/api/products?category=${encodeURIComponent(activeCategory)}${$('#search').value ? `&search=${encodeURIComponent($('#search').value)}` : ''}`),
    API.get('/api/products/categories'),
  ]);
  renderChips(cats);
  grid.innerHTML = products.length ? products.map(cardHTML).join('') :
    '<p style="color:var(--ink-soft);grid-column:1/-1">Nothing in this section yet. Try another category or check back soon.</p>';
  $('#count-note').textContent = `${products.length} garment${products.length === 1 ? '' : 's'}${activeCategory !== 'all' ? ` in ${activeCategory}` : ''}`;
  bindCards();
}

function cardHTML(p) {
  const sizes = (p.sizes || '').split(',').map((s) => s.trim()).filter(Boolean);
  const out = p.stock <= 0;
  return `
  <article class="product-card ${out ? 'out-of-stock' : ''}" data-id="${esc(p.id)}">
    <div class="product-media">
      ${p.image ? `<img src="${esc(p.image)}" alt="${esc(p.name)}" loading="lazy" onerror="this.style.display='none'" />` : '<div style="height:100%;display:grid;place-items:center;color:var(--ink-soft);font-family:var(--display);font-style:italic">No photo</div>'}
      <span class="product-cat">${esc(p.category)}</span>
    </div>
    <div class="product-body">
      <h3 class="product-name">${esc(p.name)}</h3>
      ${p.description ? `<p class="product-desc">${esc(p.description)}</p>` : ''}
      <div class="product-foot">
        <span class="product-price">${money(p.price)}</span>
        ${out ? '<span class="badge badge-cancelled">Sold out</span>' : ''}
      </div>
      ${sizes.length ? `<div class="size-pick" role="group" aria-label="Size">${sizes.map((s, i) => `<button class="size-opt ${i === 0 ? 'active' : ''}" data-size="${esc(s)}" ${out ? 'disabled' : ''}>${esc(s)}</button>`).join('')}</div>` : ''}
      ${out ? '' : `<button class="btn btn-sm add-btn" style="align-self:flex-end">Add to cart</button>`}
    </div>
  </article>`;
}

function bindCards() {
  document.querySelectorAll('.size-opt').forEach((b) => b.addEventListener('click', () => {
    const group = b.parentElement;
    group.querySelectorAll('.size-opt').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
  }));
  document.querySelectorAll('.add-btn').forEach((b) => b.addEventListener('click', async () => {
    const card = b.closest('.product-card');
    const p = card.dataset.id;
    const size = card.querySelector('.size-opt.active')?.dataset.size || '';
    const prod = await API.get(`/api/products/${p}`);
    Cart.add(prod, size, 1);
    b.textContent = 'Added ✓';
    setTimeout(() => (b.textContent = 'Add to cart'), 1200);
  }));
}

function renderChips(cats) {
  const wrap = $('#chips');
  wrap.innerHTML = ['all', ...cats].map((c) =>
    `<button class="chip ${c === activeCategory ? 'active' : ''}" data-cat="${esc(c)}">${c === 'all' ? 'All' : esc(c)}</button>`).join('');
  wrap.querySelectorAll('.chip').forEach((b) => b.addEventListener('click', () => {
    activeCategory = b.dataset.cat;
    wrap.querySelectorAll('.chip').forEach((x) => x.classList.toggle('active', x === b));
    loadProducts();
  }));
}

function initCartUI() {
  const drawer = $('#cart-drawer'), veil = $('#drawer-veil');
  const open = (o) => {
    drawer.classList.toggle('open', o); veil.classList.toggle('open', o);
    drawer.setAttribute('aria-hidden', String(!o));
    document.body.style.overflow = o ? 'hidden' : '';
    if (o) renderCart();
  };
  $('#cart-toggle').addEventListener('click', () => open(true));
  $('#cart-close').addEventListener('click', () => open(false));
  veil.addEventListener('click', () => open(false));
  document.addEventListener('keydown', (e) => e.key === 'Escape' && open(false));

  $('#checkout-btn').addEventListener('click', () => {
    const u = Auth.user();
    if (!u) { open(false); location.href = '/auth.html?next=checkout'; return; }
    $('#checkout-veil').classList.add('open');
    if (!$('#co-name').value) $('#co-name').value = u.name;
    if (!$('#co-phone').value) $('#co-phone').value = u.phone || '';
    if (!$('#co-email').value) $('#co-email').value = u.email || '';
  });
  $('#co-close').addEventListener('click', closeCheckout);
  $('#checkout-veil').addEventListener('click', (e) => e.target.id === 'checkout-veil' && closeCheckout());

  $('#checkout-form').addEventListener('submit', submitOrder);
  $('#co-continue').addEventListener('click', () => { closeCheckout(); open(true); });
}

function closeCheckout() {
  $('#checkout-veil').classList.remove('open');
  $('#co-form-wrap').hidden = false;
  $('#co-success').hidden = true;
  $('#checkout-form').reset();
  $('#co-error').hidden = true;
}

async function submitOrder(e) {
  e.preventDefault();
  const err = $('#co-error');
  err.hidden = true;
  const body = {
    items: Cart.all(),
    customer_name: $('#co-name').value.trim(),
    customer_phone: $('#co-phone').value.trim(),
    customer_email: $('#co-email').value.trim(),
    customer_address: $('#co-addr').value.trim(),
    notes: $('#co-notes').value.trim(),
  };
  if (!body.customer_name || !body.customer_phone || !body.customer_address) {
    err.textContent = 'Please fill in your name, phone and delivery address.';
    err.hidden = false; return;
  }
  try {
    const btn = $('#co-submit');
    btn.disabled = true; btn.textContent = 'Placing order…';
    const r = await API.post('/api/orders', body);
    Cart.clear();
    $('#co-form-wrap').hidden = true;
    $('#co-success').hidden = false;
    $('#co-order-id').textContent = `Order #${r.order_id} · ${money(r.total)}`;
    $('#co-steps').innerHTML = `
      <ol style="padding-left:18px;margin:0">
        <li><span class="n">Tap the button below</span> — it opens WhatsApp with your order pre-filled.</li>
        <li><span class="n">Send it to us</span> — we check the amount and confirm your payment personally.</li>
        <li><span class="n">We dispatch</span> — within 2 days of confirmation. Track status in <a href="/account.html">My orders</a>.</li>
      </ol>`;
    $('#co-wa').href = r.payment.wa_link;
    $('#co-orders').href = '/account.html';
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
  } finally {
    const btn = $('#co-submit');
    btn.disabled = false; btn.textContent = 'Place order';
  }
}

function renderCart() {
  const items = Cart.all();
  const wrap = $('#cart-items'), foot = $('#cart-foot');
  if (!items.length) {
    wrap.innerHTML = `<div class="cart-empty"><div class="big">Your cart is empty</div>Add something from the collection.</div>`;
    foot.hidden = true;
  } else {
    wrap.innerHTML = items.map((i, idx) => `
      <div class="cart-line">
        <img src="${esc(i.image)}" alt="" onerror="this.style.background='var(--paper-deep)'" />
        <div>
          <div class="cl-name">${esc(i.name)}</div>
          <div class="cl-meta">${esc(i.size) ? `Size ${esc(i.size)} · ` : ''}${money(i.price)} each</div>
          <div class="qty-row">
            <button class="qty-btn" data-act="dec" data-idx="${idx}" aria-label="Decrease">−</button>
            <span>${i.quantity}</span>
            <button class="qty-btn" data-act="inc" data-idx="${idx}" aria-label="Increase">+</button>
            <button class="cl-remove" data-act="rm" data-idx="${idx}">Remove</button>
          </div>
        </div>
        <div class="cl-price">${money(i.price * i.quantity)}</div>
      </div>`).join('');
    foot.hidden = false;
    $('#cart-total').textContent = money(Cart.total());
    wrap.querySelectorAll('[data-act]').forEach((b) => b.addEventListener('click', () => {
      const idx = Number(b.dataset.idx);
      if (b.dataset.act === 'inc') Cart.setQty(idx, items[idx].quantity + 1);
      else if (b.dataset.act === 'dec') Cart.setQty(idx, items[idx].quantity - 1);
      else Cart.remove(idx);
      renderCart();
    }));
  }
}

function initShop() {
  onCartChanged = () => {
    $('#cart-count').textContent = Cart.count();
    renderCart();
  };
  $('#cart-count').textContent = Cart.count();
  loadProducts().catch((e) => ($('#product-grid').innerHTML = `<p class="notice notice-error">${esc(e.message)}</p>`));
  $('#search').addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadProducts, 350); });
  document.querySelectorAll('[data-cat]').forEach((a) => {
    a.addEventListener('click', (ev) => {
      if (a.closest('.chips')) return;
      ev.preventDefault();
      activeCategory = a.dataset.cat || 'all';
      renderChipsActive();
      loadProducts();
      location.hash = 'shop';
    });
  });
  function renderChipsActive() {
    document.querySelectorAll('#chips .chip').forEach((x) => x.classList.toggle('active', x.dataset.cat === activeCategory));
  }
  initCartUI();
}

/* Every page that loads app.js gets the shared chrome; the shop page also boots its product grid */
document.addEventListener('DOMContentLoaded', () => {
  initCommon();
  if ($('#product-grid')) initShop();
});
