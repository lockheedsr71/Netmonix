/* NetMoniX — JS مشترک: WebSocket، toast، فرمت زمان و کمکی‌ها */

// ---------- API ----------
async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `خطای ${res.status}`);
  return data;
}

// ---------- فرمت زمان ----------
const faTime = (ts, withDate = false) => {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const opt = withDate
    ? { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }
    : { hour: '2-digit', minute: '2-digit', second: '2-digit' };
  return new Intl.DateTimeFormat('fa-IR', opt).format(d);
};

const faDate = (ts) => ts
  ? new Intl.DateTimeFormat('fa-IR', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }).format(new Date(ts * 1000))
  : '—';

function faDuration(sec) {
  if (sec == null) return '—';
  if (sec < 60) return `${faNum(sec)} ثانیه`;
  const m = Math.floor(sec / 60), s = sec % 60;
  if (m < 60) return `${faNum(m)} دقیقه${s ? ` و ${faNum(s)} ثانیه` : ''}`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${faNum(h)} ساعت و ${faNum(m % 60)} دقیقه`;
  const d = Math.floor(h / 24);
  return `${faNum(d)} روز و ${faNum(h % 24)} ساعت`;
}

const faNum = (n) => n == null || n === '' ? '—' : Number(n).toLocaleString('fa-IR');
const latStr = (ms) => ms == null ? '—' : `${faNum(Math.round(ms))} ms`;

function esc(s) {
  if (s == null) return '';
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ---------- نشان وضعیت ----------
function stateBadge(state, paused = false) {
  if (paused) return `<span class="badge badge-paused"><span class="dot"></span>مکث</span>`;
  const map = { up: ['badge-up', 'متصل'], down: ['badge-down', 'قطع'], unknown: ['badge-unknown', 'نامشخص'], offline: ['badge-down', 'خارج‌شده'], open: ['badge-up', 'باز'], closed: ['badge-down', 'بسته'] };
  const [cls, label] = map[state] || ['badge-unknown', state || 'نامشخص'];
  return `<span class="badge ${cls}"><span class="dot"></span>${label}</span>`;
}

// ---------- Toast ----------
function toast(msg, kind = 'info', ms = 4000) {
  const box = document.getElementById('toasts');
  if (!box) return;
  const el = document.createElement('div');
  el.className = `toast toast-${kind}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; setTimeout(() => el.remove(), 320); }, ms);
}

// ---------- WebSocket ----------
const wsHandlers = {};
function onWS(type, fn) { (wsHandlers[type] ||= []).push(fn); }

function dispatchWS(msg) {
  (wsHandlers[msg.type] || []).forEach(fn => {
    try { fn(msg); } catch (e) { console.error('WS handler', msg.type, e); }
  });
  document.dispatchEvent(new CustomEvent('ws:' + msg.type, { detail: msg }));
}

function connectWS() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/api/ws`);
  const dot = document.getElementById('ws-dot');
  const label = document.getElementById('ws-label');
  const badge = document.getElementById('live-badge');

  ws.onopen = () => {
    if (dot) { dot.className = 'w-2 h-2 rounded-full bg-ok animate-pulseSoft'; }
    if (label) label.textContent = 'اتصال زنده فعال';
    if (badge) badge.classList.remove('hidden');
  };
  ws.onclose = () => {
    if (dot) dot.className = 'w-2 h-2 rounded-full bg-bad animate-pulseSoft';
    if (label) label.textContent = 'اتصال قطع — تلاش مجدد…';
    if (badge) badge.classList.add('hidden');
    setTimeout(connectWS, 2500);
  };
  ws.onmessage = (ev) => {
    try { dispatchWS(JSON.parse(ev.data)); } catch (e) { console.error('bad ws msg', e); }
  };
  setInterval(() => { if (ws.readyState === WebSocket.OPEN) ws.send('ping'); }, 25000);
  window._ws = ws;
}

// ---------- ساعت ----------
function tickClock() {
  const el = document.getElementById('clock');
  if (el) el.textContent = new Intl.DateTimeFormat('fa-IR', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date());
}

// ---------- سایدبار موبایل ----------
function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  const ov = document.getElementById('overlay');
  sb.classList.toggle('translate-x-full');
  ov.classList.toggle('hidden');
}

// ---------- نشانگر سراسری اسکن‌ها (همه صفحات) ----------
function setIndicator(id, textId, show, text) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.display = show ? 'inline-flex' : 'none';
  if (show && text) document.getElementById(textId).textContent = text;
}

function updateNetScanIndicator(state) {
  setIndicator('global-net-scan', 'global-net-scan-text', !!state?.running,
    `اسکن شبکه — ${faNum(state.done)} از ${faNum(state.total)} (${faNum(state.found)} دستگاه)`);
}

function updatePortScanIndicator(ps) {
  setIndicator('global-port-scan', 'global-port-scan-text', !!ps,
    ps ? `اسکن پورت ${ps.address} — ${faNum(ps.done)} از ${faNum(ps.total)}` : '');
}

async function refreshGlobalScanStatus() {
  try {
    const s = await api('/api/status');
    updateNetScanIndicator(s.scan);
    updatePortScanIndicator((s.port_scans || [])[0]);
  } catch (e) { /* سرور در دسترس نیست — دوره بعد */ }
}

// ---------- اعلان مرورگر + صدا ----------
function bellEnabled() { return localStorage.getItem('nx_bell') === '1'; }

function renderBell() {
  const on = document.getElementById('bell-on');
  const off = document.getElementById('bell-off');
  if (!on || !off) return;
  const enabled = bellEnabled();
  on.classList.toggle('hidden', !enabled);
  off.classList.toggle('hidden', enabled);
}

async function toggleBell() {
  if (bellEnabled()) {
    localStorage.setItem('nx_bell', '0');
    toast('اعلان مرورگر خاموش شد', 'info');
  } else {
    let perm = Notification.permission;
    if (perm === 'default') perm = await Notification.requestPermission();
    if (perm !== 'granted') {
      toast('اجازه اعلان از تنظیمات مرورگر لازم است', 'bad');
      return;
    }
    localStorage.setItem('nx_bell', '1');
    toast('اعلان مرورگر روشن شد — با قطع/وصل مطلع می‌شوید', 'ok');
  }
  renderBell();
}

function beep(frequency = 440, duration = 0.18) {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.value = frequency;
    gain.gain.setValueAtTime(0.15, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + duration);
    osc.connect(gain).connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + duration);
  } catch (e) { /* صدا پشتیبانی نمی‌شود */ }
}

function browserAlert(title, body, isDown) {
  if (!bellEnabled() || typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
  try {
    const n = new Notification(title, { body });
    if (isDown) beep(300, 0.3); else beep(660, 0.15);
    n.onclick = () => { window.focus(); n.close(); };
  } catch (e) { /* ignore */ }
}

async function doLogout() {
  try { await api('/api/logout', { method: 'POST' }); } catch (e) { /* ignore */ }
  location.href = '/login';
}

// به‌روزرسانی زنده از WebSocket — مستقل از صفحه فعلی
onWS('scan_progress', (m) => updateNetScanIndicator({ running: true, done: m.done, total: m.total, found: m.found }));
onWS('scan_done', () => { updateNetScanIndicator(null); refreshGlobalScanStatus(); });
onWS('scan_error', () => { updateNetScanIndicator(null); refreshGlobalScanStatus(); });
onWS('port_result', (m) => updatePortScanIndicator({ address: m.address, done: m.done, total: m.total }));
onWS('port_scan_done', () => { updatePortScanIndicator(null); refreshGlobalScanStatus(); });
onWS('port_scan_error', () => { updatePortScanIndicator(null); refreshGlobalScanStatus(); });

// تغییرات تارگت (ویرایش/حذف/افزودن) — همه صفحات باز به‌روز شوند
onWS('target_updated', (m) => document.dispatchEvent(new CustomEvent('nx:target_updated', { detail: m.target })));
onWS('target_deleted', (m) => document.dispatchEvent(new CustomEvent('nx:target_deleted', { detail: m })));
onWS('target_state', (m) => {
  if (m.transitioned === 'down') browserAlert('🔴 قطع اتصال', `${m.name} (${m.address})`, true);
  else if (m.transitioned === 'up') browserAlert('🟢 بازگشت اتصال', `${m.name} — متصل شد`, false);
});

// ---------- init ----------
document.addEventListener('DOMContentLoaded', () => {
  connectWS();
  tickClock();
  setInterval(tickClock, 1000);
  refreshGlobalScanStatus();
  setInterval(refreshGlobalScanStatus, 4000);  // fallback در صورت قطع WS
  renderBell();
});

// ---------- Chart.js تنظیمات مشترک ----------
Chart.defaults.color = '#94a3b8';
Chart.defaults.font.family = 'Vazirmatn, system-ui';
Chart.defaults.borderColor = 'rgba(148,163,184,.08)';
Chart.defaults.plugins.legend.display = false;

// محور X زمانی: فرمت فارسی وابسته به طول بازه
// بازه کوتاه → ساعت، چندروزه → روز هفته + تاریخ، بلند → تاریخ
// Chart.js v4 callback را با (value, index, ticks) صدا می‌زند؛ value = timestamp
function faTimeTick(spanMs) {
  const days = spanMs / 86400000;
  return (value) => {
    if (value == null || value === '' || isNaN(value)) return '';
    const d = new Date(value);
    if (isNaN(d.getTime())) return '';
    if (days >= 60) return new Intl.DateTimeFormat('fa-IR', { year: '2-digit', month: 'short' }).format(d);
    if (days >= 3) return new Intl.DateTimeFormat('fa-IR', { weekday: 'short', day: 'numeric', month: 'short' }).format(d);
    if (days >= 1) return new Intl.DateTimeFormat('fa-IR', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }).format(d);
    return new Intl.DateTimeFormat('fa-IR', { hour: '2-digit', minute: '2-digit' }).format(d);
  };
}

// کراس‌هیر: خط عمودی روی نزدیک‌ترین نقطه هنگام حرکت ماوس
const crosshairPlugin = {
  id: 'crosshair',
  afterDatasetsDraw(chart) {
    const active = chart.tooltip?._active;
    if (!active || !active.length) return;
    const x = active[0].element.x;
    const { top, bottom } = chart.chartArea;
    const ctx = chart.ctx;
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(x, top);
    ctx.lineTo(x, bottom);
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 3]);
    ctx.strokeStyle = 'rgba(34,211,238,.55)';
    ctx.stroke();
    ctx.restore();
  },
};
Chart.register(crosshairPlugin);

// تعامل یکسان: tooltip روی نزدیک‌ترین نقطه در محور X (حتی بین نقاط)
const HOVER_INTERACTION = { mode: 'nearest', axis: 'x', intersect: false };

// نوار قرمز قطعی: بازه‌های ok_rate<50 به‌صورت مستطیل سراسری ارتفاع نمودار
// تنظیم: plugins.outageSpans = { ranges: [[tsStart, tsEnd], ...] } (ثانیه)
const outageSpansPlugin = {
  id: 'outageSpans',
  beforeDatasetsDraw(chart) {
    const ranges = chart.options.plugins.outageSpans?.ranges || [];
    if (!ranges.length) return;
    const x = chart.scales.x;
    const { top, bottom } = chart.chartArea;
    const ctx = chart.ctx;
    ctx.save();
    for (const [s, e] of ranges) {
      const x1 = x.getPixelForValue(s * 1000) - 3;
      const x2 = x.getPixelForValue(e * 1000) + 3;
      ctx.fillStyle = 'rgba(251,113,133,.16)';
      ctx.fillRect(x1, top, Math.max(3, x2 - x1), bottom - top);
      // لبه‌های باریک قرمز پررنگ برای دید بهتر
      ctx.fillStyle = 'rgba(251,113,133,.5)';
      ctx.fillRect(x1, top, 1.5, bottom - top);
      ctx.fillRect(x2 - 1.5, top, 1.5, bottom - top);
    }
    ctx.restore();
  },
};
Chart.register(outageSpansPlugin);
