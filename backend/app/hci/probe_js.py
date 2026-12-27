"""In-page measurement script (read-only: it never clicks, types or submits; it only reads layout/computed style and
calls element.getBoundingClientRect / document.elementFromPoint). Returns plain JSON consumed by hci/checks.py."""

PROBE_JS = r"""
(opts) => {
  const MAX = opts.max || 700;
  const vw = window.innerWidth, vh = window.innerHeight;
  const de = document.documentElement;
  const sx = window.scrollX, sy = window.scrollY;
  const SKIP = new Set(['SCRIPT','STYLE','NOSCRIPT','TEMPLATE','HEAD','META','LINK','TITLE','BR','HR','COL','COLGROUP','PATH','DEFS','G']);
  const INTERACTIVE_ROLES = new Set(['button','link','tab','menuitem','checkbox','radio','switch','option','textbox','combobox','slider','searchbox']);
  const OVERLAY_ROLES = new Set(['dialog','alertdialog','tooltip','menu','listbox','status','alert','log']);
  const DLG = 'dialog,[role=dialog],[role=alertdialog],[aria-modal=true],[popover],[role=tooltip],[role=menu],[role=listbox]';
  const parseColor = (s) => {
    if (!s) return null;
    const m = s.match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const p = m[1].split(/[ ,\/]+/).filter(Boolean).map(Number);
    if (p.length < 3 || p.some(isNaN)) return null;
    return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
  };
  const blend = (fg, bg) => { const a = fg[3]; return [fg[0]*a+bg[0]*(1-a), fg[1]*a+bg[1]*(1-a), fg[2]*a+bg[2]*(1-a), 1]; };
  const effBg = (el) => {
    const layers = []; let unknown = false, opaque = false;
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      const cs = getComputedStyle(n);
      const c = parseColor(cs.backgroundColor);
      if (c && c[3] > 0) { layers.push(c); if (c[3] >= 1) { opaque = true; break; } }
      if (cs.backgroundImage && cs.backgroundImage !== 'none') { unknown = true; break; }
    }
    if (unknown) return {bg: null, unknown: true};
    let base = [255,255,255,1];
    for (let i = layers.length - 1; i >= 0; i--) base = blend(layers[i], base);
    return {bg: base.slice(0,3).map(Math.round), unknown: false};
  };
  const cum = (el) => { let o = 1; for (let n = el; n && n.nodeType === 1; n = n.parentElement) o *= parseFloat(getComputedStyle(n).opacity || '1'); return o; };
  const textOf = (el) => { let t = ''; for (const c of el.childNodes) if (c.nodeType === 3) t += c.nodeValue; return t.replace(/\s+/g, ' ').trim(); };
  const labelsOf = (el) => { try { return el.labels ? Array.from(el.labels).map(l => l.textContent.trim()).join(' ').trim() : ''; } catch (e) { return ''; } };
  const nameOf = (el) => {
    const al = el.getAttribute('aria-label'); if (al && al.trim()) return al.trim();
    const lb = el.getAttribute('aria-labelledby');
    if (lb) { const t = lb.split(/\s+/).map(id => { const n = document.getElementById(id); return n ? n.textContent.trim() : ''; }).join(' ').trim(); if (t) return t; }
    const tag = el.tagName;
    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
      const l = labelsOf(el); if (l) return l;
      if (['submit','button','reset'].includes((el.type||'').toLowerCase()) && el.value) return el.value;
    }
    if (tag === 'IMG') { return (el.getAttribute('alt') || '').trim(); }
    const txt = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
    if (txt) return txt.slice(0, 80);
    const img = el.querySelector('img[alt]'); if (img && img.alt.trim()) return img.alt.trim();
    const svgt = el.querySelector('svg title'); if (svgt && svgt.textContent.trim()) return svgt.textContent.trim();
    const t = el.getAttribute('title'); if (t && t.trim()) return t.trim();
    return '';
  };
  const selOf = (el) => {
    let s = el.tagName.toLowerCase();
    if (el.id) s += '#' + el.id;
    const cl = (el.getAttribute('class') || '').split(/\s+/).filter(Boolean).slice(0, 3);
    if (cl.length) s += '.' + cl.join('.');
    return s.slice(0, 120);
  };
  const isInteractive = (el, cs) => {
    const tag = el.tagName;
    if (tag === 'A') return el.hasAttribute('href');
    if (tag === 'BUTTON' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'SUMMARY') return true;
    if (tag === 'INPUT') return (el.type || '').toLowerCase() !== 'hidden';
    const role = (el.getAttribute('role') || '').toLowerCase();
    if (INTERACTIVE_ROLES.has(role)) return true;
    const ti = el.getAttribute('tabindex'); return ti !== null && parseInt(ti, 10) >= 0;
  };
  const sig = (el) => { const c = getComputedStyle(el); return [c.outlineStyle, c.outlineWidth, c.outlineColor, c.boxShadow, c.borderTopColor, c.borderTopWidth, c.backgroundColor, c.color, c.textDecorationLine].join('|'); };

  const doc = {
    innerW: vw, innerH: vh, scrollW: de.scrollWidth, scrollH: de.scrollHeight, clientW: de.clientWidth,
    bodyScrollW: document.body ? document.body.scrollWidth : 0,
    viewportMeta: (document.querySelector('meta[name=viewport]') || {}).content || null,
    title: (document.title || '').trim(), lang: de.getAttribute('lang') || null,
    url: location.href, dpr: window.devicePixelRatio,
  };

  const all = Array.from(document.body ? document.body.querySelectorAll('*') : []);
  const elements = []; const idOf = new Map(); let n = 0;
  all.forEach((el, i) => { el.__hci = i; });
  for (const el of all) {
    if (elements.length >= MAX) break;
    if (SKIP.has(el.tagName) || el.closest('svg') && el.tagName !== 'SVG') continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') continue;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) continue;
    const own = textOf(el);
    const inter = isInteractive(el, cs);
    const role = (el.getAttribute('role') || '').toLowerCase();
    const media = ['IMG','VIDEO','CANVAS','SVG','PICTURE','IFRAME'].includes(el.tagName.toUpperCase());
    const ovx = cs.overflowX, ovy = cs.overflowY;
    const clips = ['hidden','clip','auto','scroll'].includes(ovx) || ['hidden','clip','auto','scroll'].includes(ovy);
    const pos = cs.position;
    const keep = own || inter || media || clips || pos === 'fixed' || pos === 'sticky' || OVERLAY_ROLES.has(role) || r.right > (opts.specW || vw) + 2 ||
      /^(NAV|HEADER|MAIN|H[1-6]|LABEL|FORM|FOOTER|ASIDE)$/.test(el.tagName);
    if (!keep) continue;
    // ancestor walk: clip rectangle, flags
    let clip = {l: -1e9, t: -1e9, r: 1e9, b: 1e9}, clippedX = false, inFixed = false, inDialog = false, ariaHidden = false;
    const anc = [];
    for (let p = el.parentElement; p && p !== document.documentElement; p = p.parentElement) {
      if (anc.length < 40 && p.__hci !== undefined) anc.push(p.__hci);
      const pc = getComputedStyle(p);
      if (p !== document.body) {
        if (['hidden','clip','auto','scroll'].includes(pc.overflowX) || ['hidden','clip','auto','scroll'].includes(pc.overflowY)) {
          const pr = p.getBoundingClientRect();
          clip = {l: Math.max(clip.l, pr.left), t: Math.max(clip.t, pr.top), r: Math.min(clip.r, pr.right), b: Math.min(clip.b, pr.bottom)};
          if (['hidden','clip','auto','scroll'].includes(pc.overflowX)) clippedX = true;
        }
      }
      if (pc.position === 'fixed' || pc.position === 'sticky') inFixed = true;
    }
    inDialog = !!el.closest(DLG); ariaHidden = !!el.closest('[aria-hidden=true],[inert]');
    const vl = Math.max(r.left, clip.l), vt = Math.max(r.top, clip.t), vr = Math.min(r.right, clip.r), vb = Math.min(r.bottom, clip.b);
    let trect = null;
    if (own) {
      const rg = document.createRange(); let l = 1e9, t = 1e9, rr = -1e9, bb = -1e9;
      for (const c of el.childNodes) if (c.nodeType === 3 && c.nodeValue.trim()) {
        rg.selectNodeContents(c);
        for (const q of rg.getClientRects()) if (q.width > 0 && q.height > 0) { l = Math.min(l, q.left); t = Math.min(t, q.top); rr = Math.max(rr, q.right); bb = Math.max(bb, q.bottom); }
      }
      if (rr > l && bb > t) trect = {l: l, t: t, r: rr, b: bb};
    }
    const bgInfo = (own || inter) ? effBg(el) : {bg: null, unknown: false};
    const fg = parseColor(cs.color);
    let occ = null;
    if (inter && cs.pointerEvents !== 'none') {
      const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      if (cx >= 0 && cy >= 0 && cx < vw && cy < vh) {
        const hit = document.elementFromPoint(cx, cy);
        let related = !hit || hit === el || el.contains(hit) || hit.contains(el);
        if (!related && el.labels && Array.from(el.labels).some(l => l === hit || l.contains(hit))) related = true;
        if (!related) {
          const hc = getComputedStyle(hit); let fixed = false;
          for (let q = hit; q && q.nodeType === 1; q = q.parentElement) { const qc = getComputedStyle(q); if (qc.position === 'fixed' || qc.position === 'sticky') { fixed = true; break; } }
          occ = {sel: selOf(hit), tag: hit.tagName.toLowerCase(), role: (hit.getAttribute('role') || ''), position: hc.position,
                 fixed: fixed, modal: !!hit.closest(DLG), textLen: (hit.innerText || '').trim().length,
                 hasControls: !!hit.querySelector('a[href],button,input,select,textarea'), pe: hc.pointerEvents};
        }
      }
    }
    const rec = {
      i: el.__hci, tag: el.tagName.toLowerCase(), role, sel: selOf(el), text: own.slice(0, 100), textLen: own.length,
      name: (inter || el.tagName === 'IMG') ? nameOf(el).slice(0, 80) : undefined,
      box: {x: r.left + sx, y: r.top + sy, w: r.width, h: r.height, l: r.left, t: r.top},
      vis: {l: vl, t: vt, r: vr, b: vb, empty: (vr <= vl || vb <= vt)},
      onscreen: !(r.right <= 0 || r.bottom <= 0) && !(vr <= vl || vb <= vt),
      interactive: inter, media: media, disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
      type: el.tagName === 'INPUT' ? (el.type || 'text').toLowerCase() : undefined,
      style: {
        fs: parseFloat(cs.fontSize), fw: parseInt(cs.fontWeight, 10) || 400, ff: cs.fontFamily.split(',')[0].replace(/["']/g, '').trim(),
        lh: cs.lineHeight, fg: fg, op: cum(el), bg: bgInfo.bg, bgUnknown: bgInfo.unknown, pos: pos, z: cs.zIndex,
        ox: ovx, oy: ovy, to: cs.textOverflow, ws: cs.whiteSpace, clamp: cs.webkitLineClamp || 'none',
        pe: cs.pointerEvents, cursor: cs.cursor, radius: cs.borderTopLeftRadius, pad: cs.padding,
        bgc: cs.backgroundColor, bw: cs.borderTopWidth, bc: cs.borderTopColor, td: cs.textDecorationLine, display: cs.display,
      },
      scroll: {sw: el.scrollWidth, cw: el.clientWidth, sh: el.scrollHeight, ch: el.clientHeight},
      anc: anc, inFixed, inDialog, ariaHidden, clippedX,
      inlineLink: el.tagName === 'A' && !!el.parentElement && textOf(el.parentElement).length > own.length + 12 && getComputedStyle(el.parentElement).display !== 'flex',
      occ: occ, trect: trect,
      labelTag: el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA' ? {hasLabel: !!(labelsOf(el) || el.getAttribute('aria-label') || el.getAttribute('aria-labelledby') || el.getAttribute('title')), placeholder: !!el.getAttribute('placeholder'), hidden: (el.type || '') === 'hidden'} : undefined,
    };
    if (inter) { try { el.__hciBase = sig(el); } catch (e) {} }
    elements.push(rec);
  }
  const headings = Array.from(document.querySelectorAll('h1,h2,h3,h4,h5,h6,[role=heading]')).filter(h => { const c = getComputedStyle(h); const r = h.getBoundingClientRect(); return c.display !== 'none' && c.visibility !== 'hidden' && r.width > 0 && r.height > 0; })
    .map(h => ({level: /^H[1-6]$/.test(h.tagName) ? parseInt(h.tagName[1], 10) : parseInt(h.getAttribute('aria-level') || '2', 10), text: (h.textContent || '').trim().slice(0, 60), fs: parseFloat(getComputedStyle(h).fontSize)}));
  const bodyFs = (() => { const p = document.querySelector('p, li, td'); return p ? parseFloat(getComputedStyle(p).fontSize) : parseFloat(getComputedStyle(document.body).fontSize); })();
  const TOGGLE = /(menu|navigation|burger|hamburger|nav-toggle|menu-toggle|toggle)/i;
  const navs = Array.from(document.querySelectorAll('nav,[role=navigation],header')).map(nv => {
    const links = Array.from(nv.querySelectorAll('a[href]')).filter(a => { const c = getComputedStyle(a); const r = a.getBoundingClientRect(); return c.display !== 'none' && c.visibility !== 'hidden' && r.width > 0 && r.height > 0 && r.right > 0 && r.left < vw; });
    const total = nv.querySelectorAll('a[href]').length;
    return {sel: selOf(nv), totalLinks: total, visibleLinks: links.length};
  });
  const toggles = Array.from(document.querySelectorAll('button,[role=button],a,summary,input[type=checkbox],label')).filter(b => {
    const c = getComputedStyle(b); const r = b.getBoundingClientRect();
    if (c.display === 'none' || c.visibility === 'hidden' || r.width <= 0 || r.height <= 0 || r.right <= 0 || r.left >= vw) return false;
    const hint = [b.getAttribute('aria-label'), b.getAttribute('aria-controls'), b.getAttribute('class'), b.id, b.getAttribute('title'), (b.textContent || '').trim().slice(0, 12)].join(' ');
    return b.hasAttribute('aria-expanded') || b.hasAttribute('aria-controls') || b.hasAttribute('aria-haspopup') || TOGGLE.test(hint) || /^[☰≡⋮]$/.test((b.textContent || '').trim());
  }).length;
  return {doc, elements, headings, bodyFs, navs, menuToggleVisible: toggles > 0, truncated: all.length > MAX && elements.length >= MAX};
}
"""

FOCUS_JS = r"""
() => {
  const a = document.activeElement;
  if (!a || a === document.body || a.__hci === undefined) return null;
  const c = getComputedStyle(a);
  const now = [c.outlineStyle, c.outlineWidth, c.outlineColor, c.boxShadow, c.borderTopColor, c.borderTopWidth, c.backgroundColor, c.color, c.textDecorationLine].join('|');
  const r = a.getBoundingClientRect();
  return {i: a.__hci, changed: a.__hciBase !== undefined && a.__hciBase !== now, outline: c.outlineStyle + ' ' + c.outlineWidth,
          visible: r.width > 0 && r.height > 0, tag: a.tagName.toLowerCase()};
}
"""
