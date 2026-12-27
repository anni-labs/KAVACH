// KAVACH — 3D Hardware Shield, Gooey Black Ink, Cobalt Wave & GSAP Motion

const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const isCoarsePointer = window.matchMedia('(pointer: coarse)').matches;
const hasGSAP = Boolean(window.gsap && window.ScrollTrigger);
if (hasGSAP) {
  window.gsap.registerPlugin(window.ScrollTrigger);
  if (!reducedMotion) {
    document.documentElement.classList.add('has-gsap');
  }
}

let lenis = null;

function scrollToTarget(selectorOrEl, onDone) {
  const target = typeof selectorOrEl === 'string' ? document.querySelector(selectorOrEl) : selectorOrEl;
  if (!target) return;
  if (lenis) {
    lenis.scrollTo(target, { offset: -84, duration: 1.15, onComplete: onDone });
  } else {
    target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    if (onDone) setTimeout(onDone, 420);
  }
}

function initPreloader() {
  const preloader = document.getElementById('preloader');
  const countEl = document.getElementById('loader-count');
  if (!preloader) return;

  if (reducedMotion) {
    preloader.remove();
    return;
  }

  const start = performance.now();
  const duration = 650;

  function step(now) {
    const progress = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - progress, 3);
    if (countEl) countEl.textContent = String(Math.round(eased * 100));

    if (progress < 1) {
      requestAnimationFrame(step);
    } else {
      preloader.classList.add('is-done');
      runHeroEntrance();
      setTimeout(() => preloader.remove(), 900);
    }
  }
  requestAnimationFrame(step);
}

function runHeroEntrance() {
  if (!hasGSAP || reducedMotion) return;
  const g = window.gsap;
  g.from('.hero-brand-giant', { y: 45, opacity: 0, duration: 1.0, ease: 'expo.out' });
  g.from('.hero-title .word-mask > span', {
    yPercent: 118,
    rotate: 5,
    duration: 1.05,
    ease: 'expo.out',
    stagger: 0.06
  });
  g.from('.hero-copy .trust-pill, .hero-copy .hero-subtitle, .hero-copy .hero-ctas', {
    y: 24,
    opacity: 0,
    duration: 0.9,
    stagger: 0.08,
    delay: 0.14,
    ease: 'power3.out'
  });
  const isMobile = window.innerWidth <= 760;
  g.from('.floating-alert-card, .floating-scan-card', {
    y: isMobile ? 14 : 36,
    opacity: 0,
    duration: 0.75,
    stagger: isMobile ? 0 : 0.14,
    delay: 0.12,
    ease: 'expo.out',
    clearProps: 'transform'
  });
}

function initSmoothScroll() {
  const progressBar = document.getElementById('scroll-progress');
  const navbar = document.getElementById('navbar');
  const darkSections = ['#family-radar', '#family-guard', '#horizon-footer']
    .map((id) => document.querySelector(id))
    .filter(Boolean);

  if (window.Lenis && !reducedMotion) {
    lenis = new window.Lenis({ lerp: 0.085, wheelMultiplier: 0.95 });
    if (hasGSAP) {
      lenis.on('scroll', window.ScrollTrigger.update);
      window.gsap.ticker.add((time) => lenis.raf(time * 1000));
      window.gsap.ticker.lagSmoothing(0);
    } else {
      const raf = (time) => {
        lenis.raf(time);
        requestAnimationFrame(raf);
      };
      requestAnimationFrame(raf);
    }
  }

  document.querySelectorAll('a[href^="#"]').forEach((link) => {
    link.addEventListener('click', (e) => {
      const href = link.getAttribute('href');
      if (!href || href === '#') return;
      const target = document.querySelector(href);
      if (target) {
        e.preventDefault();
        scrollToTarget(target);
      }
    });
  });

  const onScroll = () => {
    if (progressBar) {
      const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      const ratio = Math.min(1, Math.max(0, window.scrollY / maxScroll));
      progressBar.style.transform = `scaleX(${ratio})`;
    }
    if (navbar) {
      const navH = navbar.offsetHeight || 68;
      const inDark = darkSections.some((sec) => {
        const r = sec.getBoundingClientRect();
        return r.top <= navH && r.bottom >= navH;
      });
      navbar.classList.toggle('on-dark', inDark);
    }
  };
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();
}

function initGooeyInk() {
  const canvas = document.getElementById('fluid-ink-canvas');
  if (!canvas) return;
  if (reducedMotion || isCoarsePointer) {
    if (isCoarsePointer) canvas.style.display = 'none';
    return;
  }
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let w = 0;
  let h = 0;
  const blobs = [];
  let lastPtr = null;
  let idleFrames = 0;
  let t = 0;

  function resize() {
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = Math.max(280, rect.width || canvas.parentElement?.clientWidth || 320);
    h = Math.max(300, rect.height || canvas.parentElement?.clientHeight || 400);
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  resize();
  window.addEventListener('resize', resize);

  for (let i = 0; i < 24; i++) {
    const frac = i / 24;
    blobs.push({
      x: w * 0.25 + frac * (w * 0.56),
      y: h * 0.42 + Math.sin(frac * 4.2) * Math.min(85, h * 0.14),
      r: 22 + Math.sin(frac * Math.PI) * 18,
      life: 0.75 + frac * 0.25
    });
  }

  window.addEventListener('pointermove', (e) => {
    const rect = canvas.getBoundingClientRect();
    if (e.clientY < rect.top || e.clientY > rect.bottom) return;
    idleFrames = 0;
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    if (lastPtr) {
      const dx = x - lastPtr.x;
      const dy = y - lastPtr.y;
      const dist = Math.hypot(dx, dy);
      const count = Math.min(12, Math.max(1, Math.ceil(dist / 10)));
      for (let i = 1; i <= count; i++) {
        blobs.push({
          x: lastPtr.x + (dx * i) / count,
          y: lastPtr.y + (dy * i) / count,
          r: 14 + Math.min(dist, 65) * 0.32,
          life: 1
        });
      }
    }
    lastPtr = { x, y };
  });

  function render() {
    requestAnimationFrame(render);
    if (document.hidden || window.scrollY > h + 160) return;

    ctx.clearRect(0, 0, w, h);
    t += 0.018;
    idleFrames++;

    if (idleFrames > 45) {
      blobs.push({
        x: w * 0.64 + Math.cos(t * 1.15) * (w * 0.19),
        y: h * 0.48 + Math.sin(t * 1.85) * (h * 0.22),
        r: 24,
        life: 1
      });
    }

    if (blobs.length > 260) blobs.splice(0, blobs.length - 260);

    ctx.fillStyle = '#0A0A0B';
    for (let i = blobs.length - 1; i >= 0; i--) {
      const b = blobs[i];
      b.life -= 0.011;
      b.y += 0.35;
      b.r *= 0.988;
      if (b.life <= 0) {
        blobs.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(b.x, b.y, Math.max(1, b.r * b.life * 1.25), 0, Math.PI * 2);
      ctx.fill();
    }
  }
  render();
}

function initHero3DDevice() {
  const canvas = document.getElementById('hero-3d-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let w = 0;
  let h = 0;
  let rotY = -0.32;
  let rotX = 0.14;
  let targetRotY = -0.32;
  let targetRotX = 0.14;
  let dragging = false;
  let dragStart = null;
  let threatPulse = 0;
  let t = 0;

  window.kavach3D = {
    pulseThreat(isCritical = true) {
      threatPulse = isCritical ? 1.0 : 0.35;
    },
    scrollTo: scrollToTarget
  };

  function resize() {
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = Math.max(260, rect.width || 320);
    h = Math.max(280, rect.height || 340);
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  resize();
  window.addEventListener('resize', resize);

  canvas.addEventListener('pointerdown', (e) => {
    dragging = true;
    dragStart = { x: e.clientX, y: e.clientY, ry: targetRotY, rx: targetRotX };
    if (e.pointerType !== 'touch') {
      try { canvas.setPointerCapture?.(e.pointerId); } catch {}
    }
  });
  const stopDrag = () => { dragging = false; };
  window.addEventListener('pointerup', stopDrag);
  window.addEventListener('pointercancel', stopDrag);

  window.addEventListener('pointermove', (e) => {
    if (dragging && dragStart) {
      targetRotY = dragStart.ry + (e.clientX - dragStart.x) * 0.012;
      targetRotX = Math.max(-0.7, Math.min(0.7, dragStart.rx + (e.clientY - dragStart.y) * 0.009));
    } else if (e.pointerType !== 'touch') {
      const rect = canvas.getBoundingClientRect();
      if (e.clientY >= rect.top - 140 && e.clientY <= rect.bottom + 140) {
        const nx = (e.clientX - (rect.left + rect.width / 2)) / (rect.width || 1);
        const ny = (e.clientY - (rect.top + rect.height / 2)) / (rect.height || 1);
        targetRotY = -0.2 + nx * 0.55;
        targetRotX = 0.12 - ny * 0.32;
      }
    }
  });

  function proj3D(x, y, z, rx, ry, scale, cx, cy) {
    const cosY = Math.cos(ry);
    const sinY = Math.sin(ry);
    const x1 = x * cosY - z * sinY;
    const z1 = x * sinY + z * cosY;

    const cosX = Math.cos(rx);
    const sinX = Math.sin(rx);
    const y2 = y * cosX - z1 * sinX;
    const z2 = y * sinX + z1 * cosX;

    const fov = 5.4;
    const factor = fov / (fov + z2);
    return { x: cx + x1 * scale * factor, y: cy + y2 * scale * factor, z: z2 };
  }

  function drawQuad(pts, fill, stroke, lineWidth = 1.2) {
    ctx.beginPath();
    pts.forEach((p, idx) => (idx === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
    ctx.closePath();
    if (fill) {
      ctx.fillStyle = fill;
      ctx.fill();
    }
    if (stroke) {
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lineWidth;
      ctx.stroke();
    }
  }

  function drawBox(x0, y0, z0, x1, y1, z1, rx, ry, scale, cx, cy, style) {
    const corners = [
      [x0, y0, z1], [x1, y0, z1], [x1, y1, z1], [x0, y1, z1],
      [x0, y0, z0], [x1, y0, z0], [x1, y1, z0], [x0, y1, z0]
    ].map(([vx, vy, vz]) => proj3D(vx, vy, vz, rx, ry, scale, cx, cy));

    const quads = [
      { idx: [4, 5, 6, 7], fill: style.back },
      { idx: [0, 1, 5, 4], fill: style.side },
      { idx: [2, 3, 7, 6], fill: style.side },
      { idx: [1, 2, 6, 5], fill: style.side },
      { idx: [0, 3, 7, 4], fill: style.side },
      { idx: [0, 1, 2, 3], fill: style.front }
    ].map((q) => {
      const pts = q.idx.map((i) => corners[i]);
      const avgZ = pts.reduce((s, p) => s + p.z, 0) / 4;
      return { pts, avgZ, fill: q.fill };
    });

    quads.sort((a, b) => b.avgZ - a.avgZ);
    quads.forEach((q) => drawQuad(q.pts, q.fill, style.edge, style.edgeWidth || 1.3));
    return corners;
  }

  function frame() {
    requestAnimationFrame(frame);
    if (document.hidden || window.scrollY > h + 380) return;

    ctx.clearRect(0, 0, w, h);
    t += 0.022;
    if (!dragging && Math.abs(targetRotY - rotY) < 0.01) {
      targetRotY += Math.sin(t * 0.45) * 0.0025;
    }
    rotY += (targetRotY - rotY) * 0.085;
    rotX += (targetRotX - rotX) * 0.085;
    threatPulse = Math.max(0, threatPulse - 0.012);

    const cx = w * 0.5;
    const cy = h * 0.49 + Math.sin(t * 1.4) * 6;
    const scale = Math.min(w, h) * 0.255;

    ctx.save();
    ctx.beginPath();
    ctx.ellipse(cx, cy + scale * 1.72, scale * 0.88, scale * 0.14, 0, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(10, 10, 11, 0.24)';
    ctx.fill();
    ctx.restore();

    drawBox(-0.74, -1.18, -0.05, 0.74, 1.18, 0.04, rotX, rotY, scale, cx, cy, {
      front: 'rgba(14, 16, 22, 0.92)',
      back: 'rgba(8, 10, 14, 0.94)',
      side: 'rgba(22, 26, 36, 0.9)',
      edge: 'rgba(0, 210, 255, 0.45)',
      edgeWidth: 1
    });

    drawBox(-0.22, 0.18, 0.04, 0.22, 0.58, 0.09, rotX, rotY, scale, cx, cy, {
      front: '#1A1E2A',
      back: '#10121A',
      side: '#2C3347',
      edge: '#00D2FF',
      edgeWidth: 1.1
    });

    const screenBg = threatPulse > 0.25 ? '#260808' : '#051A24';
    const screenEdge = threatPulse > 0.25 ? '#FF331F' : '#00D2FF';
    const scrCorners = drawBox(-0.62, -1.04, 0.05, 0.62, -0.06, 0.1, rotX, rotY, scale, cx, cy, {
      front: screenBg,
      back: '#040B10',
      side: '#0F2A36',
      edge: screenEdge,
      edgeWidth: 1.6
    });

    ctx.beginPath();
    for (let s = 0; s <= 22; s++) {
      const f = s / 22;
      const wx = -0.52 + f * 1.04;
      const amp = threatPulse > 0.25 ? 0.19 : 0.11;
      const wy = -0.55 + Math.sin(f * 10 + t * 5) * amp * Math.sin(f * Math.PI);
      const pt = proj3D(wx, wy, 0.11, rotX, rotY, scale, cx, cy);
      if (s === 0) ctx.moveTo(pt.x, pt.y);
      else ctx.lineTo(pt.x, pt.y);
    }
    ctx.strokeStyle = threatPulse > 0.25 ? '#FF4D4D' : '#00FFA3';
    ctx.lineWidth = 2.2;
    ctx.stroke();

    const labelPt = proj3D(0, -0.86, 0.12, rotX, rotY, scale, cx, cy);
    ctx.save();
    ctx.font = '700 11px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.fillStyle = threatPulse > 0.25 ? '#FF8080' : '#00D2FF';
    ctx.fillText(threatPulse > 0.25 ? 'HIGH RISK!' : 'KAVACH // v4.0', labelPt.x, labelPt.y);
    ctx.restore();

    drawBox(-0.56, 0.34, 0.08, -0.22, 0.68, 0.16, rotX, rotY, scale, cx, cy, {
      front: '#D8DCE6',
      back: '#7D8496',
      side: '#A5ACBE',
      edge: '#0A0A0B'
    });
    drawBox(0.24, 0.34, 0.08, 0.44, 0.54, 0.17, rotX, rotY, scale, cx, cy, {
      front: '#0057FF',
      back: '#0036A3',
      side: '#0047D1',
      edge: '#FFFFFF'
    });
    drawBox(0.42, 0.56, 0.08, 0.62, 0.76, 0.17, rotX, rotY, scale, cx, cy, {
      front: '#FF331F',
      back: '#9E1B0E',
      side: '#CC2818',
      edge: '#FFFFFF'
    });

    const shell = drawBox(-0.84, -1.28, -0.18, 0.84, 1.28, 0.2, rotX, rotY, scale, cx, cy, {
      front: 'rgba(255, 255, 255, 0.11)',
      back: 'rgba(10, 12, 18, 0.28)',
      side: 'rgba(180, 220, 255, 0.18)',
      edge: 'rgba(255, 255, 255, 0.68)',
      edgeWidth: 1.6
    });

    if (scrCorners && shell) {
      const g0 = proj3D(-0.78, -1.18, 0.21, rotX, rotY, scale, cx, cy);
      const g1 = proj3D(-0.36, -1.18, 0.21, rotX, rotY, scale, cx, cy);
      const g2 = proj3D(0.55, 1.18, 0.21, rotX, rotY, scale, cx, cy);
      const g3 = proj3D(0.18, 1.18, 0.21, rotX, rotY, scale, cx, cy);
      drawQuad([g0, g1, g2, g3], 'rgba(255, 255, 255, 0.09)', null);
    }

    ctx.beginPath();
    for (let i = 0; i <= 54; i++) {
      const a = (i / 54) * Math.PI * 2 + t * 0.45;
      const rx = Math.cos(a) * 1.38;
      const ry = Math.sin(a) * 0.34;
      const rz = Math.sin(a) * 1.15;
      const p = proj3D(rx, ry, rz, rotX + 0.25, rotY, scale, cx, cy);
      if (i === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    }
    ctx.strokeStyle = threatPulse > 0.25 ? 'rgba(255, 51, 31, 0.58)' : 'rgba(0, 87, 255, 0.42)';
    ctx.lineWidth = 1.6;
    ctx.stroke();
  }

  frame();
}

function initCobaltWave() {
  const canvas = document.getElementById('wave-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let w = 0;
  let h = 0;
  let phase = 0;

  function resize() {
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = Math.max(280, rect.width || canvas.parentElement?.clientWidth || 320);
    h = Math.max(80, rect.height || canvas.parentElement?.clientHeight || 92);
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  resize();
  window.addEventListener('resize', resize);

  function draw() {
    requestAnimationFrame(draw);
    if (document.hidden) return;
    ctx.clearRect(0, 0, w, h);
    phase += 0.032;

    ctx.beginPath();
    ctx.moveTo(0, h);
    for (let x = 0; x <= w + 18; x += 18) {
      const cx = Math.min(w, x);
      const y = h * 0.42 + Math.sin(cx * 0.008 + phase) * 16 + Math.cos(cx * 0.015 - phase * 0.7) * 8;
      ctx.lineTo(cx, y);
    }
    ctx.lineTo(w, h);
    ctx.closePath();
    ctx.fillStyle = '#0A0A0B';
    ctx.fill();

    ctx.beginPath();
    ctx.moveTo(0, h);
    for (let x = 0; x <= w + 16; x += 16) {
      const cx = Math.min(w, x);
      const y = h * 0.56 + Math.sin(cx * 0.009 - phase * 1.15) * 17 + Math.sin(cx * 0.02 + phase) * 6;
      ctx.lineTo(cx, y);
    }
    ctx.lineTo(w, h);
    ctx.closePath();
    ctx.fillStyle = '#0057FF';
    ctx.fill();
  }
  draw();
}

function init3DCarousel() {
  const ring = document.getElementById('ring-3d');
  if (!ring) return;

  const CARDS = [
    { tag: 'CRITICAL', title: 'Digital Arrest Call', desc: 'Fake CBI / Customs Skype call demanding ₹45,000 RBI verification.', mode: 'msg', exampleId: 'ex-01', grad: 'linear-gradient(155deg, #FF331F, #FF7A00)' },
    { tag: 'COLLECT TRAP', title: 'Amazon Cashback QR', desc: '₹4,999 UPI collect request disguised as incoming refund money.', mode: 'upi', key: 'collect_trap', grad: 'linear-gradient(155deg, #0A0A0B, #252736)' },
    { tag: 'PHISHING', title: 'SBI KYC Expiry', desc: 'Spoofed YONO link threatening midnight bank account suspension.', mode: 'msg', exampleId: 'ex-05', grad: 'linear-gradient(155deg, #7C3AED, #EC4899)' },
    { tag: 'REGIONAL', title: 'MSEDCL Marathi', desc: '9:30 PM power disconnection SMS pushing AnyDesk remote control.', mode: 'msg', exampleId: 'ex-34', grad: 'linear-gradient(155deg, #FFE100, #FF8C00)', darkText: true },
    { tag: 'INVESTMENT', title: 'VIP Stock Pool', desc: 'Guaranteed 300% upper-circuit profit group asking ₹25,000 deposit.', mode: 'msg', exampleId: 'ex-21', grad: 'linear-gradient(155deg, #0F766E, #14B8A6)' },
    { tag: 'COURIER', title: 'Customs Duty Link', desc: 'Fake IndiaPost/DHL parcel held notice charging ₹25 card fee.', mode: 'msg', exampleId: 'ex-29', grad: 'linear-gradient(155deg, #B45309, #F59E0B)' },
    { tag: 'STUDENT', title: 'Scholarship Fee QR', desc: 'Claims ₹24,000 grant ready after scanning ₹999 verification QR.', mode: 'msg', exampleId: 'ex-31', grad: 'linear-gradient(155deg, #4F46E5, #06B6D4)' },
    { tag: 'DEEPFAKE', title: 'AI Voice Audit', desc: 'CPU Wav2Vec2 deepfake classifier + quality & transcript check.', mode: 'df-voice', grad: 'linear-gradient(155deg, #00A8FF, #0039C6)' },
    { tag: 'TRAP QR', title: 'OLX Army Buyer', desc: 'Claims "enter your UPI PIN to receive ₹12,000 advance payment."', mode: 'upi', key: 'olx_army', grad: 'linear-gradient(155deg, #E11D48, #FB7185)' },
    { tag: 'RECEIPT OCR', title: 'Fake-GPay UTR', desc: 'Tesseract OCR + blur/metadata/status consistency receipt audit.', mode: 'df-receipt', grad: 'linear-gradient(155deg, #1E293B, #475569)' },
    { tag: 'FAMILY CRISIS', title: 'Hospital Plea', desc: 'Unknown number claiming relative accident asking instant transfer.', mode: 'msg', exampleId: 'ex-25', grad: 'linear-gradient(155deg, #9333EA, #F43F5E)' },
    { tag: 'LOW RISK', title: 'Legitimate Bank SMS', desc: 'Bank debit notice with explicit OTP reminder (verified unguaranteed).', mode: 'msg', exampleId: 'ex-40', grad: 'linear-gradient(155deg, #059669, #10B981)' }
  ];

  const count = CARDS.length;
  const radius = window.innerWidth < 760 ? 275 : 470;

  ring.replaceChildren();
  CARDS.forEach((c, idx) => {
    const angle = (idx * 360) / count;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'card-3d-item';
    btn.dataset.cardIdx = String(idx);
    btn.style.background = c.grad;
    if (c.darkText) btn.style.color = '#0A0A0B';
    btn.style.transform = `rotateY(${angle}deg) translateZ(${radius}px)`;

    const small = document.createElement('small');
    small.textContent = c.tag;
    if (c.darkText) {
      small.style.background = 'rgba(10,10,11,0.16)';
      small.style.color = '#0A0A0B';
    }

    const body = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = c.title;
    const span = document.createElement('span');
    span.textContent = c.desc;
    body.append(strong, span);

    const cta = document.createElement('div');
    cta.className = 'card-3d-cta';
    cta.textContent = 'Click to inspect live →';

    btn.append(small, body, cta);
    ring.appendChild(btn);
  });

  ring.addEventListener('click', (e) => {
    const btn = e.target.closest('.card-3d-item');
    if (!btn) return;
    const card = CARDS[Number(btn.dataset.cardIdx)];
    scrollToTarget('#shield-engine', () => {
      window.dispatchEvent(new CustomEvent('kavach:run-card', { detail: card }));
    });
  });

  const isMobile = window.innerWidth <= 760;
  if (isMobile) {
    ring.style.transform = 'none';
    ring.querySelectorAll('.card-3d-item').forEach((el) => {
      el.style.transform = 'none';
    });
    return;
  }

  if (hasGSAP && !reducedMotion) {
    window.gsap.set(ring, { z: -radius });
    window.gsap.fromTo(
      ring,
      { rotationY: 60 },
      {
        rotationY: -180,
        ease: 'none',
        scrollTrigger: {
          trigger: '#scam-carousel-3d',
          start: 'top bottom',
          end: 'bottom top',
          scrub: 1
        }
      }
    );
  } else {
    const updateFallback = () => {
      const sec = document.getElementById('scam-carousel-3d');
      if (!sec) return;
      const rect = sec.getBoundingClientRect();
      const progress = Math.max(0, Math.min(1, (window.innerHeight - rect.top) / (window.innerHeight + rect.height)));
      const deg = 45 - progress * 195;
      ring.style.transform = `translateZ(${-radius}px) rotateY(${deg}deg)`;
    };
    window.addEventListener('scroll', updateFallback, { passive: true });
    ring.style.transform = `translateZ(${-radius}px) rotateY(18deg)`;
  }
}

function initManifestoReveal() {
  const el = document.getElementById('manifesto-text');
  if (!el) return;
  const words = el.textContent.trim().split(/\s+/);
  el.replaceChildren();
  const spans = words.map((w, i) => {
    const highlight = /kavach|stops|money|before|helps|check/i.test(w);
    const sp = document.createElement('span');
    sp.dataset.idx = String(i);
    sp.dataset.accent = highlight ? '1' : '0';
    sp.textContent = w;
    if (i > 0) el.appendChild(document.createTextNode(' '));
    el.appendChild(sp);
    return sp;
  });

  if (hasGSAP && !reducedMotion) {
    window.gsap.to(spans, {
      opacity: 1,
      color: (i, target) => (target.dataset.accent === '1' ? '#0057FF' : '#0A0A0B'),
      stagger: 0.08,
      ease: 'none',
      scrollTrigger: { trigger: el, start: 'top 84%', end: 'bottom 46%', scrub: true }
    });
  } else {
    const revealFallback = () => {
      const rect = el.getBoundingClientRect();
      const progress = Math.max(0, Math.min(1, (window.innerHeight * 0.85 - rect.top) / (rect.height + window.innerHeight * 0.35)));
      const litCount = Math.floor(progress * spans.length);
      spans.forEach((sp, i) => {
        if (i <= litCount) sp.classList.add(sp.dataset.accent === '1' ? 'lit-amber' : 'lit');
        else sp.classList.remove('lit', 'lit-amber');
      });
    };
    window.addEventListener('scroll', revealFallback, { passive: true });
    revealFallback();
  }
}

function initPolishInteractions() {
  if (reducedMotion) return;

  if (!isCoarsePointer) {
    document.querySelectorAll('.tilt-card').forEach((card) => {
    card.addEventListener('pointermove', (e) => {
      const r = card.getBoundingClientRect();
      const rx = ((e.clientX - r.left) / r.width - 0.5) * 8;
      const ry = ((e.clientY - r.top) / r.height - 0.5) * -8;
      if (hasGSAP) {
        window.gsap.to(card, { rotateY: rx, rotateX: ry, transformPerspective: 950, duration: 0.45, ease: 'power3.out', overwrite: 'auto' });
      } else {
        card.style.transform = `perspective(950px) rotateX(${ry}deg) rotateY(${rx}deg)`;
      }
    });
    card.addEventListener('pointerleave', () => {
      if (hasGSAP) {
        window.gsap.to(card, { rotateX: 0, rotateY: 0, duration: 0.7, ease: 'power3.out', overwrite: 'auto' });
      } else {
        card.style.transform = '';
      }
    });
  });

  document.querySelectorAll('.magnetic-btn').forEach((btn) => {
    btn.addEventListener('pointermove', (e) => {
      const r = btn.getBoundingClientRect();
      const dx = (e.clientX - r.left - r.width / 2) * 0.22;
      const dy = (e.clientY - r.top - r.height / 2) * 0.3;
      if (hasGSAP) {
        window.gsap.to(btn, { x: dx, y: dy, duration: 0.35, ease: 'power2.out' });
      }
    });
      btn.addEventListener('pointerleave', () => {
        if (hasGSAP) {
          window.gsap.to(btn, { x: 0, y: 0, duration: 0.65, ease: 'elastic.out(1, 0.45)' });
        }
      });
    });
  }

  if (hasGSAP) {
    window.gsap.utils.toArray('.section .section-title').forEach((title) => {
      window.gsap.from(title, {
        y: 28,
        duration: 0.85,
        ease: 'expo.out',
        clearProps: 'transform',
        scrollTrigger: { trigger: title, start: 'top 92%' }
      });
    });

    window.gsap.utils.toArray('.pillars-grid .glass-card, .family-split .phone-frame').forEach((el) => {
      window.gsap.from(el, {
        y: 36,
        duration: 0.85,
        ease: 'expo.out',
        clearProps: 'transform',
        scrollTrigger: { trigger: el, start: 'top 92%' }
      });
    });

    window.gsap.set('#horizon-arc', { y: 220 });
    window.gsap.set('#horizon-sun', { scaleX: 0.35, opacity: 0.25 });
    const horizonTrigger = { trigger: '#horizon-footer', start: 'top 85%', end: 'top 15%', scrub: 1.1 };
    window.gsap.to('#horizon-arc', { y: 0, ease: 'none', scrollTrigger: horizonTrigger });
    window.gsap.to('#horizon-sun', { scaleX: 1, opacity: 1, ease: 'none', scrollTrigger: horizonTrigger });
  }
}

function bootMotion3D() {
  try { initPreloader(); } catch { document.getElementById('preloader')?.remove(); }
  for (const fn of [initSmoothScroll, initGooeyInk, initHero3DDevice, initCobaltWave, init3DCarousel, initManifestoReveal, initPolishInteractions]) {
    try { fn(); } catch {}
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bootMotion3D);
} else {
  bootMotion3D();
}
