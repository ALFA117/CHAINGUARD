import { RefObject, useEffect, useRef } from 'react';

/**
 * Ambient background for the hero: a slowly drifting network of nodes (the
 * "chain") with scan pulses hopping from node to node. Most pulses end in a
 * cyan check ring; now and then one ends in a red ring, a bug being found.
 *
 * Purely decorative: canvas 2D, behind the content, no pointer events.
 * - prefers-reduced-motion: draws one static frame, no loop.
 * - Pauses when the tab is hidden or the hero is offscreen.
 * - devicePixelRatio capped at 2, node count scales with the hero's area.
 * - Behind the copy and the preview card (calm zones) the network is dimmed so
 *   text stays readable; it is strongest in the empty areas around them. The
 *   dimming is a per-pixel mask, so a link that crosses a line of text fades
 *   only where it crosses and stays bright in the gaps.
 * - If the device can't keep the page near 24 fps (e.g. software rendering),
 *   it stops animating and keeps a still frame.
 */

export interface CalmZone {
  /** Element whose box should stay calm. */
  ref: RefObject<HTMLElement>;
  /** Network strength deep inside the box (0..1). */
  min: number;
  /** Soft edge around the box, in px. */
  feather: number;
  /**
   * Calm only the text lines and controls inside the element, not its whole
   * box, so the gaps between and beside them stay lively.
   */
  text?: boolean;
}

interface ChainNetworkProps {
  calm?: CalmZone[];
}

interface Box {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
  min: number;
  feather: number;
}

interface NetNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  cyan: boolean;
  tw: number; // twinkle phase
  flash: number; // 0..1, set when a pulse arrives
}

interface Pulse {
  from: number;
  to: number;
  t: number;
  dur: number;
  hops: number;
}

interface Ring {
  x: number;
  y: number;
  t: number;
  bug: boolean;
}

// Tailwind palette already used across the page (indigo-400, cyan-400, red-400).
const INDIGO = '129,140,248';
const CYAN = '34,211,238';
const RED = '248,113,113';

const POINTER_REACH = 170;
const LINK_MAX_ALPHA = 0.75;
const BUCKETS = 10; // links are batched by alpha into this many strokes per colour
const MASK_CELL = 4; // px per cell of the calm-zone mask (smoothly upscaled)
// Watchdog: if most frames are slower than this rate for two windows in a row,
// stop animating. It looks at the 75th percentile of frame times, not the
// average, so a few long page-load frames don't trip it.
const MIN_FPS = 24;
const WATCH_WARMUP = 1000; // ms ignored after (re)starting
const WATCH_WINDOW = 1500; // ms

function makeGlow(rgb: string): HTMLCanvasElement {
  const c = document.createElement('canvas');
  c.width = c.height = 64;
  const g = c.getContext('2d');
  if (g) {
    const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    grad.addColorStop(0, `rgba(${rgb},1)`);
    grad.addColorStop(0.22, `rgba(${rgb},0.5)`);
    grad.addColorStop(1, `rgba(${rgb},0)`);
    g.fillStyle = grad;
    g.fillRect(0, 0, 64, 64);
  }
  return c;
}

/** Line boxes of the text inside `el`, plus its buttons and links. */
function textRects(el: HTMLElement): DOMRect[] {
  const out: DOMRect[] = [];
  const range = document.createRange();
  const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!n.textContent?.trim()) continue;
    range.selectNodeContents(n);
    for (const r of Array.from(range.getClientRects())) if (r.width && r.height) out.push(r);
  }
  el.querySelectorAll('button, a').forEach((c) => out.push(c.getBoundingClientRect()));
  return out;
}

const rand = (a: number, b: number) => a + Math.random() * (b - a);
const clamp = (v: number, a: number, b: number) => Math.min(b, Math.max(a, v));

export default function ChainNetwork({ calm }: ChainNetworkProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  // Read zones through a ref so a parent re-render never restarts the animation.
  const calmZones = useRef(calm);
  calmZones.current = calm;

  useEffect(() => {
    const canvas = canvasRef.current;
    const host = canvas?.parentElement;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !host || !ctx) return;

    const reduceMq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const finePointer = window.matchMedia('(pointer: fine)').matches;
    let reduced = reduceMq.matches;

    const glowIndigo = makeGlow(INDIGO);
    const glowCyan = makeGlow(CYAN);
    // Low-res alpha mask of the calm zones, erased from each finished frame.
    const mask = document.createElement('canvas');
    const maskCtx = mask.getContext('2d');
    let maskKey = '';

    let w = 0;
    let h = 0;
    let linkDist = 150;
    let maxPulses = 4;
    let nodes: NetNode[] = [];
    let pulses: Pulse[] = [];
    let rings: Ring[] = [];
    let boxes: Box[] = [];
    const buckets: number[][] = Array.from({ length: BUCKETS * 2 }, () => []);
    let pointer: { x: number; y: number } | null = null;

    let raf = 0;
    let running = false;
    let inView = true;
    let last = 0;
    let spawnIn = 0.4;
    let calmTimer = 0;
    // Low-power mode: if the device can't keep up, redraw at ~24 fps instead
    // of every frame.
    let slowFrames = 0;
    let lowPower = false;
    // Watchdog: when even that is too much, keep a still frame.
    let frozen = false;
    let winStart = 0;
    let winPrev = 0;
    const winTimes: number[] = [];
    let slowWindows = 0;
    let disposed = false;

    function newNode(): NetNode {
      const angle = rand(0, Math.PI * 2);
      const speed = rand(5, 15); // px per second
      return {
        x: rand(0, w),
        y: rand(0, h),
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        r: rand(1, 2.1),
        cyan: Math.random() < 0.32,
        tw: rand(0, Math.PI * 2),
        flash: 0,
      };
    }

    /** Strength at a point; `grow` is the radius of what is drawn there (glow, ring). */
    function strength(x: number, y: number, grow = 0) {
      let s = 1;
      for (const c of boxes) {
        const dx = Math.max(c.x0 - x, 0, x - c.x1);
        if (dx - grow >= c.feather) continue;
        const dy = Math.max(c.y0 - y, 0, y - c.y1);
        if (dy - grow >= c.feather) continue;
        const d = Math.max(0, Math.sqrt(dx * dx + dy * dy) - grow);
        if (d >= c.feather) continue;
        const t = d / c.feather;
        s = Math.min(s, c.min + (1 - c.min) * t * t * (3 - 2 * t));
      }
      return s;
    }

    /** Rebuilds the mask (alpha = 1 - strength) when the zones or the size changed. */
    function buildMask() {
      if (!maskCtx) return;
      const key = `${w}x${h}|${boxes
        .map((c) => `${Math.round(c.x0)},${Math.round(c.y0)},${Math.round(c.x1)},${Math.round(c.y1)}`)
        .join(';')}`;
      if (key === maskKey) return;
      maskKey = key;
      const mw = Math.ceil(w / MASK_CELL) + 1;
      const mh = Math.ceil(h / MASK_CELL) + 1;
      mask.width = mw;
      mask.height = mh;
      const img = maskCtx.createImageData(mw, mh);
      const d = img.data;
      for (let j = 0; j < mh; j++) {
        const y = (j + 0.5) * MASK_CELL;
        for (let i = 0; i < mw; i++) {
          d[(j * mw + i) * 4 + 3] = Math.round((1 - strength((i + 0.5) * MASK_CELL, y)) * 255);
        }
      }
      maskCtx.putImageData(img, 0, 0);
    }

    function measureCalm() {
      if (!host) return;
      const b = host.getBoundingClientRect();
      // On phones the copy fills the width: a tighter edge keeps some life in the gaps.
      const small = b.width < 640;
      boxes = [];
      for (const z of calmZones.current ?? []) {
        const el = z.ref.current;
        if (!el) continue;
        const feather = small ? z.feather * (z.text ? 0.625 : 0.5) : z.feather;
        for (const a of z.text ? textRects(el) : [el.getBoundingClientRect()]) {
          boxes.push({
            x0: a.left - b.left,
            y0: a.top - b.top,
            x1: a.right - b.left,
            y1: a.bottom - b.top,
            min: z.min,
            feather,
          });
        }
      }
      buildMask();
    }

    /** Returns true when the canvas size changed (and was cleared). */
    function resize() {
      if (!canvas || !host || !ctx) return false;
      const rect = host.getBoundingClientRect();
      const nw = Math.max(1, Math.round(rect.width));
      const nh = Math.max(1, Math.round(rect.height));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const cw = Math.round(nw * dpr);
      const ch = Math.round(nh * dpr);
      if (cw === canvas.width && ch === canvas.height && nw === w && nh === h) {
        measureCalm();
        return false;
      }
      canvas.width = cw;
      canvas.height = ch;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Keep the existing nodes where they were, proportionally.
      if (w > 0 && h > 0) {
        for (const n of nodes) {
          n.x *= nw / w;
          n.y *= nh / h;
        }
      }
      w = nw;
      h = nh;

      // Phones get a denser net with shorter links: the copy fills most of the
      // width there, so the gaps around it need enough nodes to read as alive.
      const small = w < 640;
      linkDist = small ? 120 : 165;
      maxPulses = small ? 5 : 6;
      const target = Math.round(
        small ? clamp((w * h) / 7000, 24, 64) : clamp((w * h) / 10000, 30, 100),
      );
      while (nodes.length < target) nodes.push(newNode());
      if (nodes.length > target) {
        nodes.length = target;
        pulses = pulses.filter((p) => p.from < target && p.to < target);
      }
      measureCalm();
      return true;
    }

    function neighbor(i: number, not: number) {
      const a = nodes[i];
      const reach = linkDist * linkDist * 0.85;
      const options: number[] = [];
      for (let j = 0; j < nodes.length; j++) {
        if (j === i || j === not) continue;
        const dx = nodes[j].x - a.x;
        const dy = nodes[j].y - a.y;
        if (dx * dx + dy * dy < reach) options.push(j);
      }
      return options.length ? options[Math.floor(Math.random() * options.length)] : -1;
    }

    function spawnPulse() {
      // Prefer starting in the open areas, away from the copy.
      for (let tries = 0; tries < 8; tries++) {
        const i = Math.floor(Math.random() * nodes.length);
        if (tries < 6 && strength(nodes[i].x, nodes[i].y) < 0.8) continue;
        const j = neighbor(i, -1);
        if (j < 0) continue;
        pulses.push({ from: i, to: j, t: 0, dur: rand(0.55, 0.9), hops: Math.floor(rand(2, 6)) });
        nodes[i].flash = Math.max(nodes[i].flash, 0.6);
        return;
      }
    }

    function step(dt: number) {
      const pad = 24;
      for (const n of nodes) {
        n.x += n.vx * dt;
        n.y += n.vy * dt;
        if (n.x < -pad) n.x = w + pad;
        else if (n.x > w + pad) n.x = -pad;
        if (n.y < -pad) n.y = h + pad;
        else if (n.y > h + pad) n.y = -pad;
        n.tw += dt * 1.6;
        n.flash = Math.max(0, n.flash - dt * 1.4);
      }

      const next: Pulse[] = [];
      for (const p of pulses) {
        p.t += dt / p.dur;
        if (p.t < 1) {
          next.push(p);
          continue;
        }
        const start = nodes[p.from];
        const end = nodes[p.to];
        // Drop pulses whose link broke (a node wrapped around an edge).
        if (!start || !end || Math.hypot(end.x - start.x, end.y - start.y) > linkDist * 1.4) continue;
        end.flash = 1;
        const k = p.hops > 0 ? neighbor(p.to, p.from) : -1;
        if (k >= 0) {
          next.push({ from: p.to, to: k, t: 0, dur: rand(0.55, 0.9), hops: p.hops - 1 });
        } else {
          rings.push({ x: end.x, y: end.y, t: 0, bug: Math.random() < 0.2 });
        }
      }
      pulses = next;

      rings = rings.filter((r) => (r.t += dt / 1.7) < 1);

      spawnIn -= dt;
      if (spawnIn <= 0) {
        if (pulses.length < maxPulses) spawnPulse();
        spawnIn = rand(0.45, 1.1);
      }

      calmTimer -= dt;
      if (calmTimer <= 0) {
        measureCalm();
        calmTimer = 1;
      }
    }

    function draw(animated: boolean) {
      if (!ctx) return;
      ctx.clearRect(0, 0, w, h);

      // Links, batched by colour and alpha bucket (a handful of strokes per frame)
      const L = linkDist;
      const L2 = L * L;
      for (const bucket of buckets) bucket.length = 0;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const d2 = dx * dx + dy * dy;
          if (d2 > L2) continue;
          const k = 1 - Math.sqrt(d2) / L;
          const lit = Math.max(a.flash, b.flash);
          const alpha = k * 0.3 + lit * k * 0.45;
          if (alpha < 0.012) continue;
          const level = Math.min(BUCKETS - 1, Math.floor((alpha / LINK_MAX_ALPHA) * BUCKETS));
          buckets[(lit > 0.15 ? BUCKETS : 0) + level].push(a.x, a.y, b.x, b.y);
        }
      }
      ctx.lineWidth = 1;
      for (let q = 0; q < buckets.length; q++) {
        const seg = buckets[q];
        if (!seg.length) continue;
        const level = q % BUCKETS;
        const alpha = ((level + 0.5) / BUCKETS) * LINK_MAX_ALPHA;
        ctx.strokeStyle = `rgba(${q >= BUCKETS ? CYAN : INDIGO},${alpha.toFixed(3)})`;
        ctx.beginPath();
        for (let m = 0; m < seg.length; m += 4) {
          ctx.moveTo(seg[m], seg[m + 1]);
          ctx.lineTo(seg[m + 2], seg[m + 3]);
        }
        ctx.stroke();
      }

      // Pointer links (desktop only)
      if (animated && pointer) {
        const R2 = POINTER_REACH * POINTER_REACH;
        for (const n of nodes) {
          const dx = n.x - pointer.x;
          const dy = n.y - pointer.y;
          const d2 = dx * dx + dy * dy;
          if (d2 > R2) continue;
          const k = 1 - Math.sqrt(d2) / POINTER_REACH;
          const alpha = k * k * 0.38;
          if (alpha < 0.01) continue;
          ctx.strokeStyle = `rgba(${CYAN},${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.moveTo(pointer.x, pointer.y);
          ctx.lineTo(n.x, n.y);
          ctx.stroke();
        }
      }

      // Nodes: soft glow + core
      for (const n of nodes) {
        const tw = animated ? 0.75 + 0.25 * Math.sin(n.tw) : 0.85;
        const glow = n.cyan ? glowCyan : glowIndigo;
        const size = n.r * 9 + n.flash * 14;
        ctx.globalAlpha = 0.22 * tw + n.flash * 0.55;
        ctx.drawImage(glow, n.x - size / 2, n.y - size / 2, size, size);
        ctx.globalAlpha = 1;
        ctx.fillStyle = `rgba(${n.cyan ? CYAN : INDIGO},${(0.65 * tw + n.flash * 0.35).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + n.flash * 0.8, 0, Math.PI * 2);
        ctx.fill();
      }

      if (animated) {
        // Scan pulses travelling along links
        for (const p of pulses) {
          const a = nodes[p.from];
          const b = nodes[p.to];
          if (!a || !b || Math.hypot(b.x - a.x, b.y - a.y) > linkDist * 1.4) continue;
          const e = p.t < 0.5 ? 2 * p.t * p.t : 1 - Math.pow(-2 * p.t + 2, 2) / 2;
          const x = a.x + (b.x - a.x) * e;
          const y = a.y + (b.y - a.y) * e;
          // On top of the mask: bright pulses fade out almost fully near text.
          const s = strength(x, y, 11);
          const trail = ctx.createLinearGradient(a.x, a.y, x, y);
          trail.addColorStop(0, `rgba(${CYAN},0)`);
          trail.addColorStop(1, `rgba(${CYAN},${(0.75 * s).toFixed(3)})`);
          ctx.strokeStyle = trail;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(x, y);
          ctx.stroke();
          ctx.lineWidth = 1;
          ctx.globalAlpha = 0.85 * s;
          ctx.drawImage(glowCyan, x - 11, y - 11, 22, 22);
          ctx.globalAlpha = 1;
          ctx.fillStyle = `rgba(236,254,255,${(0.95 * s).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(x, y, 1.6, 0, Math.PI * 2);
          ctx.fill();
        }

        // End-of-scan rings: cyan = checked, red = finding
        for (const r of rings) {
          const radius = 4 + r.t * (r.bug ? 30 : 22);
          const s = strength(r.x, r.y, radius + 1);
          const fade = 1 - r.t;
          ctx.strokeStyle = `rgba(${r.bug ? RED : CYAN},${(fade * fade * 0.6 * s).toFixed(3)})`;
          ctx.lineWidth = r.bug ? 1.4 : 1.1;
          ctx.beginPath();
          ctx.arc(r.x, r.y, radius, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.lineWidth = 1;
      }

      // Dim everything behind the calm zones, pixel by pixel.
      if (boxes.length && mask.width > 0) {
        ctx.globalCompositeOperation = 'destination-out';
        ctx.drawImage(mask, 0, 0, mask.width * MASK_CELL, mask.height * MASK_CELL);
        ctx.globalCompositeOperation = 'source-over';
      }
    }

    function freeze() {
      frozen = true;
      stop();
      pulses = [];
      rings = [];
      pointer = null;
      draw(false);
    }

    function frame(now: number) {
      raf = requestAnimationFrame(frame);
      // Page frame times (every rAF tick, drawn or not) over short windows.
      if (now >= winStart) {
        if (winPrev) winTimes.push(now - winPrev);
        winPrev = now;
        if (now - winStart >= WATCH_WINDOW && winTimes.length) {
          winTimes.sort((a, b) => a - b);
          const p75 = winTimes[Math.floor(winTimes.length * 0.75)];
          slowWindows = p75 > 1000 / MIN_FPS ? slowWindows + 1 : 0;
          winStart = now;
          winTimes.length = 0;
          if (slowWindows >= 2) {
            freeze();
            return;
          }
        }
      }
      const elapsed = (now - last) / 1000;
      if (lowPower && elapsed < 1 / 24) return;
      last = now;
      if (!lowPower) {
        // Net count of slow frames, so a few load-time hitches don't trip it.
        slowFrames = elapsed > 1 / 40 ? slowFrames + 1 : Math.max(0, slowFrames - 1);
        if (slowFrames > 90) lowPower = true;
      }
      step(Math.min(0.05, elapsed));
      draw(true);
    }

    function start() {
      if (running || frozen || reduced || !inView || document.hidden) return;
      running = true;
      last = performance.now();
      winStart = last + WATCH_WARMUP;
      winPrev = 0;
      winTimes.length = 0;
      slowWindows = 0;
      raf = requestAnimationFrame(frame);
    }

    function stop() {
      running = false;
      cancelAnimationFrame(raf);
    }

    resize();
    draw(false);
    start();

    // Redraw right away after a resize so the cleared canvas never shows blank.
    // When there is no loop (reduced motion, frozen, paused) the still frame is
    // also redrawn when a calm zone changes, so the dimming follows the content.
    const ro = new ResizeObserver(() => {
      if (resize() || !running) draw(running);
    });
    ro.observe(host);
    for (const z of calmZones.current ?? []) if (z.ref.current) ro.observe(z.ref.current);

    // Entrance animations and late fonts move the text without resizing the
    // host: re-measure the calm zones once they settle.
    const onSettle = () => {
      if (disposed) return;
      measureCalm();
      if (!running) draw(false);
    };
    host.addEventListener('animationend', onSettle);
    document.fonts?.ready.then(onSettle).catch(() => {});

    const io = new IntersectionObserver((entries) => {
      inView = entries.some((e) => e.isIntersecting);
      if (inView) start();
      else stop();
    });
    io.observe(canvas);

    const onVisibility = () => {
      if (document.hidden) stop();
      else start();
    };
    document.addEventListener('visibilitychange', onVisibility);

    const onReduceChange = () => {
      reduced = reduceMq.matches;
      if (reduced) {
        stop();
        pulses = [];
        rings = [];
        pointer = null;
        draw(false);
      } else {
        start();
      }
    };
    // Safari < 14 only has the legacy addListener API.
    if (reduceMq.addEventListener) reduceMq.addEventListener('change', onReduceChange);
    else reduceMq.addListener(onReduceChange);

    const onPointerMove = (e: PointerEvent) => {
      if (reduced || e.pointerType !== 'mouse') return;
      const rect = host.getBoundingClientRect();
      pointer = { x: e.clientX - rect.left, y: e.clientY - rect.top };
    };
    const onPointerLeave = () => {
      pointer = null;
    };
    if (finePointer) {
      host.addEventListener('pointermove', onPointerMove, { passive: true });
      host.addEventListener('pointerleave', onPointerLeave);
    }

    return () => {
      disposed = true;
      stop();
      host.removeEventListener('animationend', onSettle);
      ro.disconnect();
      io.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      if (reduceMq.removeEventListener) reduceMq.removeEventListener('change', onReduceChange);
      else reduceMq.removeListener(onReduceChange);
      host.removeEventListener('pointermove', onPointerMove);
      host.removeEventListener('pointerleave', onPointerLeave);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 h-full w-full"
    />
  );
}
