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
 *   text stays readable; it is strongest in the empty areas around them.
 */

export interface CalmZone {
  /** Element whose box should stay calm. */
  ref: RefObject<HTMLElement>;
  /** Network strength deep inside the box (0..1). */
  min: number;
  /** Soft edge around the box, in px. */
  feather: number;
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
  s: number; // strength for this frame (1 = open area, lower = behind text)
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
    // Low-power mode: if the device can't keep up (e.g. software rendering),
    // redraw at ~24 fps instead of every frame.
    let slowFrames = 0;
    let lowPower = false;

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
        s: 1,
      };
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
        const a = el.getBoundingClientRect();
        boxes.push({
          x0: a.left - b.left,
          y0: a.top - b.top,
          x1: a.right - b.left,
          y1: a.bottom - b.top,
          min: small ? Math.min(1, z.min + 0.1) : z.min,
          feather: small ? z.feather * 0.5 : z.feather,
        });
      }
    }

    function strength(x: number, y: number) {
      let s = 1;
      for (const c of boxes) {
        const dx = Math.max(c.x0 - x, 0, x - c.x1);
        const dy = Math.max(c.y0 - y, 0, y - c.y1);
        const d = Math.hypot(dx, dy);
        if (d >= c.feather) continue;
        const t = d / c.feather;
        s = Math.min(s, c.min + (1 - c.min) * t * t * (3 - 2 * t));
      }
      return s;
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

      // Fewer, closer-linked nodes on phones; density follows the hero's area.
      const small = w < 640;
      linkDist = small ? 120 : 165;
      maxPulses = small ? 4 : 6;
      const target = Math.round(
        small ? clamp((w * h) / 10500, 18, 42) : clamp((w * h) / 10000, 30, 100),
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
        if (nodes[i].s < 0.8 && tries < 6) continue;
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
      for (const n of nodes) n.s = strength(n.x, n.y);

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
          const alpha = (k * 0.3 + lit * k * 0.45) * Math.min(a.s, b.s);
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
          const alpha = k * k * 0.38 * n.s;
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
        ctx.globalAlpha = (0.22 * tw + n.flash * 0.55) * n.s;
        ctx.drawImage(glow, n.x - size / 2, n.y - size / 2, size, size);
        ctx.globalAlpha = 1;
        ctx.fillStyle = `rgba(${n.cyan ? CYAN : INDIGO},${((0.65 * tw + n.flash * 0.35) * n.s).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + n.flash * 0.8, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!animated) return;

      // Scan pulses travelling along links
      for (const p of pulses) {
        const a = nodes[p.from];
        const b = nodes[p.to];
        if (!a || !b || Math.hypot(b.x - a.x, b.y - a.y) > linkDist * 1.4) continue;
        const e = p.t < 0.5 ? 2 * p.t * p.t : 1 - Math.pow(-2 * p.t + 2, 2) / 2;
        const x = a.x + (b.x - a.x) * e;
        const y = a.y + (b.y - a.y) * e;
        // Squared: bright pulses fade out almost fully when they cross text.
        const s0 = Math.min(a.s, b.s, strength(x, y));
        const s = s0 * s0;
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
        const s0 = strength(r.x, r.y);
        const s = s0 * s0;
        const fade = 1 - r.t;
        ctx.strokeStyle = `rgba(${r.bug ? RED : CYAN},${(fade * fade * 0.6 * s).toFixed(3)})`;
        ctx.lineWidth = r.bug ? 1.4 : 1.1;
        ctx.beginPath();
        ctx.arc(r.x, r.y, 4 + r.t * (r.bug ? 30 : 22), 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.lineWidth = 1;
    }

    function frame(now: number) {
      raf = requestAnimationFrame(frame);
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
      if (running || reduced || !inView || document.hidden) return;
      running = true;
      last = performance.now();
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
    const ro = new ResizeObserver(() => {
      if (resize()) draw(running);
    });
    ro.observe(host);
    for (const z of calmZones.current ?? []) if (z.ref.current) ro.observe(z.ref.current);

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
      stop();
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
