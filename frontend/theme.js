'use strict';

// Loaded in <head> without defer, so the theme is set before the first paint.
{
  const INK_MS = 1000;
  const INK_STEPS = 12; // drawn frames, the browser blends the ones between
  const EDGE_POINTS = 64;
  const root = document.documentElement;

  let theme = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  try {
    theme = localStorage.getItem('theme') || theme;
  } catch { /* storage blocked: follow the device */ }

  function paint(name) {
    root.dataset.theme = name;
    document.querySelector('meta[name="theme-color"]').content =
      getComputedStyle(root).getPropertyValue('--surface-0').trim();
  }

  const between = (min, max) => min + Math.random() * (max - min);
  const clamp = (value) => Math.min(1, Math.max(0, value));
  const easeOut = (t) => 1 - (1 - t) ** 3;

  // One closed, rounded outline. Every frame has the same number of points, so the browser can blend them.
  function outline(count, pointAt) {
    const points = Array.from({ length: count }, (_, i) => pointAt((i / count) * 2 * Math.PI, i));
    const middle = ([ax, ay], [bx, by]) => `${Math.round((ax + bx) / 2)} ${Math.round((ay + by) / 2)}`;
    return `M${middle(points[count - 1], points[0])}` + points.map((point, i) =>
      `Q${Math.round(point[0])} ${Math.round(point[1])} ${middle(point, points[(i + 1) % count])}`).join('') + 'Z';
  }

  // A splat hits, throws out fingers and drops, then bleeds until it fills `reach`. Returns its outline at time t.
  function splat({ x, y, reach, start }) {
    const hit = reach * between(0.12, 0.3);
    const waves = [2, 3, 5, 9].map((n) => [n, between(0, 7), 0.16 / Math.sqrt(n)]);
    const fingers = Array.from({ length: 9 }, (_, i) => ({
      angle: ((i + between(0, 0.8)) / 9) * 2 * Math.PI,
      width: between(0.06, 0.13),
      length: hit * (0.1 + 1.5 * Math.random() ** 2),
    }));
    const drops = fingers.flatMap(({ angle, length }) => [
      { angle, far: hit + length, size: hit * between(0.07, 0.16), stretch: between(1, 1.4) },
      { angle: angle + between(-0.2, 0.2), far: hit * between(1.6, 3.6), size: hit * between(0.02, 0.1), stretch: between(1, 2.2) },
    ]);
    const edge = Array.from({ length: EDGE_POINTS }, (_, i) => {
      const angle = (i / EDGE_POINTS) * 2 * Math.PI;
      const apart = (finger) => Math.atan2(Math.sin(angle - finger.angle), Math.cos(angle - finger.angle)) / finger.width;
      return {
        wobble: waves.reduce((sum, [n, phase, size]) => sum + size * Math.sin(n * angle + phase), between(-0.05, 0.05)),
        spike: fingers.reduce((sum, finger) => sum + finger.length * Math.exp(-(apart(finger) ** 2)), 0),
      };
    });

    return (t) => {
      const thrown = easeOut(clamp((t - start) / 0.16));
      const bled = clamp((t - start - 0.08) / (0.92 - start)) ** 1.4;
      const radius = hit * thrown + (reach - hit) * bled;
      const ragged = 1 - 0.7 * bled; // smoother as it fills, so no gaps are left at the end
      const body = outline(EDGE_POINTS, (angle, i) => {
        const r = radius * (1 + ragged * edge[i].wobble) + thrown * edge[i].spike;
        return [x + r * Math.cos(angle), y + r * Math.sin(angle)];
      });
      return body + drops.map(({ angle, far, size, stretch }) => outline(6, (a) => {
        const along = far * thrown + size * thrown * stretch * Math.cos(a);
        const across = size * thrown * Math.sin(a);
        return [x + along * Math.cos(angle) - across * Math.sin(angle), y + along * Math.sin(angle) + across * Math.cos(angle)];
      })).join('');
    };
  }

  // Splats land on a loose grid, nearest the switch first, each big enough to fill its cell.
  function inkFrames(button) {
    const box = button.getBoundingClientRect();
    const from = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    const cell = Math.sqrt(innerWidth * innerHeight / 8);
    const columns = Math.round(innerWidth / cell);
    const rows = Math.round(innerHeight / cell);
    const width = innerWidth / columns;
    const height = innerHeight / rows;
    const reach = Math.hypot(width, height) * 0.8;
    const farthest = Math.hypot(innerWidth, innerHeight);

    const splats = [splat({ ...from, reach, start: 0 })];
    for (let i = 0; i < columns * rows; i++) {
      const x = (i % columns + between(0.3, 0.7)) * width;
      const y = (Math.floor(i / columns) + between(0.3, 0.7)) * height;
      const start = 0.06 + 0.3 * Math.hypot(x - from.x, y - from.y) / farthest + between(0, 0.08);
      splats.push(splat({ x, y, reach, start }));
    }
    return Array.from({ length: INK_STEPS + 1 }, (_, i) =>
      ({ clipPath: `path("${splats.map((at) => at(i / INK_STEPS)).join('')}")` }));
  }

  let ink = null;
  let running = false;

  function toggle(button) {
    theme = theme === 'dark' ? 'light' : 'dark';
    button.setAttribute('aria-pressed', theme === 'dark');
    try {
      localStorage.setItem('theme', theme);
    } catch { /* storage blocked: the choice lasts until reload */ }

    // Pressed again mid-way: the ink turns around from where it is.
    if (running) return ink?.updatePlaybackRate(-ink.playbackRate);
    if (!document.startViewTransition || matchMedia('(prefers-reduced-motion: reduce)').matches) return paint(theme);

    running = true;
    const target = theme;
    const frames = inkFrames(button);
    const transition = document.startViewTransition(() => paint(target));
    transition.ready.then(() => {
      if (theme !== target) return transition.skipTransition(); // pressed again before the ink started
      // Dark ink spreads over the light page. Going back, the dark page drains into the switch.
      const spreading = target === 'dark';
      ink = root.animate(spreading ? frames : frames.reverse(), {
        duration: INK_MS,
        easing: spreading ? 'linear' : 'ease-out',
        fill: 'both',
        pseudoElement: `::view-transition-${spreading ? 'new' : 'old'}(root)`,
      });
      ink.onfinish = () => paint(theme);
    }).catch(() => {}); // skipped by the browser, for example in a hidden tab
    transition.finished.finally(() => {
      ink?.cancel();
      ink = null;
      running = false;
      paint(theme);
    });
  }

  // While the ink moves, the browser gives every click to the root. Pass it on to the control under the pointer.
  root.addEventListener('click', ({ target, clientX: x, clientY: y }) => {
    if (!running || target !== root) return;
    const control = [...document.querySelectorAll('a, button, input, textarea')].find((node) =>
      [...node.getClientRects()].some((box) => x >= box.left && x <= box.right && y >= box.top && y <= box.bottom));
    control?.focus();
    control?.click();
  });

  paint(theme);
  document.addEventListener('DOMContentLoaded', () => {
    const button = document.getElementById('themeBtn');
    button.setAttribute('aria-pressed', theme === 'dark');
    button.addEventListener('click', () => toggle(button));
  });
}
