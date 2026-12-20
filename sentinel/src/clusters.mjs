// Input is newest first, so a member represents its latest visible record.
// A fixed anchor prevents drift and keeps identical coordinates together.
export function mapClusters(rows, project, spacing) {
  const buckets = new Map(),
    points = [],
    ips = new Set();
  const key = (i, j) => i + ":" + j;
  for (const e of rows) {
    const coords = project(e);
    if (!coords) continue;
    const [x, y] = coords;
    ips.add(e.ip);
    const i = Math.floor(x / spacing),
      j = Math.floor(y / spacing);
    let point,
      distance = spacing * spacing;
    for (let a = i - 1; a <= i + 1; a++)
      for (let b = j - 1; b <= j + 1; b++) {
        const bucket = buckets.get(key(a, b));
        if (!bucket) continue;
        for (const other of bucket) {
          const d = (other.x - x) ** 2 + (other.y - y) ** 2;
          if (d < distance) {
            point = other;
            distance = d;
          }
        }
      }
    if (!point) {
      point = {
        x,
        y,
        e,
        n: 0,
        members: new Map(),
        left: x,
        right: x,
        top: y,
        bottom: y,
      };
      points.push(point);
      const k = key(i, j);
      if (!buckets.has(k)) buckets.set(k, []);
      buckets.get(k).push(point);
    }
    point.n++;
    point.left = Math.min(point.left, x);
    point.right = Math.max(point.right, x);
    point.top = Math.min(point.top, y);
    point.bottom = Math.max(point.bottom, y);
    let member = point.members.get(e.ip);
    if (!member) {
      member = { latest: e, attempts: 0 };
      point.members.set(e.ip, member);
    }
    if (e.ban) member.ban ??= e;
    else {
      member.attempts++;
      member.event ??= e;
    }
  }
  return { points, unique: ips.size };
}

// Keep the entire original group on screen even after it splits into smaller pins.
export function clusterView(point, k, width, height, drawer, viewWidth = 1050) {
  const { left, right, top, bottom } = point;
  const scale = Math.min(width / viewWidth, height / 440);
  const fit =
    Math.min(
      ((width - drawer) * 0.68) / Math.max(1, right - left),
      (height * 0.62) / Math.max(1, bottom - top),
    ) / scale;
  const zoom = Math.min(16, Math.max(k, Math.min(k * 5, fit)));
  return {
    k: zoom,
    c: [(left + right) / 2 + drawer / (2 * scale * zoom), (top + bottom) / 2],
  };
}
