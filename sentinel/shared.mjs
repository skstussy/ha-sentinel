export const day = 86400000;
export const levels = ["Low", "Medium", "High", "Critical"];
export const severity = (n) =>
  levels[n >= 80 ? 3 : n >= 60 ? 2 : n >= 30 ? 1 : 0];
export const colors = ["#30e6ba", "#ffbe4a", "#ff7949", "#ff496a"];
export const rules = [
  ["Repeated failures", "Failures from one IP in 10 minutes", 3, 15],
  ["Brute force", "Failures from one IP in 5 minutes", 7, 45],
  ["Password spraying", "Distinct usernames in 10 minutes from one IP", 4, 42],
  [
    "Suspicious authentication",
    "Different auth methods from one IP in 10 minutes",
    3,
    18,
  ],
  ["New country", "First occurrence in retained history", 1, 20],
  [
    "Malicious IP",
    "Abuse confidence (%) or multiple malicious engine reports",
    75,
    60,
  ],
  ["VPN or proxy", "Provider indicates a VPN, proxy or Tor exit", 1, 20],
  [
    "Endpoint abuse",
    "Confirmed invalid paths from one IP in 10 minutes",
    4,
    25,
  ],
  ["Failure spike", "Failures across all sources in 5 minutes", 25, 20],
];
export const defaults = {
  destination: true,
  lat: 51,
  lon: 5,
  retention: 90,
  providers: [],
  notify: false,
  mobile: "",
  publish: false,
  trigger: false,
  threshold: 60,
  rules: rules.map(([, , threshold, weight]) => ({
    enabled: true,
    threshold,
    weight,
  })),
};
export function classify(e, recent, known, cfg) {
  const group = recent.filter((x) => x.ip === e.ip).concat(e);
  const distinct = (k) =>
    new Set(group.map((x) => x[k]).filter((x) => x && x !== "Unknown")).size;
  const fast = (x) => x.time >= e.time - 300000;
  const values = [
    group.length,
    group.filter(fast).length,
    distinct("user"),
    distinct("method"),
    Number(!!e.cc && !known),
    Math.max(e.abuse || 0, e.malicious >= 2 ? 100 : 0),
    Number(!!(e.tor || e.proxy || e.vpn)),
    group.filter((x) => x.invalid).length,
    recent.filter(fast).length + 1,
  ];
  const hits = cfg.rules.flatMap((r, i) =>
    r.enabled && values[i] >= r.threshold
      ? [
          {
            name: rules[i][0],
            value: values[i],
            limit: r.threshold,
            points: r.weight,
          },
        ]
      : [],
  );
  if (e.malicious >= 2) {
    const hit = hits.find((x) => x.name === rules[5][0]);
    if (hit) {
      hit.value = e.malicious;
      hit.limit = 2;
      hit.detail = "malicious engine reports";
    }
  }
  const score = Math.min(100, 10 + hits.reduce((a, b) => a + b.points, 0));
  return {
    ...e,
    hits,
    score,
    type:
      hits.slice().sort((a, b) => b.points - a.points)[0]?.name ||
      "Invalid login",
    count: group.length,
  };
}
