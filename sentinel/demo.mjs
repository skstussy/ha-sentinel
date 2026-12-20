import { day, classify } from "./shared.mjs";
const cities = [
  "CN|China|Beijing|40|116|China Telecom|4134|Asia/Shanghai",
  "RU|Russia|Moscow|56|38|Rostelecom|12389|Europe/Moscow",
  "US|United States|Ashburn|39|-77|Amazon AWS|14618|America/New_York",
  "BR|Brazil|São Paulo|-24|-46|Vivo|27699|America/Sao_Paulo",
  "DE|Germany|Frankfurt|50|9|Hetzner|24940|Europe/Berlin",
  "IN|India|Mumbai|19|73|Bharti Airtel|9498|Asia/Kolkata",
  "ZA|South Africa|Cape Town|-34|18|Telkom|5713|Africa/Johannesburg",
  "AU|Australia|Sydney|-34|151|Telstra|1221|Australia/Sydney",
  "JP|Japan|Tokyo|36|140|NTT|2914|Asia/Tokyo",
  "CA|Canada|Vancouver|49|-123|Telus|852|America/Vancouver",
  "AR|Argentina|Buenos Aires|-35|-58|Telecom|7303|America/Argentina/Buenos_Aires",
  "SG|Singapore|Singapore|1|104|Singtel|7473|Asia/Singapore",
  "US|United States|Los Angeles|34|-118|Spectrum|20001|America/Los_Angeles",
  "NG|Nigeria|Lagos|6|3|MTN|29465|Africa/Lagos",
  "TR|Türkiye|Istanbul|41|29|Turk Telekom|9121|Europe/Istanbul",
  "MX|Mexico|Mexico City|19|-99|Telmex|8151|America/Mexico_City",
  "RU|Russia|Novosibirsk|55|83|MTS|8359|Asia/Novosibirsk",
  "EG|Egypt|Cairo|30|31|Telecom Egypt|8452|Africa/Cairo",
  "ES|Spain|Madrid|40|-4|Telefónica|3352|Europe/Madrid",
  "ID|Indonesia|Jakarta|-6|107|Telkom|7713|Asia/Jakarta",
  "PE|Peru|Lima|-12|-77|Claro|12252|America/Lima",
  "GB|United Kingdom|London|51|0|BT|2856|Europe/London",
  "KE|Kenya|Nairobi|-1|37|Safaricom|33771|Africa/Nairobi",
  "SA|Saudi Arabia|Riyadh|25|47|STC|25019|Asia/Riyadh",
];
export function sample(n, time, cfg, size = 1, kind = n % 5) {
  const [cc, country, city, lat, lon, org, asn, zone] =
    cities[n % cities.length].split("|");
  const ip =
    n % 19 === 18
      ? "2001:db8::" + n.toString(16)
      : ["203.0.113.", "198.51.100.", "192.0.2."][n % 3] +
        ((n * 37 + 42) % 247);
  const idx = [0, 0, 1, 2, 0, 1, 0, 3][n % 8];
  const event = {
    ip,
    time,
    cc,
    country,
    city,
    lat: +lat,
    lon: +lon,
    org,
    isp: org,
    asn,
    zone,
    host: "edge-" + n + ".example.net",
    abuse: kind === 0 ? 94 : kind === 1 ? 81 : kind * 11,
    reports: kind === 0 ? 129 : kind * 2,
    tor: n % 13 === 1,
    vpn: kind === 0,
    proxy: kind === 2,
    cloud: n % 4 === 2,
    residential: n % 4 === 3,
    method: ["Web login", "REST API", "WebSocket", "Token exchange"][idx],
    endpoint: [
      "/auth/login_flow",
      "/api/states",
      "/api/websocket",
      "/auth/token",
    ][idx],
    agent: ["Chrome", "Python requests", "curl", "Firefox"][idx],
    user: idx === 0 ? "admin" : null,
    source: "Simulation",
  };
  const batch = [];
  for (let j = 0; j < size; j++)
    batch.push(
      classify(
        {
          ...event,
          time: time - (size - j - 1) * 1900,
          user:
            kind === 3 ? ["admin", "guest", "home", "root"][j % 4] : event.user,
        },
        batch,
        true,
        cfg,
      ),
    );
  return batch;
}
export function seed(db, cfg) {
  let s = 173;
  function rand() {
    s = (s * 16807) % 2147483647;
    return s / 2147483647;
  }
  const now = Date.now();
  db.exec("BEGIN");
  const add = db.prepare("INSERT INTO events(time,ip,cc,data) VALUES(?,?,?,?)");
  function push(batch) {
    for (const e of batch) add.run(e.time, e.ip, e.cc, JSON.stringify(e));
  }
  for (let i = 0; i < 2600; i++) {
    let age = i < 165 ? rand() : 1 + rand() ** 2 * 60;
    let n = Math.floor(rand() ** 2 * 158);
    if (rand() < 0.44)
      n =
        [0, 0, 1, 2, 3, 4, 5][Math.floor(rand() * 7)] +
        24 * Math.floor(rand() * 6);
    if (n >= 120 && n <= 132) continue;
    push(
      sample(
        n,
        now - Math.floor(age * day) - 165000,
        cfg,
        rand() < 0.14 ? 8 : 1,
      ),
    );
  }
  [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    21, 22, 23,
  ].forEach((n, i) =>
    push(
      sample(
        n,
        now - [7, 32, 74, 130, 227, 280][i] * 1000 || now - i * 60000,
        cfg,
        [9, 1, 4, 1, 7, 1][i % 6],
        [0, 1, 3, 4, 4, 2][i % 6],
      ),
    ),
  );
  for (let i = 120; i < 133; i++)
    db.prepare("INSERT INTO policy VALUES(?, 'blocked',0,?)").run(
      sample(i, now, cfg)[0].ip,
      now - (i - 119) ** 2 * 3600000,
    );
  db.exec("COMMIT");
}
