import { parentPort, workerData } from "node:worker_threads";
import { isIP } from "node:net";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { extract } from "tar-stream";
import xz from "xz-decompress";
const { XzReadableStream } = xz;
// Never extract filesystem paths. Keep just the addresses observed per UTC day.
export async function parseArchive(buffer, month) {
  const byDay = new Map(),
    seen = new Set(),
    tar = extract();
  let expanded = 0,
    entries = 0,
    total = 0;
  const limit = new Transform({
    transform(chunk, enc, cb) {
      expanded += chunk.length;
      if (expanded > 768 * 1024 * 1024) return cb(Error("Expansion limit"));
      cb(null, chunk);
    },
  });
  tar.on("entry", (header, stream, next) => {
    if (
      ++entries > 2500 ||
      header.size > 4 * 1024 * 1024 ||
      !["file", "directory"].includes(header.type)
    )
      return next(Error("Invalid entry"));
    if (header.type === "directory") {
      stream.once("end", next);
      stream.resume();
      return;
    }
    const name = snapshotName(header.name, month);
    if (!name || seen.has(name)) return next(Error("Invalid snapshot"));
    seen.add(name);
    let text = "";
    stream.setEncoding("utf8");
    stream.on("data", (chunk) => (text += chunk));
    stream.once("end", () => {
      if (!/^@type tordnsel 1\.0\s/.test(text))
        return next(Error("Invalid exit list"));
      let records = 0;
      for (const m of text.matchAll(
        /^ExitAddress (\S+) (\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d\r?$/gm,
      )) {
        const [, address, date] = m;
        if (
          !isIP(address) ||
          date.length !== 10 ||
          !Number.isFinite(Date.parse(date)) ||
          new Date(date).toISOString().slice(0, 10) !== date
        )
          return next(Error("Invalid observation"));
        records++;
        if (!date.startsWith(month + "-")) continue;
        if (!byDay.has(date)) byDay.set(date, new Set());
        const addresses = byDay.get(date);
        if (!addresses.has(address) && ++total > 500000)
          return next(Error("Index limit"));
        addresses.add(address);
      }
      if (!records || records !== (text.match(/^ExitAddress /gm) || []).length)
        return next(Error("Missing observations"));
      next();
    });
  });
  await pipeline(
    Readable.fromWeb(new XzReadableStream(new Blob([buffer]).stream())),
    limit,
    tar,
  );
  if (!total || !seen.size || byDay.size > 31) throw Error("Empty index");
  return {
    snapshots: seen.size,
    days: [...byDay].map(([date, set]) => [date, [...set].sort()]),
  };
}
if (parentPort && workerData?.archive)
  parseArchive(workerData.archive, workerData.month)
    .then((data) => parentPort.postMessage(data))
    .catch(() => parentPort.postMessage(null));

// Some CollecTor exports retain the descriptor suffix. Deduplicate by instant.
export function snapshotName(path, month) {
  const name = path
    .split("/")
    .at(-1)
    .replace(/-exit-list$/, "");
  if (
    !/^\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d$/.test(name) ||
    name.slice(0, 7) !== month
  )
    return null;
  const iso =
    name.slice(0, 10) + "T" + name.slice(11).replaceAll("-", ":") + ".000Z";
  return Number.isFinite(Date.parse(iso)) && new Date(iso).toISOString() === iso
    ? name
    : null;
}
