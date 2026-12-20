import { backup, DatabaseSync } from "node:sqlite";
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scrypt,
} from "node:crypto";
import { promisify } from "node:util";
import { pipeline } from "node:stream/promises";
import { createReadStream, createWriteStream } from "node:fs";
import {
  readFile,
  mkdir,
  writeFile,
  appendFile,
  unlink,
  readdir,
  rename,
  stat,
  mkdtemp,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const derive = promisify(scrypt);
export async function saveBackup(db, root, pass) {
  if (!pass || pass.length < 24) throw Error("Use at least 24 characters");
  const folder = join(root, "backups");
  await mkdir(folder, { recursive: true, mode: 0o700 });
  const target = join(folder, Date.now() + ".sentinel");
  const work = await mkdtemp(join(root, ".snapshot-")),
    file = join(work, "snapshot.db");
  try {
    await backup(db, file);
    const salt = randomBytes(16),
      iv = randomBytes(12);
    const cipher = createCipheriv(
      "aes-256-gcm",
      await derive(pass, salt, 32),
      iv,
    );
    await writeFile(target + ".tmp", Buffer.concat([salt, iv]), {
      mode: 0o600,
      flag: "wx",
    });
    await pipeline(
      createReadStream(file),
      cipher,
      createWriteStream(target + ".tmp", { flags: "a" }),
    );
    await appendFile(target + ".tmp", cipher.getAuthTag());
    await rename(target + ".tmp", target);
    for (const name of (await readdir(folder))
      .filter((n) => /^\d{13}\.sentinel$/.test(n))
      .sort()
      .slice(0, -7))
      await unlink(join(folder, name));
    return target;
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}
export async function restore(source, out, pass) {
  if (!pass) throw Error("Set BACKUP_KEY");
  const b = await readFile(source);
  const d = createDecipheriv(
    "aes-256-gcm",
    await derive(pass, b.subarray(0, 16), 32),
    b.subarray(16, 28),
  );
  d.setAuthTag(b.subarray(-16));
  const plain = Buffer.concat([d.update(b.subarray(28, -16)), d.final()]);
  await writeFile(out, plain, { flag: "wx", mode: 0o600 });
  const db = new DatabaseSync(out, { readOnly: true });
  try {
    if (db.prepare("PRAGMA integrity_check").get().integrity_check !== "ok")
      throw Error("Integrity check failed");
  } finally {
    db.close();
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  await restore(process.argv[2], process.argv[3], process.env.BACKUP_KEY);
