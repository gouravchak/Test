// Backs up garment.db using SQLite's VACUUM INTO (consistent snapshot, safe while the server runs),
// keeps the newest 7 copies in ./backups/. Usage: node backup.mjs (or npm run backup).
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, readdirSync, unlinkSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcPath = path.join(__dirname, 'garment.db');
const dir = path.join(__dirname, 'backups');
mkdirSync(dir, { recursive: true });

const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const destPath = path.join(dir, `garment-${stamp}.db`);

const db = new DatabaseSync(srcPath, { readOnly: true, open: true });
db.exec(`VACUUM INTO '${destPath.replace(/'/g, "''")}'`);
db.close();

const KEEP = 7;
const files = readdirSync(dir).filter((f) => f.startsWith('garment-') && f.endsWith('.db')).sort();
for (const old of files.slice(0, -KEEP)) unlinkSync(path.join(dir, old));
console.log(`Backup saved: ${destPath} (keeping newest ${KEEP})`);
