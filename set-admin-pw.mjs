// Change the admin panel password directly in the database, from the command line.
//
// Usage:
//   node set-admin-pw.mjs <newpassword>
//   node set-admin-pw.mjs          (prompts for the password, input is hidden)
//
// It writes the same bcrypt hash (cost 10) the app uses for login, so the
// new password works immediately in the admin panel. Run it from the project
// folder (the one that contains garment.db).

import bcrypt from 'bcryptjs';
import readline from 'node:readline';
import db from './db.js';

const admins = db.prepare('SELECT id, name, email FROM users WHERE is_admin = 1 ORDER BY id').all();
if (admins.length === 0) {
  console.error('No admin user found in the database. Nothing to change.');
  process.exit(1);
}
if (admins.length > 1) {
  console.warn(`Heads up: found ${admins.length} admin users. Updating all of them.`);
}

function promptPassword() {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question('Enter new admin password: ', (pw) => {
      rl.close();
      resolve(pw);
    });
  });
}

async function main() {
  let password = process.argv[2];
  if (!password) password = await promptPassword();
  password = String(password ?? '').trim();

  if (password.length === 0) {
    console.error('The password must not be empty. Nothing was changed.');
    process.exit(1);
  }
  if (password.length < 8) {
    console.warn(`Warning: that password is under 8 characters. Consider a longer one for a live site.`);
  }

  const hash = await bcrypt.hash(password, 10);
  const update = db.prepare('UPDATE users SET password = ? WHERE id = ?');
  for (const a of admins) {
    update.run(hash, a.id);
    console.log(`Updated admin: ${a.name} <${a.email}> (id=${a.id})`);
  }
  console.log('Done. The admin password was changed — it takes effect on the next login.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
