// Builds the public, locked copy of the site.
//
//   DESK_KEY=<access code> node tools/lock.mjs --src <folder with the plain site> [--out <this repository>]
//   node tools/lock.mjs --src <folder> --new-key      (first build, or to change the key: makes one and prints it once)
//
// What it writes into --out: index.html (a lock screen and a loader, from tools/shell.html), desk.bin (the
// whole site in one encrypted file), .nojekyll and robots.txt. Nothing readable from the site is written.
// The key is never written anywhere: keep it outside this repository. Use the same key for every build,
// or every invite link already handed out stops working.
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { createCipheriv, createHash, randomBytes, webcrypto } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const arg = name => { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : ''; };
const die = msg => { console.error('lock: ' + msg); process.exit(1); };

const SRC = resolve(arg('src') || die('give --src, the folder that holds the plain index.html'));
const OUT = resolve(arg('out') || join(HERE, '..'));
if ((SRC + sep).startsWith(OUT + sep) || SRC === OUT) die('--src must be outside the public folder, or the plain site would be published');
if (!existsSync(join(SRC, 'index.html'))) die('no index.html in ' + SRC);

// ---- the key: 32 random bytes, written as 43 characters
let KEY = process.env.DESK_KEY || '';
if (args.includes('--new-key')) {
  if (KEY) die('--new-key and DESK_KEY together: pick one');
  KEY = randomBytes(32).toString('base64url');
  console.log('NEW KEY (shown once, keep it outside this repository): ' + KEY);
}
if (!/^[A-Za-z0-9_-]{43}$/.test(KEY)) die('set DESK_KEY to the 43-character access code, or pass --new-key to make a new one');
const keyBytes = Buffer.from(KEY, 'base64url');
if (keyBytes.length !== 32) die('the access code does not decode to 32 bytes');

// ---- read the plain page
const read = f => readFileSync(join(SRC, f), 'utf8');
const page = read('index.html');
const title = (page.match(/<title>([^<]*)<\/title>/) || [])[1] || '';
const bodyOpen = page.match(/<body([^>]*)>/);
const bodyEnd = page.lastIndexOf('</body>');
if (!bodyOpen || bodyEnd < 0) die('index.html has no body');
const bodyAttrs = {};
for (const m of bodyOpen[1].matchAll(/([a-zA-Z-]+)="([^"]*)"/g)) bodyAttrs[m[1]] = m[2];
let html = page.slice(bodyOpen.index + bodyOpen[0].length, bodyEnd);

const scriptFiles = [];
html = html.replace(/[ \t]*<script src="([^"]+)"><\/script>\n?/g, (m, src) => {
  if (/^[a-z]+:|^\/\//i.test(src)) die('index.html loads a script from outside: ' + src);
  scriptFiles.push(src); return '';
});
if (/<script[\s>]/i.test(html)) die('index.html has an inline script in its body; move it into a file so it is not dropped');
if (!scriptFiles.length) die('index.html loads no scripts');

const head = page.slice(0, bodyOpen.index);
const cssFiles = [], fontTags = [];
for (const m of head.matchAll(/<link\b[^>]*>/g)) {
  const tag = m[0], href = (tag.match(/href="([^"]+)"/) || [])[1] || '';
  if (/rel="stylesheet"/.test(tag) && !/^[a-z]+:|^\/\//i.test(href)) cssFiles.push(href);
  else if (/^https:\/\/fonts\.(googleapis|gstatic)\.com/.test(href)) fontTags.push(tag);
}
let css = cssFiles.map(read).join('\n');
let scripts = scriptFiles.map(read);

// ---- pictures the page loads from its own folder travel inside the bundle
const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', svg: 'image/svg+xml' };
const inlined = [];
for (const f of readdirSync(SRC)) {
  const ext = f.split('.').pop().toLowerCase();
  if (!MIME[ext] || !statSync(join(SRC, f)).isFile()) continue;
  const uri = 'data:' + MIME[ext] + ';base64,' + readFileSync(join(SRC, f)).toString('base64');
  const swap = s => s.split('"' + f + '"').join('"' + uri + '"').split("'" + f + "'").join("'" + uri + "'").split('url(' + f + ')').join('url(' + uri + ')');
  const before = html.length + css.length + scripts.reduce((n, s) => n + s.length, 0);
  html = swap(html); css = swap(css); scripts = scripts.map(swap);
  if (html.length + css.length + scripts.reduce((n, s) => n + s.length, 0) !== before) inlined.push(f);
}

// ---- pack, compress, encrypt.  File layout: "DSK1", one flag byte (1 = gzip), 12-byte IV, ciphertext, 16-byte tag.
const payload = Buffer.from(JSON.stringify({ v: 1, built: new Date().toISOString(), title, bodyAttrs, css, html, scripts }), 'utf8');
const packed = gzipSync(payload, { level: 9 });
const header = Buffer.concat([Buffer.from('DSK1', 'latin1'), Buffer.from([1])]);
const iv = randomBytes(12);
const cipher = createCipheriv('aes-256-gcm', keyBytes, iv);
cipher.setAAD(header);
const sealed = Buffer.concat([cipher.update(packed), cipher.final()]);
const bin = Buffer.concat([header, iv, sealed, cipher.getAuthTag()]);

// ---- check it the way the browser will open it, before anything is written
const subtle = webcrypto.subtle;
const k2 = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
const back = Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: bin.subarray(5, 17), additionalData: bin.subarray(0, 5) }, k2, bin.subarray(17)));
if (!gunzipSync(back).equals(payload)) die('self-check failed: the bundle does not open back to the same page');

// ---- the public shell
const build = createHash('sha256').update(bin).digest('hex').slice(0, 12);
const icon = 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#101820"/><path d="M8 21.5 13 15.5 17.5 18.5 23.5 10" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/><circle cx="23.5" cy="10" r="3.4" fill="#FFC72C"/></svg>');
const shell = readFileSync(join(HERE, 'shell.html'), 'utf8')
  .split('__TITLE__').join('Industrials desk')
  .split('__ICON__').join(icon)
  .split('__FONTS__').join(fontTags.join('\n'))
  .split('__BUILD__').join(build);
if (/__[A-Z]+__/.test(shell)) die('shell.html still has an unfilled placeholder');

// ---- nothing that is written may contain the key
for (const [name, text] of [['index.html', shell], ['desk.bin', bin.toString('latin1')]]) if (text.includes(KEY)) die('the key appears in ' + name);

writeFileSync(join(OUT, 'index.html'), shell);
writeFileSync(join(OUT, 'desk.bin'), bin);
writeFileSync(join(OUT, '.nojekyll'), '');
writeFileSync(join(OUT, 'robots.txt'), 'User-agent: *\nDisallow: /\n');
console.log('page    ' + title + '  (' + scriptFiles.length + ' scripts: ' + scriptFiles.join(', ') + '; styles: ' + cssFiles.join(', ') + ')');
console.log('inlined ' + (inlined.join(', ') || 'no pictures'));
console.log('bundle  ' + payload.length + ' bytes plain, ' + packed.length + ' compressed, ' + bin.length + ' in desk.bin');
console.log('build   ' + build + '   key fingerprint ' + createHash('sha256').update(keyBytes).digest('hex').slice(0, 8));
console.log('wrote   index.html, desk.bin, .nojekyll, robots.txt in ' + OUT);
