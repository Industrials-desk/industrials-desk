# Industrials desk

A private study page. The page itself is in `desk.bin`, encrypted, and it opens only with an invite link.
Nothing readable from the page is stored in this repository.

## How it works

- `index.html` is a lock screen with a small loader.
- `desk.bin` is the whole page in one file, compressed and then encrypted with AES-256-GCM.
- The key is not in this repository. It travels in the invite link after the `#` sign, which browsers do
  not send to any server. The loader saves it in the visitor's browser and removes it from the address.

## Building

The plain page is kept somewhere else. `tools/lock.mjs` packs it into `desk.bin` and writes `index.html`
from `tools/shell.html`:

    DESK_KEY=<access code> node tools/lock.mjs --src <folder with the plain page>

Use the same access code for every build, or links that were already handed out stop working.
To change the access code on purpose, build once with `--new-key` in place of `DESK_KEY`. It prints the
new code a single time.
