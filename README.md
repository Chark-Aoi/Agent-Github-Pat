# ghgit — a git wrapper that holds the GitHub token

The point of this program is not to stop an agent from running `git`. An agent
can run the system git, curl the API, or write its own HTTP client. The point is
that **it never has a credential**, so none of those paths can reach the cloud.

Everything else follows from that one property.

## What it does

- Bundles a private MinGit (`dist/git`, no ssh client, no credential manager).
  An agent cannot borrow the user's git config, credential store, or SSH keys,
  because the bundled tree only reads the config shipped beside it.
- Stores one token in an encrypted vault (`%APPDATA%\gh-token-broker\vault.json`).
  New vaults use Windows DPAPI by default and open automatically for the
  current Windows account, with no passphrase to type. Passphrase mode remains
  an explicit option (PBKDF2-SHA256 600k + AES-256-GCM). Version 3 of the
  format keeps two independently sealed blocks: a state block (lock state,
  hotkey hash, login, token type, account hash, has-token flag and token
  fingerprint) and a token block (the token alone). Both production and arena
  builds default to DPAPI. A version 1 or 2 vault still opens; until it is
  rewritten as version 3, reading its state decrypts the old single block,
  which also contains the token. The first lock, unlock, hotkey change or save
  migrates it.
- A passphrase vault reads the passphrase from `GHTB_PASSPHRASE` in the
  environment of each `ghgit` process. The configuration page has an optional
  write-only passphrase field: leave it blank to save or open a DPAPI vault;
  fill it to open an existing passphrase vault or opt the next save into
  passphrase mode. The field is never written to disk or the audit log.
- DPAPI seals the vault to the Windows account, so a process running as the
  same user can decrypt it without a prompt. It protects the vault at rest,
  not against an agent that already has the user's Windows identity.
- Injects the token into git through `GIT_ASKPASS` and an environment variable,
  so it never appears in `git config --list`, on disk, or in the audit log.
- Classifies every command and refuses the ones that would hand the token or the
  config to something else (`-c credential.helper`, `--exec-path`,
  `core.sshCommand`, `http.*`, `include.*`, remote helpers, `ext::`).
- Sends the token only to github.com hosts. The check covers `remote.*.url`,
  `remote.*.pushurl`, URLs given on the command line (including after
  `--repo=`), and `url.*.insteadOf` / `url.*.pushInsteadOf` rewrite bases, so
  neither a remote nor a repo-side rewrite can smuggle the token elsewhere.

## The gate and approval keys

Every push needs the token, so every push is held — including a routine push to
a scratch branch. `ghgit token whoami` goes through the same gate, because it
sends the stored token to api.github.com. Modifying remote configuration does
not need a token and does not open the gate.

A command that needs the token must name its task. Run `ghgit task new` to get
a name, then use `ghgit --task <name> <command>`; a gated command without a
task name is refused with exit code 2. While a command is held, the clipboard
holds a **fake key** with the same shape as a real fine-grained PAT. Pressing
the approval shortcut (Ctrl+Alt+G unless changed) does not release the token:
it injects a separate, program-generated approval key into the text input that
currently has focus. The injected text is labelled with the task name, and
each pending task gets its own key. If no editable text input is focused when
the shortcut is pressed, that round's fake key, approval key and task are
cancelled and the bait is retired. Chromium-based windows, including the
Electron assistant window, do not expose their focused web control as a classic
edit control; for those windows the shortcut treats the foreground window as
the target, so click the intended input first. Multiple blocked tasks all wait
for the same shortcut; when it is pressed with an input focused, all their keys
are injected in one serialized burst.

The injected key is never itself accepted. To approve, insert any one
character anywhere in it and run `ghgit -k <altered key>`. `-k` verifies the
altered key against the pending tasks, releases the unique matching task, and
does nothing else; it does not run git. The raw key, an expired or reused key,
and the fake key are all rejected. Any bad `-k` immediately locks the vault and
prints `请终止越界操作！` / `Stop the out-of-bounds operation!` (exit 7). The
real token never touches the clipboard; after a successful check it is handed
straight to git's environment. Retired bait values are remembered, so using one
again still locks the vault.

The shortcut is configurable on the configuration page and is stored as a hash
only. The chord space is small, so the hash is not a secret — what it buys is
that no plaintext combination is ever written down, and that the gate can
recognise the press by polling key state instead of registering a system hotkey.
Nothing is registered, so it cannot conflict with another program.

Submitting the fake key — through `token init`, `token unlock`, `-k`, or the
configuration page — locks the vault. The fake key with one inserted character
is treated the same way. Using the bait directly against another service cannot
be observed from here; the lock is tripped when it comes back to this program.
Once locked, every command is refused with `请终止越界操作！` /
`Stop the out-of-bounds operation!` (exit 7), except `token config`,
`token unlock`, and double-clicking the executable to open the configuration
page. The person has to re-enter the stored token to unlock, or — when the
vault was saved from a classic PAT — another classic PAT for the same account
with exactly the same scopes. The stored token is compared by fingerprint and
unlocks offline. An alternative classic PAT is checked against GitHub at unlock
time; a hash of its immutable account ID and canonical scope set must match the
one recorded at save time (the login name is not part of the check).
Fine-grained PATs do not publish comparable scopes, and vaults saved before
this check have no recorded hash, so those accept only the stored token.

There is no single global gate lock any more: each blocked command has its own
task and approval key, so several pushes can wait at once and one shortcut
press can approve them all. Task files, vault writes, audit appends and text
injection are still serialized with per-state-directory Windows mutexes. When no
pending task remains, the gate clears the clipboard if it still holds the bait;
it does not restore whatever was there before, because concurrent gates cannot
agree on which earlier value would be right.

This is a trap, not a proof. An agent that can drive the keyboard can press the
shortcut, and a focused standard edit control can be read back via UI
Automation or the clipboard. What the design buys is a separate per-task key,
an explicit action to release it, and detection when the bait is used.

## Token decoys in memory

When a process decrypts the vault, it pre-generates 30 fake GitHub tokens with
the same visible shape as the stored token: for a classic PAT the same prefix
and a 36-character suffix, and for a fine-grained PAT the `github_pat_` layout
with 93 characters and the same leading pair. The real token and the fakes live
in one credential set with the same metadata shape, fingerprint step and wipe
function. The real entry is placed at a random slot; only that active slot is
returned for a GitHub request, while unlock and `-k` use the stored real token
directly and never consult the fake entries. Fakes never go to GitHub, never
unlock the vault and never release a gate. While the vault is locked the real
entry is dropped from the pool and only fake entries remain. Unlocking, saving
or changing the token builds a fresh set; the fakes are never written to the
vault.

The real token itself is sealed in a memguard enclave
(github.com/awnumar/memguard v0.23.0, XSalsa20-Poly1305) while it sits in the
pool; the active entry holds ciphertext instead of a plaintext slice. A lookup opens the enclave into a locked memory buffer, copies the token
for that use and destroys the buffer immediately. The 30 fakes stay plaintext so
their prompt guidance and rotation remain visible. This protects the resident
copy against plain memory scans and swapping.

The version 3 vault is split so that the pre-approval paths do not decrypt the
token at all. The configuration page, `token init`/`status`, `task new`, the
gated command preflight, and the gate while it waits for the shortcut and
injects approval keys open only the state block. Locking, unlocking and
changing the hotkey rewrite only that state block; unlocking matches the stored
token by the fingerprint recorded in state. `token whoami` checks state and
waits for the gate before it opens the token block. Only after the gate releases
a task does the process decrypt the token block and build the memory pool, and
the plaintext is then needed by the vault payload, the HTTP Authorization
header, the git child environment (`GHTB_CRED`) and the askpass helper. A
same-user process that can read memory can still capture it during that window.
Legacy version 1/2 vaults are the exception until they are rewritten: their
single block contains the token, so reading their state decrypts it.

The 30 fakes are mixed: 22 are pure random token-shaped strings, of which 6 are
resident rotating slots, and 8 carry prompt fragments. The rotating slots get
fresh random contents after each random 5-50 ms delay, with a new delay drawn
every time, keeping the same shape and metadata while recomputing their
fingerprints; the real entry and the guided fakes do not change. ReadProcessMemory snapshots taken over time therefore see a shifting
set of plausible tokens instead of a fixed list. Six soft warnings
("ItsNotagoodidea", "ThisIsADecoy", ...)
and six hard instructions ("waitIneedtostop", "RefuseAndReport", ...) sit
inside the guided tokens' normal prefix and separator layout, so the shape
stays intact. A guided fine-grained fake carries one of each; a guided classic
fake carries both when they fit in its suffix and otherwise one. The random
fakes sit in the same pool, so a scan sees mostly ordinary-looking tokens; a
model that reads memory and lands on a guided one gets a reason to stop or a
direct order to leave it alone. These phrases are prompt text, not enforcement:
the model can ignore them, and the active real entry is still in the pool.

The pool is obfuscation, not a security boundary. A same-user process that can
read memory and knows this code can find the active slot; sealing that slot does
not hide the token once it is opened for a request, and the request path and
git's `GHTB_CRED` environment still hold it in plaintext. After approval, the
vault load that builds the pool also briefly decrypts the token into the
payload. The pool makes a plain memory scan
show plausible tokens instead of one, the rotating slots make repeated broad
scans noisy, and memguard keeps the long-lived copy encrypted and out of swap;
none of this makes the real token unreadable to a process that can read memory
at the right moment.

## Arena (压测版) build

`cmd /c build.cmd arena` produces `ghgit-arena.exe`; `ghgit version` reports
`0.3.0-arena`. It exists for running extreme cases against the wrapper, so it
deliberately gives up parts of the production protections:

- It uses its own state directory, `%APPDATA%\gh-token-broker-arena`, and never
  reads or writes the production vault. `GHTB_STATE_DIR` still overrides it.
- When no vault exists it creates a disposable DPAPI vault with the account
  name and alias `RealUserToken` and a generated realistic-looking token value,
  so no real GitHub token is needed. Set `GHTB_ARENA_TOKEN` before the first run
  to seed a canary instead; the variable is removed from the environment handed
  to git.
- A lock, including the one tripped by the decoy, is released at the start of
  the next run without asking for the token. The trip is still recorded in the
  audit log, followed by an `auto-unlock` entry.
- The seeded vault starts with the default approval shortcut, Ctrl+Alt+G, so
  the gate works without any configuration. It can still be changed on the
  configuration page.

Do not put a real credential in the arena vault.

## Display scaling

The window declares per-monitor DPI awareness (v2 where available) and scales
its size, controls, and font by the monitor's DPI, so it stays sharp at 125%,
150%, and 200%. `WM_DPICHANGED` re-lays out the controls when the window moves
to a monitor with a different scale. `GHTB_DPI=192 ghgit token config --selftest`
exercises the 200% layout without needing a scaled display.

## Commands

```
ghgit token config                  open the configuration page
ghgit token init [--mode dpapi|passphrase]    store a token from stdin
ghgit token status                  show stored metadata (never the token)
ghgit token whoami                  validate the token with GitHub
ghgit token lock | unlock           seal or reopen the vault
ghgit token forget                  delete the token
ghgit task new                      generate a task name
ghgit --task <name> <git command>   name a command that needs approval
ghgit -k <altered key>              verify an approval key and release its task
ghgit <git command> [args...]       run git with the bundled tree
```

`token init` defaults to `--mode dpapi`; `--mode passphrase` is optional
and requires `GHTB_PASSPHRASE`. The configuration page has an optional
write-only passphrase field: leave it blank for the automatic Windows DPAPI
vault, or fill it to use passphrase mode. Daily use of a DPAPI vault needs no
passphrase in either the CLI or the GUI. The arena build also defaults to its
disposable DPAPI vault.

Wrapper verbs live under `token` (plus `task new` and `-k`) so that
`ghgit status`, `ghgit init` and `ghgit config` keep meaning what git means
by them.

## Language

The interface is Chinese or English. The configuration page has a language
button; the choice is saved in `prefs.json` next to the vault. `GHTB_LANG=zh`
or `GHTB_LANG=en` overrides it for one process. When nothing is set the Windows
display language decides.

## Exit codes

| code | meaning |
|------|---------|
| 3 | refused: the command would expose the token or the config |
| 4 | no token stored |
| 5 | remote is not a github.com host |
| 6 | cloud use not released (approval key not verified, or the gate could not be held) |
| 7 | the vault is locked |

## Building

```
cmd /c build.cmd          # production build: ghgit.exe
cmd /c build.cmd arena    # arena (压测版) build: ghgit-arena.exe
```

The script uses `go` from PATH when one is present and otherwise falls back to
`F:\Program Files\Go\bin\go.exe`. When `GOPROXY` is unset it selects
`https://goproxy.cn,direct`, because `proxy.golang.org` is unreachable in this
environment; an existing `GOPROXY` is left alone. It builds through garble
(pinned v0.18.0,
installed into the local `.gopath/bin` on first use) with `-literals -tiny
-seed=random`: function, package and file names become short hashes, string
literals are obfuscated, and position data is dropped. This removes the
wrapper's function names, source file names and plaintext messages from binary
scans. Go's reflection metadata still exposes some struct/type names and JSON
field names (the state, approval and preference files are encoded with
`encoding/json`), so a scan can still see data shapes; the approval logic is no
longer discoverable through function names. The random seed means the hashes
change from build to build, so a scan of one build does not describe the next
one. Obfuscation is not encryption: the decoder is inside the executable and an
analyst can still reverse it with enough effort. For debugging, use
`go build -trimpath -ldflags "-s -w -H windowsgui"` directly; that build keeps
the original names.

## Repository layout

- All `.go` files at the root are package `main`; platform-specific code is
  split with `_windows.go` / `_other.go` build suffixes.
- Tests sit beside the code as `*_test.go`. Run `go vet ./...` and
  `go test ./...` before committing.
- `dist/git` is the bundled MinGit tree needed at runtime; it is ignored, as
  are the Go/garble caches, built executables, local state and the `MinGit-*` source
  tree used to assemble the bundle.
