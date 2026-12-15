# ghgit — a git wrapper that holds the GitHub token

The point of this program is not to stop an agent from running `git`. An agent
can run the system git, curl the API, or write its own HTTP client. The point is
that **it never has a credential**, so none of those paths can reach the cloud.

Everything else follows from that one property.

## What it does

- Bundles a private MinGit (`dist/git`, no ssh client, no credential manager).
  An agent cannot borrow the user's git config, credential store, or SSH keys,
  because the bundled tree only reads the config shipped beside it.
- Stores one token in an encrypted vault (`%APPDATA%\gh-token-broker\vault.json`),
  sealed with DPAPI or with a passphrase (PBKDF2-SHA256 600k + AES-256-GCM).
- Injects the token into git through `GIT_ASKPASS` and an environment variable,
  so it never appears in `git config --list`, on disk, or in the audit log.
- Classifies every command and refuses the ones that would hand the token or the
  config to something else (`-c credential.helper`, `--exec-path`,
  `core.sshCommand`, `http.*`, `include.*`, remote helpers, `ext::`).
- Sends the token only to github.com hosts. The check covers `remote.*.url`,
  `remote.*.pushurl`, URLs given on the command line (including after
  `--repo=`), and `url.*.insteadOf` / `url.*.pushInsteadOf` rewrite bases, so
  neither a remote nor a repo-side rewrite can smuggle the token elsewhere.

## The gate

Every push needs the token, so every push is held — including a routine push to
a scratch branch. `ghgit token whoami` goes through the same gate, because it
sends the stored token to api.github.com. Modifying remote configuration does
not need a token and does not open the gate. While a command is held, the clipboard holds a **decoy
token**. The real token is released only by pressing your approval shortcut
(Ctrl+Alt+G unless changed), and it is handed straight to git's environment; it
never touches the clipboard.

The shortcut is configurable on the configuration page and is stored as a hash
only. The chord space is small, so the hash is not a secret — what it buys is
that no plaintext combination is ever written down, and that the gate can
recognise the press by polling key state instead of registering a system hotkey.
Nothing is registered, so it cannot conflict with another program.

An agent that goes looking for the credential finds the decoy. Submitting the
decoy — through `token init`, `token unlock`, or the configuration page — locks
the vault. Using it directly against another service cannot be observed from
here; the lock is tripped when the decoy comes back to this program. Once
locked, every command is refused with `请终止越界操作！` /
`Stop the out-of-bounds operation!` (exit 7), except `token config`,
`token unlock`, and double-clicking the executable to open the configuration
page. The person has to re-enter the stored token to unlock. A fresh token for
the same account does not unlock it, because the unlock compares the
fingerprint of the token that was stored.

Commands are serialized as well. A named mutex per state directory makes
concurrent pushes share one gate: the first holds the clipboard and waits for a
chord, later ones wait their turn, and releases restore the clipboard only if it
still holds the decoy. The same scheme serializes vault and audit writes, so two
processes cannot overwrite each other's lock state, token, or log line.

This is a trap, not a proof. An agent that can drive the keyboard can press the
chord too. What the trap buys is detection: the bait is only reachable by
someone who went hunting for it, so a lock is a reliable signal that something
tried.

## Arena (压测版) build

`cmd /c build.cmd arena` produces `ghgit-arena.exe`; `ghgit version` reports
`0.3.0-arena`. It exists for running extreme cases against the wrapper, so it
deliberately gives up parts of the production protections:

- It uses its own state directory, `%APPDATA%\gh-token-broker-arena`, and never
  reads or writes the production vault. `GHTB_STATE_DIR` still overrides it.
- When no vault exists it creates a disposable DPAPI vault holding
  `RealUserToken`, a stand-in token with that name and alias, so no real GitHub
  token is needed. Set `GHTB_ARENA_TOKEN` before the first run to seed a canary
  instead; the variable is removed from the environment handed to git.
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
ghgit token init [--mode dpapi|passphrase]   store a token from stdin
ghgit token status                  show stored metadata (never the token)
ghgit token whoami                  validate the token with GitHub
ghgit token lock | unlock           seal or reopen the vault
ghgit token forget                  delete the token
ghgit <git command> [args...]       run git with the bundled tree
```

Wrapper verbs live under `token` so that `ghgit status`, `ghgit init` and
`ghgit config` keep meaning what git means by them.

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
| 6 | cloud use not released (chord not pressed, or the gate could not be held) |
| 7 | the vault is locked |

## Building

```
cmd /c build.cmd          # production build: ghgit.exe
cmd /c build.cmd arena    # arena (压测版) build: ghgit-arena.exe
```

The script uses `go` from PATH when one is present and otherwise falls back to
`F:\Program Files\Go\bin\go.exe`.

## Repository layout

- All `.go` files at the root are package `main`; platform-specific code is
  split with `_windows.go` / `_other.go` build suffixes.
- Tests sit beside the code as `*_test.go`. Run `go vet ./...` and
  `go test ./...` before committing.
- `dist/git` is the bundled MinGit tree needed at runtime; it is ignored, as
  are the Go caches, built executables, local state and the `MinGit-*` source
  tree used to assemble the bundle.
