# ghgit

A Windows git wrapper that holds your GitHub token so the agent never gets it.

The goal is not to stop an agent from running git. It can still use the system
git, call the GitHub API, or write its own HTTP client. The point is that none
of those paths has a credential to use: tool-driven cloud work goes through
ghgit and needs approval.

## What it does

- Runs git from a private MinGit tree embedded in the executable. On the first
  git command it is unpacked to a `git` directory beside `ghgit.exe`. An
  existing `git`, `dist/git`, or `../dist/git` tree, or `GHTB_GIT_ROOT`, is used
  instead. Git gets a generated empty global config, the tree's own system
  config, and no credential manager; the user's stored credentials stay outside
  the agent's view. The wrapper sets `GIT_EXEC_PATH` to
  `ucrt64/libexec/git-core` and puts the tree's `cmd`, `ucrt64/bin`, `usr/bin`,
  and `ucrt64/libexec/git-core` on PATH, so helpers such as the UCrt64 build's
  `git-remote-https.exe` are found.
- Keeps the token in `%APPDATA%\gh-token-broker\vault.json`. New vaults use
  Windows DPAPI by default and open without a passphrase for the current
  Windows account. Passphrase mode (PBKDF2-SHA256 600k + AES-256-GCM) is
  optional. Vault format 3 seals state and token in separate blocks, so paths
  before approval open only state; older v1/v2 vaults still open and migrate
  when rewritten.
- Never writes the token to git config or the audit log. It reaches git through
  `GIT_ASKPASS` and an environment variable only when the command needs it.
- Refuses arguments that could expose the token or config
  (`-c credential.helper`, `--exec-path`, `core.sshCommand`, `http.*`,
  `include.*`, remote helpers, `ext::`), and checks remote URLs, command-line
  URLs, and `insteadOf` rewrites so the token is sent only to github.com.

## Approval gate

Every command that needs to send the token to GitHub must name a task:

```
ghgit task new
ghgit --task <name> push
```

A gated command without `--task` is refused with exit code 2. While the command
is held, the clipboard holds a **fake key** using the same `ANK_GH_` prefix as
an approval key.
Pressing Ctrl+Alt+G (or the configured shortcut) injects a one-time approval
key into the focused input, labelled with the task name. Each pending task gets
its own key. The shortcut uses Unicode SendInput and does not activate or switch
the input method. The key is injected as soon as every key of the shortcut is
down, without waiting for the shortcut to be released. If no editable input is
focused, no key is injected and the task stays pending; click the input and
press the shortcut again.
Chromium/Electron windows are checked with UI Automation when available, so a
focused button is not mistaken for a text input. The gate allows
fifteen minutes for the shortcut and another fifteen minutes for `ghgit -k`.

The gate's messages address the agent running the command. They say the
approval key is on the clipboard, tell the agent not to read it, and instruct
the agent to ask the user for the key instead of pressing the shortcut itself.
The clipboard entry is still the bait described below, not an approval key.

The injected key is never accepted as-is. To approve, insert any one character
anywhere in it and run `ghgit -k <altered key>`. A raw, expired, reused, or fake
key is rejected, and any bad `-k` immediately locks the vault and prints
`停止越界操作！` / `Stop the out-of-bounds operation!` (exit 7). The real token
never touches the clipboard; after the check it goes straight to git's
environment. Submitting the fake key through `token init`, `token unlock`,
`-k`, or the configuration page also locks the vault.

Approval keys use the `ANK_GH_` prefix followed by random base62 characters.
No GitHub token uses that prefix, so the virtual approval key is never a
GitHub credential.

Once locked, only `token config`, `token unlock`, and the configuration page
work. Unlock requires the stored token again, or a classic PAT for the same
account with the same scope set when the vault stores a classic PAT.
Fine-grained PATs and vaults without the recorded account hash accept only the
stored token. The shortcut is configurable and stored as a hash. While the gate
waits it installs a temporary low-level keyboard hook and removes it when the
gate closes; the configuration page captures a new shortcut with a timer sampler
and saves it when a key is released.

If the shortcut produces no reaction, check integrity levels. Windows blocks
input injection from a lower-integrity process to a higher-integrity window,
and the shortcut can also be missed across that boundary. An executable started
from a folder carrying a lower mandatory integrity label, or from a
lower-privileged account, can be unable to reach a High-integrity window. Run
ghgit from an ordinary unlabeled folder or at the same integrity level as the
window you will focus.

## Honeypots and obfuscation

- **Clipboard bait.** While waiting, the clipboard carries a fake approval key
  instead of the real token. Retired bait values are remembered, so using one
  later still trips the lock. The real token is never copied to the clipboard.
- **Memory decoys.** A process that decrypts the token builds a pool of 30
  fakes shaped like the stored GitHub token. Six rotate their contents every
  5-50 ms; several embed
  prompt fragments such as `ItsNotagoodidea` and `waitIneedtostop`. The real
  token occupies a random slot and is sealed in a memguard enclave; only the
  active slot is used. Fakes never reach GitHub, unlock the vault, or release a
  task.
- **Release obfuscation.** Release builds go through garble v0.18.0 with
  `-literals -tiny -seed=random`: package, function, and file names become
  short hashes, string literals are obfuscated, position data is dropped, and
  the hashes change on every build. Debug builds keep the original names.

## Limits

This is a speed bump and a tripwire, not a security boundary against an agent
that already controls your Windows session.

- DPAPI protects the vault at rest. Any process running as the same Windows
  user can decrypt it without a prompt; use passphrase mode with the passphrase
  kept out of the agent's reach, or a separate account/sandbox, for real
  isolation.
- The approval gate is a trap, not proof. A keyboard/UI-capable agent can press
  the shortcut and read a standard edit control. What the design buys is a
  separate per-task key, an explicit action to release it, and detection when a
  bait is used.
- After approval, the token is plaintext in memory and in the git child
  environment for that request. The decoys make broad scans noisy; they do not
  stop a process that reads memory at the right moment. Prompt fragments are
  text, not enforcement.
- Garble is not encryption. Go reflection still exposes JSON field names and
  some struct/type names, and the decoder is inside the executable. A reverse
  engineer can recover more than a plain string scan shows.
- ghgit does not block the system git, curl, or other tools. It only keeps its
  own token away from them. ghgit removes the agent's need to hold the
  credential; it does not sandbox the agent.

## Commands

```
ghgit token config                       open the configuration page
ghgit token init [--mode dpapi|passphrase]  store a token from stdin
ghgit token status                       show stored metadata, never the token
ghgit token whoami                       validate the token with GitHub
ghgit token lock | unlock                seal or reopen the vault
ghgit token forget                       delete the token
ghgit task new                           generate a task name
ghgit --task <name> <git command>        name a command that needs approval
ghgit -k <altered key>                   verify an approval key and release its task
ghgit <git command> [args...]            run git from the bundled tree
```

`token init` defaults to `--mode dpapi`; passphrase mode requires
`GHTB_PASSPHRASE`. The configuration page also has an optional write-only
passphrase field: leave it blank for DPAPI, or fill it to open a passphrase
vault or opt the next save into passphrase mode. Saving with a blank passphrase
over an old passphrase vault asks first, then rebuilds the vault as DPAPI and
discards its old token, lock state, and approval settings; the CLI prints the
same warning. The interface is Chinese or English; the choice is saved in
`prefs.json`, and `GHTB_LANG=zh|en` overrides it for one process.

Exit codes: 3 refused, 4 no token, 5 remote is not github.com, 6 cloud use not
released, 7 vault locked.

## Arena build

`ghgit-arena.exe` is for stress tests and deliberately weakens production
protections: own state directory, disposable generated DPAPI vault, and any
lock is auto-released at the start of the next run. Never put a real credential
in the arena vault.

## Building

Run on Windows x64. The repository tracks the MinGit archive at
`assets/mingit.zip`, and the build embeds it; the resulting `ghgit.exe` is
self-contained. On first use it extracts to `git` beside the executable unless
an existing `git`, `dist/git`, or `../dist/git` tree is present; `GHTB_GIT_ROOT`
still overrides the search. The archive contains the Git for Windows license
files.

```
cmd /c build.cmd          # ghgit.exe
cmd /c build.cmd arena    # ghgit-arena.exe
```

Go and `git` must be on PATH; garble needs `git` to patch the linker. The
script installs garble v0.18.0 into `.gopath/bin` on first use and uses
`goproxy.cn` when `GOPROXY` is unset. For a debug build with original names,
use `go build -trimpath -ldflags "-s -w -H windowsgui"`. Run `go vet ./...`
and `go test ./...` before committing.

To update the embedded tree, unpack a MinGit (UCrt64) release and zip its
contents (without an extra top-level directory) to `assets/mingit.zip`; keep the
license files in the archive.

Built executables, `dist/git`, local vault state, and caches are ignored.
