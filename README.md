# Approval broker

AI agents running on your Mac under your user account can use any account you leave signed in, at any time. A web page or email they read can trick them into doing it.

Approval broker is a macOS service that keeps the sign-in where agents cannot read it. An agent asks for one kind of access and gives a reason. macOS asks you for Touch ID or your password. If you approve, the agent gets that access for up to 60 minutes. It ends early if the Mac locks, sleeps or switches user.

It covers reading Gmail, Google Calendar and Google Drive, and writing to Drive, through Google's MCP servers. (MCP is the protocol agents use to call tools.)

## Current state

**This is experimental. AI agents built it and reviewed it. No human has done a security review.** Do not rely on it to protect anything.

An AI audit on December 28, 2026 found problems in the build, sign-in, proxy, log and prompt. This version fixes them. The audit worked by reading the code and ran no attacks.

On the same day, the version before those fixes was installed on one Mac and tried there with a made-up secret only.

- **Worked:** approving with Touch ID, and a test call while access was open. The same call was refused after the Mac was locked, after a 1-minute limit ran out, and after `approval end`.
- **Not tried there yet:** sleep, switching users, approving with the Mac password, any real Google account, and this version.

If you find a problem, please open an issue.

## How one request works

1. The agent runs `approval request gmail-read 'reason' 30`. The command talks to a service running as root, over a local socket. That socket accepts four commands: `request`, `status`, `end` and `revoke`.
2. The service checks that the Mac is unlocked and you are the active user. It also checks that nothing else is open, that a minute has passed since the last prompt, and that you have not refused three times in a row. After three refusals it stops asking for an hour. Locking and unlocking the Mac does not change that.
3. The service reads the saved sign-in, which is encrypted with its own random key. That key is itself sealed by a Secure Enclave key that needs you to be present.
4. A small prompt program, running as you, shows the macOS prompt with the kind of access, the time limit and the agent's reason, labelled as untrusted. If you approve, the Secure Enclave opens the random key and the prompt program hands it back to the service. A plain "yes" from the prompt program is not enough, because the service needs the key to decrypt the sign-in.
5. The service decrypts the Google refresh token and trades it with Google for a short-lived access token. It refuses if Google granted more or less access than expected.
6. The service starts a proxy under a separate account that cannot log in, and passes it the access token through a private pipe. The proxy listens on a fixed port on this Mac only. The agent's MCP client calls it with no token, and the proxy adds the token.
7. The proxy allows only listed tools and a few MCP methods, and sends only to one Google address. It sends each call only after the service confirms that the call is in the log. It passes back only the headers MCP needs, and cuts off a reply that contains the access token. The log has times, kinds of access, methods, tool names, whether each call was allowed, and HTTP status codes. It does not have what tools return, the agent's reasons, the contents of calls, or tokens. Repeated refusals share one line with a count, written after an hour or when the service stops.
8. Access ends when time runs out, anyone runs `approval end`, the Mac locks or sleeps, the user switches, the log cannot be written, or the service stops. The service kills the proxy. The proxy also stops itself at the deadline, after sleep, or if the service dies.

## What each part can do

| Part | Runs as | Can | Cannot |
| --- | --- | --- | --- |
| Service | root | Read and change the encrypted sign-ins, settings and log. See the refresh token when you sign in and each time you approve. | Open a saved sign-in without your approval. |
| Prompt program | you | Seal and open the random key. | See a Google token. It also refuses, before prompting, a sealed key that opens without a person. |
| Proxy | `_approvalproxy`, which cannot log in | Use one short-lived access token for one kind of access. | See the refresh token. |
| Agent | you | Ask for access, check status, end access, ask to revoke, and call the allowed tools while access is open. | Save a sign-in, change settings, read the log, or read a token from the service's files. |

Revoking needs your approval too.

## What it does not stop

- Any program on the Mac, not only the agent that asked, can use access while it is open and keep what it reads.
- An agent can give a false reason, and you can approve it.
- An agent can draw a fake password window. Prefer Touch ID, and do not type your Mac password into a window you did not expect.
- An agent might be able to cover a real prompt with its own window. Nobody has checked whether macOS allows that. Cancel if anything is on top of the prompt or explains it to you. To check it yourself, run `swift tests/window-check.swift` while a trial prompt is open, and see which one is on top.
- Anything with `sudo` gets around all of this. An agent running while you use `sudo` may be able to read your password or use `sudo` right after you. Stop every agent first, use a new Terminal window, and run `sudo -k` afterwards.
- While you sign in to Google, an agent could open its own Google page and hope you approve that one. [docs/google.md](docs/google.md) explains how to avoid it.
- An agent that can control your signed-in browser, or use an older Google connection you left in place, does not need this service.
- While no access is open, another program can listen on the same local port, collect what an agent sends there, and send back false answers. It gets no Google token.
- Ending access cannot take back a request already sent. The service checks the lock once a second, so there can be about a second's delay.
- Other programs can slow down `approval end` a little by keeping the agents' socket busy. `sudo /Library/ApprovalService/approval end` uses a separate socket that they cannot reach, and locking the Mac always works.
- Ending access stops the proxy but does not cancel the access token at Google. If someone had managed to copy that token, it would work until Google expires it.
- The proxy looks for the access token in replies as plain text or with JSON escapes. It would miss a token that Google's server had encoded some other way.
- The service trusts the Mac's normal certificate list. Whoever controls a certificate authority added to this Mac, and its network traffic, could pose as Google.

## Build and test

You need a Mac with a Secure Enclave and the Xcode command line tools. It has only been built on Apple silicon.

```sh
./build
```

This downloads Go 1.27.5, a pinned copy of iron-proxy, and the Go modules both programs need, and checks each against a hash in this repo. It applies `iron.patch`, builds three programs, and runs all of this project's tests and iron-proxy's own tests for the two packages the patch changes. It ignores your own Go and its settings. Downloads stay in `.cache`, which takes about 2 GB. It installs nothing.

This project's tests use fake accounts, a fake Google server and fake system commands for the installer. They show no prompt, use no `sudo` and never contact Google.

## Install, try and remove

If your changes are committed, `./build` ends by packing the commit into `dist/source.tar` and printing its SHA-256 and an install command.

The install command does not use the programs you just built, because any program running as you could have changed them. It copies the source archive to a folder only root can open, checks its SHA-256, and builds everything again there. That build starts with an empty environment. It uses only that archive, downloads with known hashes, macOS, and Apple's command line tools. It stops if a program other than root could change those tools. It needs the internet and takes a few minutes.

That leaves the command itself, so check it before you paste it:

1. Read the code at the commit you want.
2. Get the archive's SHA-256 from somewhere the agents on this Mac cannot change, such as a second computer or a reviewer. It is the same for everyone at the same commit: `git -c tar.umask=0022 -c core.autocrlf=false archive --format=tar COMMIT | shasum -a 256`.
3. Stop every agent and open a new Terminal window. Check that the command has that SHA-256 and matches the one at the end of `build`, then paste it. Run `sudo -k` afterwards.

The installer stops if any part of the service already exists. If a later step fails, it removes only what it added. It creates:

- programs in `/Library/ApprovalService`
- private state in `/private/var/db/approval-service`
- the agents' socket in `/private/var/run/approval-service`
- a launchd file, `/Library/LaunchDaemons/local.approval-service.plist`
- an account named `_approvalproxy`

Google access is off after an install. Try it first with a made-up secret, which never leaves the Mac:

```sh
sudo /Library/ApprovalService/approval trial
/Library/ApprovalService/approval call
/Library/ApprovalService/approval request trial 'testing' 5
/Library/ApprovalService/approval call
/Library/ApprovalService/approval end
/Library/ApprovalService/approval call
```

The three `call` lines should start with `closed`, `works` and `closed`. `call` does not check the lock itself, so you can also use it to test what happens after you lock the Mac or put it to sleep. Run it before `status`, which does check.

To connect a Google account, see [docs/google.md](docs/google.md).

To remove everything:

```sh
sudo /Library/ApprovalService/uninstall
```

It says what it will remove and asks first. It does not cancel access at Google. For that, first run `/Library/ApprovalService/approval revoke LEVEL` with one of the Google levels. That cancels all Google access set up here, not only that level.

To upgrade, remove the old version, install the new one, and sign in again.

## Where the important code is

- `native/core/broker.go`: rules for asking, opening and ending access
- `native/core/vault.go`: encryption of saved sign-ins
- `native/core/server.go`: the sockets and who may use them
- `native/core/session.go` and `session.c`: lock, user and sleep checks
- `Presence.swift`: the prompt and the Secure Enclave key
- `native/mcpproxy/proxy.go`: starts the proxy and logs its calls
- `iron.patch`: the changes to iron-proxy, including the check on replies
- `native/google`: Google sign-in, permissions and allowed tools
- `compile`: downloads, checks and builds everything
- `install` and `uninstall`: what root runs

## Credit

The proxy is [iron-proxy](https://github.com/paradigmxyz/iron-proxy), Apache License 2.0, with the changes in `iron.patch`. The license text and the list of changed files are in `third_party/iron-proxy`. The iron-proxy authors did not write or review those changes.
