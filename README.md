# iectl - cli for the IE generation products

## Overview

The **iectl** is a command-line interface written in **Go** that simplifies various utility tasks related to our product. It provides a set of useful commands for developers, administrators, and power users to automate workflows, perform maintenance, and manage configurations efficiently.

## Features

- **Task Automation**: Automate everyday tasks with simple commands.
- **Discover devices**: Find available DEIF devices on the local network.

## Installation

### Windows users: use `winget`
Users running Windows 10 May 2020 Update or later, install iectl by entering:

```
winget install --exact DEIF.iectl
```

Upgrade using the following command:
```
winget upgrade --exact DEIF.iectl
```


### Download Pre-built Binary

We provide pre-built binaries for Linux and Windows.

1. Visit the [Releases Page](https://github.com/deif/iectl/releases) and download the latest version for your OS.
2. Extract the binary and move it to a directory in your `PATH`, such as `/usr/local/bin/` or `~/bin/` on Linux or add it to your environment variables on Windows.
3. Ensure the binary is executable:
   ```sh
   chmod +x iectl
   ```
4. Verify the installation:
   ```sh
   iectl version
   ```

## Usage

Once installed, you can run the CLI tool using:

```sh
iectl [command] [options]
```

### Available Commands

| Command                        | Description                                   |
| ------------------------------ | --------------------------------------------- |
| `browse`                       | Browse DEIF devices on the network           |
| `discover`                     | Discover DEIF devices on the network         |
| `version`                      | Print version info on iectl                  |
| `bsp install <firmware>`       | Install firmware on device                   |
| `bsp factory-reset`            | Reset device to factory state                |
| `bsp changepassword`           | Change an account password on one device     |
| `bsp hostname <new hostname>`  | Get or set hostname                          |
| `bsp restart`                  | Reboots device                               |
| `bsp status`                   | General device status                        |
| `bsp session`                  | Interactive session with device              |
| `bsp ssh`                      | Open SSH sessions to one or many targets     |
| `bsp service rdp [enable\|disable\|status]` | Get or enable/disable RDP                |
| `bsp service ssh [enable\|disable\|status]` | Get or enable/disable SSH                |
| `bsp sshkey`                   | Get SSH public key for root user             |
| `bsp sshkey set <keyfile>`     | Set SSH public key for root user             |
| `bsp sshkey remove`            | Remove SSH public key for root user          |
| `help`                         | Displays help information                     |

For more details, use:

```sh
iectl help [command]
```

### IPv6 link-local targets

Put the address and its local interface in brackets, and quote it in the shell:

```sh
iectl bsp status --target '[fe80::226:77ff:fe0b:f976%enp0s20f0u3]'
```

Replace `enp0s20f0u3` with the interface connected to the device. Use a
literal `%` in `--target`, not the URL-escaped `%25`. To use a non-default
HTTPS port, append it after the closing bracket (for example, `]:8443`).

## Device trust and saved passwords

Enroll a device by checking its HTTPS public-key fingerprint against a trusted
source, then accepting the prompt:

```sh
iectl bsp status --target controller.local --tofu
```

Trust is checked **before sending credentials**, including reconnections and
token refresh. Each TLS handshake first checks the system CA trust store,
certificate hostname, validity, and server-authentication usage. If verification
succeeds, iectl does not consult or update its TOFU database—even if it contains
an old pin. Customers can install their CA in the system trust store and renew
server certificates or rotate server keys without TOFU re-enrollment.

If system verification fails, iectl checks an existing TOFU public-key pin, or
asks to enroll an unknown key when `--tofu` is supplied. A matching TOFU pin can
accept a self-signed or expired certificate. Without a pin or enrollment approval,
the connection fails.

For unattended enrollment, pass `--tofu=SHA256:<base64>` with the expected
TLS public-key fingerprint obtained from a trusted source (the same format
shown by `iectl trust list`). An exact match enrolls or replaces the hostname's
pin without prompting. A mismatch fails before credentials are sent and leaves
saved trust unchanged, even if the certificate is otherwise trusted. The supplied
fingerprint applies to every target in that invocation.

Credential lookup first uses the TLS public-key SHA256 fingerprint and username.
If no record exists for that fingerprint, `--tofu` or `--insecure` also allows
lookup by the locally recorded hostname/address (including port) and username.
For a changed self-signed key, `--tofu` requires accepting the new fingerprint
interactively or supplying it explicitly before sending saved credentials.
`--insecure` explicitly bypasses that approval.
Multiple matching hostname records cause an error rather than guessing passwords.
After successful login, credentials are saved under the new fingerprint; the old
record remains available for recovery. Without either flag, hostname fallback is
not enabled, even when system CA verification succeeds.

Inspect locally trusted endpoints without contacting devices or unlocking the vault:

```sh
iectl trust list
iectl trust list --json
```

Output is sorted by hostname/address and includes the HTTPS port and saved TLS
public-key fingerprint. An empty trust store produces no text rows or `[]` in JSON.

For certificates that fail system validation, a changed pinned key is rejected
unless `--tofu` is supplied and the user explicitly accepts the replacement.
The prompt shows both old and new fingerprints and warns about hostname-based
credential reuse. You can also remove a hostname pin explicitly:

```sh
iectl trust forget --hostname controller.local
iectl bsp status --target controller.local --tofu
```

Factory resets generate a new device key and reset account passwords. Accepting
the key with `--tofu` allows hostname-based reuse, but the old password may then
fail; use an explicit bootstrap `--password admin` for a known factory-reset
device to bypass saved-password lookup. `--insecure` remains available as an
explicit verification bypass; it warns and does not overwrite trusted pins.
`--insecure` and `--tofu` are mutually exclusive.

When a device requires password renewal, iectl offers to generate and save a
unique random password, then continues the original command. The new password is
saved as **pending before the device is changed**. If the reply is lost, the next
invocation checks pending credentials before current credentials, with no
unbounded automatic retries. If the vault cannot be unlocked or written, iectl
does not change the device password.

For scripts, pass `--yes-generate-password` to a `bsp` subcommand to approve
renewal without a prompt:

```sh
iectl bsp status --target controller.local --interactive=false --yes-generate-password
# To enroll a known fingerprint in the same run, also pass --tofu="$expected_fingerprint".
```

This flag only approves required password renewal; it does not rotate a working
password or approve TLS trust. Use a system-trusted certificate, an existing
trusted pin, or supply the expected fingerprint as above. The vault key must also
be usable without prompting, for example through `ssh-agent`. If key selection
would otherwise require a prompt, set `--credential-identity`.

### Change a device password

`changepassword` operates on one device. `--username` selects the account
(default `admin`), and `--password` still means the **current** password. Omit
it to use the saved password or, interactively, to be prompted if none works.
This command does not try the factory password unless you supply it explicitly.

```sh
# Prompts for the new password twice without echoing it.
iectl bsp changepassword --target controller.local --username admin

# Uses the saved current password and reads the replacement from stdin.
iectl bsp changepassword --target controller.local --interactive=false \
  --new-password-stdin < /path/to/new-password
```

You can also supply `--new-password` directly, but prefer the prompt or stdin
so the replacement doesn't appear in process arguments or shell history. Use
an already trusted device (or `--tofu="$expected_fingerprint"`) and a vault key
that can be unlocked without prompting for unattended runs. Even if the current
password has expired, this command uses the replacement you supply, not a random
one. The vault must save the replacement as pending before the device password
is changed; it becomes the saved current password after a successful login.

### SSH-key-protected age vault

The initial credential backend uses standard [age](https://age-encryption.org/)
X25519 encryption. An in-process adapter derives its identity from a verified,
domain-separated deterministic SSH signature, following the
[age-plugin-sshagent v1 derivation](https://github.com/eszio/age-plugin-sshagent).
No external age/plugin binary is needed. The adapter is not part of upstream age
and has not received an independent security audit. See `credentials/NOTICE` for
its third-party license.

**Only ordinary Ed25519 SSH keys (`ssh-ed25519`) are currently supported**,
either loaded into `ssh-agent` or read from a private-key file. RSA, ECDSA, and
SSH certificates are not supported by the vault adapter.

**FIDO security keys (`ed25519-sk` and `ecdsa-sk`) are not supported, even through
ssh-agent.** Although Ed25519-SK uses the Ed25519 algorithm, its SSH signatures
include changing authenticator data. The vault derivation requires identical
signature bytes for the same challenge on every unlock. Agent support does not
make FIDO signatures suitable for this derivation; iectl does not claim hardware
security-key support.

iectl uses eligible keys from `ssh-agent` (`SSH_AUTH_SOCK` on Unix, OpenSSH's agent
named pipe on Windows), or falls back to `~/.ssh/id_ed25519`. Unsupported agent
keys are skipped. Multiple eligible agent keys require a selection.
`--credential-identity` is optional; explicit selection is available on all commands:

```sh
iectl bsp status -t controller.local --tofu --credential-identity ~/.ssh/id_ed25519
iectl bsp status -t controller.local --credential-identity SHA256:your-agent-key
```

A `.pub` path selects an agent key; a private-key path allows agent use for the
matching key, or direct file use if it is not loaded. Encrypted private-key files
prompt for their passphrase without echoing. Agent confirmation policies apply;
iectl never retrieves a private key from the agent.

Agent support is useful when running iectl in a container: expose the agent socket
and set `SSH_AUTH_SOCK` inside the container instead of mounting the private-key
file. The agent must contain an ordinary Ed25519 key; an agent containing only
FIDO security keys cannot unlock the vault. Only expose the socket to trusted
containers: keeping the SSH private key outside does not prevent a container from
retaining the derived vault decryption key.

**Agent access is vault access.** In particular, agent forwarding to another
machine can let that machine derive the vault decryption identity permanently;
removing the key from the agent afterwards does not revoke a previously derived
identity. Only forward your agent to trusted hosts. File/agent access protections
remain essential. Decrypted passwords exist in iectl process memory while used;
Go cannot guarantee their complete erasure.

State lives in the OS user configuration directory under `iectl` (override with
`--credential-dir`). Back up **both `passwords.age` and `vault-identity.json`** and
retain access to the selected SSH private key. The metadata file contains the
public key, salt, and age recipient, not a private key. Losing either the SSH key
or identity metadata loses access. Key rotation/recovery-recipient management is
not yet implemented; keep the old SSH key until passwords have been migrated.
Unix files are created with private permissions; Windows installations should
keep the directory under their private user profile with appropriate ACLs.

The `credentials.Store` Go interface separates credential lifecycle from this
backend so native Windows Credential Manager, Secret Service/GNOME Keyring, and
other adapters can be added without changing device authentication.

### Retrieve a saved password offline

These top-level commands never log into a device:

```sh
iectl credentials list
iectl credentials list --json
iectl credentials list --reveal
iectl credentials list --reveal --json
iectl credentials get --hostname controller.local --username admin
iectl credentials get --fingerprint SHA256:device-key --username admin --reveal
iectl credentials get --hostname controller.local --reveal
```

Without `--reveal`, output is metadata only (including whether a pending password
exists). `--reveal` writes secrets to stdout: take care with shell logs and
redirections. On `list`, it includes current passwords and any pending passwords,
labelled `password` and `pendingPassword` in text and JSON. On `get`, add
`--pending` to extract a password after an interrupted change.
If a hostname matches old and new identities, use its full fingerprint instead.
The SSH key unlock is still required to read encrypted metadata. `bsp session`
no longer exports passwords into shell variables.

To forget a locally saved account credential (default username: `admin`):

```sh
iectl credentials forget --hostname controller.local --username admin
iectl credentials forget --fingerprint SHA256:device-key --username admin --yes
iectl credentials forget --hostname controller.local --all --yes
```

Both `get` and `forget` require at least one selector: `--hostname` or
`--fingerprint`. You can supply both; the record must match both fields. This
lets a fingerprint disambiguate multiple identities saved for the same hostname.
For ambiguous hostname history, interactive `forget` lists the matching
fingerprints and asks whether to delete all matches (default: no). In scripts,
use `--all --yes` to explicitly select all matching identities and skip the
prompt. `--yes` alone never broadens deletion to ambiguous identities. `--all`
still respects the selected username and any fingerprint filter.

Deletion requires interactive confirmation or explicit `--yes` and removes both
the current and pending recovery passwords for
that account, across all its recorded hostname aliases. It does not change the
device password, delete the device account, or remove TLS trust. This command is
offline and never logs into the device. Back up pending credentials before
forgetting them if a password change may have succeeded remotely.

## Tests

```sh
go test -race ./...
```

The legacy destructive firmware test requires `-tags integration` and its own
physical device/firmware fixture. It is not part of ordinary test runs.

## License

This project is licensed under the **MIT License**. See the `LICENSE` file for details.

## Support

For issues and feature requests, please open an issue on [GitHub](https://github.com/deif/iectl/issues).
