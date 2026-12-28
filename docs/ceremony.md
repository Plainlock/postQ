# Key ceremony and first install

These are the owner's steps. Nothing here has been run by the author of the
code; run them in order and stop at anything that doesn't match.

Example names: namespace `countersign`, service user `countersign`, trust
directory `/etc/signet/countersign`, state directory
`/var/lib/countersign/signet`. For Shepherd, replace `countersign` with
`shepherd` throughout.

Signers in the planned policy:

| id | role | host | where the key lives |
|---|---|---|---|
| `mac` | human | `mac-offline` | the offline Mac, passphrase-encrypted |
| `backup` | human | `offline-backup` | a USB stick kept away from the Mac, passphrase-encrypted |
| `checker` | checker | `dell` | the Dell, systemd credential |
| `reviewer` | reviewer | `dell` | the Dell, systemd credential |

Read `threat-model.md` first: `checker` and `reviewer` share a host, so they
count as one signer. With `threshold = 2` and `require_roles = ["human"]` on
every payload type, nothing is accepted without a human key.

## 1. Get the `signet` binary onto the Mac

1. On GitHub, open the Plainlock/postQ Actions run for the merged commit and
   download the artifact `signet-x86_64-apple-darwin`.
2. In the same run's log, step "SHA-256 of the macOS binary", copy the hash.
3. Copy the binary to a USB stick, plug it into the Mac, copy it to
   `~/bin/signet`.
4. On the Mac:
   ```sh
   shasum -a 256 ~/bin/signet
   ```
   The output must equal the hash from step 2. If not, stop.
5. ```sh
   chmod +x ~/bin/signet && ~/bin/signet help
   ```
   If macOS refuses to run it, see `design.md`, "The Mac signer", route 2.

## 2. Make the human keys (Mac)

1. ```sh
   mkdir -p ~/signet && cd ~/signet
   ~/bin/signet keygen --out mac.key --pub mac.pub
   ```
   Pick a passphrase of at least 12 characters and write it down somewhere
   that isn't the Mac.
2. ```sh
   ~/bin/signet keygen --out backup.key --pub backup.pub
   ```
   Use a **different** passphrase.
3. Copy `backup.key` and `backup.pub` to the USB stick that will be the
   backup, then delete them from the Mac:
   ```sh
   rm ~/signet/backup.key
   ```
   Keep that stick somewhere other than where the Mac lives.
4. Copy `mac.pub` and `backup.pub` (public, safe to move) to a second USB
   stick for the Dell.

## 3. Make the automatic keys (Dell)

Run as root on the Dell. The plaintext key exists only until it is sealed.

1. ```sh
   install -d -m 0700 /root/signet-keys && cd /root/signet-keys
   signet keygen --plain --out checker.key --pub checker.pub
   signet keygen --plain --out reviewer.key --pub reviewer.pub
   ```
2. Seal each one to this machine and delete the plaintext:
   ```sh
   systemd-creds encrypt --name=signet-checker checker.key /etc/credstore.encrypted/signet-checker
   systemd-creds encrypt --name=signet-reviewer reviewer.key /etc/credstore.encrypted/signet-reviewer
   shred -u checker.key reviewer.key
   ```
3. The signing services read them with `LoadCredentialEncrypted=` and pass
   `--key /run/credentials/<unit>/signet-checker` (or `-reviewer`) to
   `signet sign ... --yes`.

## 4. Write and check policy version 1

1. On the Dell, write `/root/signet-keys/1.toml` (the public keys are the
   base64 after `mldsa65-ed25519-sha512 ` in each `.pub` file):
   ```toml
   signet_policy = 1
   namespace = "countersign"
   version = 1
   threshold = 2
   policy_threshold = 2

   [[signer]]
   id = "mac"
   role = "human"
   host = "mac-offline"
   scheme = "mldsa65-ed25519-sha512"
   public_key = "PASTE mac.pub BASE64"

   [[signer]]
   id = "backup"
   role = "human"
   host = "offline-backup"
   scheme = "mldsa65-ed25519-sha512"
   public_key = "PASTE backup.pub BASE64"

   [[signer]]
   id = "checker"
   role = "checker"
   host = "dell"
   scheme = "mldsa65-ed25519-sha512"
   public_key = "PASTE checker.pub BASE64"

   [[signer]]
   id = "reviewer"
   role = "reviewer"
   host = "dell"
   scheme = "mldsa65-ed25519-sha512"
   public_key = "PASTE reviewer.pub BASE64"

   [[payload]]
   type = "config"
   require_roles = ["human"]
   ```
2. ```sh
   signet policy check /root/signet-keys/1.toml
   ```
   Read the summary. The last line is the pin line; keep it.
3. Copy `1.toml` to the Mac by USB and run the same command there. The pin
   line must be identical on both machines. If it differs, the file changed
   on the way: stop.

## 5. Install the trust directory (Dell, root)

```sh
install -d -o root -g root -m 0755 /etc/signet /etc/signet/countersign /etc/signet/countersign/policies
install -o root -g root -m 0644 /root/signet-keys/1.toml /etc/signet/countersign/policies/1.toml
printf '%s\n' 'PASTE THE PIN LINE FROM STEP 4.2' > /etc/signet/countersign/policy.pin
chmod 0644 /etc/signet/countersign/policy.pin
```

Every directory from `/` down to `/etc/signet/countersign` must be owned by
root and not group- or world-writable; signet refuses to load otherwise.

## 6. Create the state (Dell, as the service user)

```sh
sudo countersign-admin signet-init
```

Countersign runs as a systemd dynamic user, so the state must be created
through `countersign-admin`, which runs in the same sandbox as the timer.
Never create it with `signet state init` as root: root-owned state files
would stop the service. For Shepherd, the equivalent is
`sudo -u shepherd-watch shepherd-watch init-state --config /etc/shepherd/watch.toml`
(Shepherd's `packaging/README.md`).

## 7. Sign a payload

1. On the Dell, the checker signs first (non-interactive, from its
   credential), which creates `config.toml.signet` next to the file:
   ```sh
   signet sign --policy /etc/signet/countersign/policies/1.toml \
     --key /run/credentials/<unit>/signet-checker --signer checker \
     --payload config.toml --type config --subject config \
     --generation 1 --yes
   ```
2. Copy `config.toml`, `config.toml.signet` and `1.toml` to the Mac.
3. On the Mac, read `config.toml` in full, then:
   ```sh
   shasum -a 512 config.toml
   ~/bin/signet sign --policy 1.toml --key ~/signet/mac.key --signer mac \
     --payload config.toml --type config --subject config
   ```
   It prints what you're signing. Compare its payload hash with the
   `shasum` line, then type the first 8 characters when asked.
4. Copy `config.toml.signet` back to the Dell next to `config.toml`.
5. Check it there:
   ```sh
   signet verify --policy /etc/signet/countersign/policies/1.toml \
     --payload config.toml --envelope config.toml.signet \
     --namespace countersign --type config --subject config
   ```

Each later change gets a higher `--generation`.

## 8. Changing the policy

1. Write `2.toml` (version 2). A signer's key may not change under the same
   id; give a new key a new id.
2. Sign the update with signers from the current policy and from the new one:
   at least `policy_threshold` hosts of each, including a human of each:
   ```sh
   signet sign-policy --current 1.toml --new 2.toml --key ... --signer ...
   ```
3. Install `2.toml.signet` first, then `2.toml`, into the policies directory.
4. Move the pin to version 2 (`signet policy check 2.toml` prints the line).
   Running verifiers stop accepting old signatures as soon as either new
   file appears; a fresh load fails until both are in place, so install them
   back to back.
5. Re-sign every payload under the new policy.

## 9. If a key is lost or stolen

- **Mac lost or suspected:** sign a policy update with `backup` plus
  `checker` that drops `mac` and adds a new human key with a new id.
- **Dell compromised:** treat both automatic keys as gone. From a clean
  install, root follows `format.md` 6.3: remove the policies directory,
  write a new first policy (higher version, new automatic keys), pin it, and
  as the service user run `signet state reset <dir> countersign`. Every
  payload needs a fresh signature.
- **A human key and an automatic key both compromised:** the same 6.3
  procedure; with 2-of-3 that pair could sign anything, so assume they did.
