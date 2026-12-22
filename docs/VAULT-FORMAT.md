# Vault file format v1

Each save produces one immutable file, `vault.<version>.bin`, in the vault's storage location: browser storage, or a folder at a cloud provider (see STORAGE-PROVIDERS.md). `<version>` is 10 zero-padded digits. The file is UTF-8 canonical JSON (sorted keys, integers only), stored as opaque bytes.

```jsonc
{
  "format": "touchcode-vault",
  "format_version": 1,
  "vault_id": "<b64url 16 random bytes>",       // same for every version of a vault
  "version": 42,                                // equals the filename's number
  "created_at": "2026-12-16T22:11:07.280Z",
  "slots": [ /* key slots, see below */ ],
  "revoked_slot_ids": [ "<slot id>", ... ],
  "payload": { "alg": "A256GCM", "iv": "<b64url 12>", "ct": "<b64url>" }
}
```

Everything except `payload` is the **header**.

## Keys

- **DEK:** 32 random bytes, created once per vault. It encrypts the payload with AES-256-GCM.
- **Header authentication:** the GCM associated data is
  `"touchcode-vault/v1/header\n" + canonicalJson(header)`.
  Changing any header byte, such as the version, a slot or the revocation list, makes decryption fail.

## Key slots

Each slot wraps the DEK under its own key-encryption key (KEK):

```
KEK  = HKDF-SHA256(ikm = slot secret (32 bytes), salt = hkdf_salt (32 random bytes),
                   info = "touchcode-vault/v1/kek/<type>/<slot id>")
wrap = AES-256-GCM(KEK, iv, DEK, aad = "touchcode-vault/v1/slot\n<vault_id>\n<slot id>")
```

| `type` | Slot secret | Extra fields |
|---|---|---|
| `fido2-prf` | The WebAuthn PRF output: the authenticator's `hmac-secret` over `SHA-256("WebAuthn PRF" ‖ 0x00 ‖ prf_salt)` | `rp_id`, `credential_id`, `prf_salt` |
| `recovery-code` | 32 random bytes, shown once as 13 groups of 4 base32 characters | none |
| `ssh-age` | 32 random bytes, in the same code form, encrypted to an SSH public key | `ssh_key`, `age` |

Common slot fields: `id`, `type`, `label`, `created_at`, `hkdf_salt`, `wrap: {iv, ct}`. Readers must reject unknown slot types; `ssh-age` was added without a format version bump, so builds older than it refuse vaults that contain one.

`label` names the key, such as "Blue YubiKey", 1 to 64 characters for security keys. It is in the header, so the unlock screen can say which keys to touch, and every browser shows the same names. Headers aren't encrypted, so the storage provider sees the names too. A vault can hold any number of security keys, up to 32 slots in all, revoked ones included. Each browser install that should unlock with a key enrolls that key once, and the same key can't be enrolled twice for one install. Renaming a key writes a new version with only that `label` changed.

`rp_id` is the WebAuthn relying party ID:
- **`touchcode.invalid`, the shared ID (preferred):** Chrome and Edge (`ExtensionCanAssertRpId` in Chromium's `chrome_web_authentication_delegate.cc`, checked with Chromium 160) and Firefox 150 and newer (bug 1956484, `ExtensionCanClaimRpId` in `dom/webauthn/WebAuthnUtil.cpp`) let an extension page claim a non-public-suffix domain it has host permission for. Both builds declare host permission for `https://touchcode.invalid/*` only. `.invalid` never resolves (RFC 6761), so no website can claim it. One enrollment therefore works in every such browser, and also in any other extension that has access to `touchcode.invalid` (for example one with access to all sites). User verification and the vault's credential IDs and salts are still required.
- **The page's own ID (fallback):** the extension ID in Chrome and Edge (the same in every install of this build, since the ID is pinned), or the install's UUID in Firefox before 150 (checked with Firefox 147). A browser refuses an ID it doesn't allow with a SecurityError before asking for a key, so enrollment tries `touchcode.invalid` first and falls back. A Chrome whose site access for Touchcode was withheld falls back the same way. Such a slot works only in that browser (Chrome: in Chrome and Edge with this build; Firefox before 150: only in that install).
- **Unlocking:** a page accepts slots with any of its IDs, and asks for one ID per request, `touchcode.invalid` first.
- **Use in other browsers:** a browser-only slot can be joined by a second slot for the same key under `touchcode.invalid`, added where the vault is unlocked. The browser-only slot is kept: two credentials of one key can't be linked, so nothing proves that the same key was touched.

Every browser that should unlock with a key enrolls it once, which adds a slot. The recovery code and SSH key backups work everywhere.

Two notes for anyone reimplementing this:
- Chrome hashes `chrome-extension://<id>` as the authenticator's RP ID for extension pages.
- The PRF salt the browser sends to the key is the transformed value above, not `prf_salt` itself. A native tool that wants to read the same vault must apply that transform before calling `hmac-secret`.

### SSH key backups (`ssh-age`)

- `ssh_key`: the OpenSSH public key as `"<type> <base64>"`, without its comment. Only `ssh-ed25519` and `ssh-rsa` are accepted (age supports only these; RSA keys need at least 2048 bits).
- `age`: the slot secret's code, followed by `\n`, encrypted to `ssh_key` as an ASCII-armored [age](https://age-encryption.org/v1) file (`ssh-ed25519` or `ssh-rsa` recipient stanza).

The private key never enters the browser. To recover, decrypt the code with the standard `age` tool, which handles passphrase-protected keys, then enter it wherever the recovery code goes. Unlock tries the code against every active `recovery-code` and `ssh-age` slot. The vault page offers each backup as a download on the locked screen. From an export file it's:

```sh
jq -r '.slots[] | select(.type == "ssh-age" and .label == "alice@laptop") | .age' touchcode-vault-XXXXXXXX-v7.json \
  | age -d -i ~/.ssh/id_ed25519
```

Check that the slot's `id` is not listed in `revoked_slot_ids`; revoked backups still decrypt but no longer open new versions.

## Payload (plaintext)

```jsonc
{
  "vault_id": "...", "version": 42,          // must equal the header's values
  "saved_at": "...", "saved_by": "Chrome extension",
  "entries": [{
    "id": "<b64url>", "issuer": "GitHub", "account": "alice",
    "secret": "<base32, normalized>", "algorithm": "SHA1|SHA256|SHA512",
    "digits": 6, "period": 30,
    "domains": ["github.com"],                // filled only on these and their subdomains
    "autofill_off": [],                       // optional; those of "domains" filled only on a click
    "created_at": "...", "updated_at": "..."
  }],
  "key_models": { "<slot id>": "<AAGUID>" },   // optional; the model of each security key, for display
  "pad": "    "                               // spaces so the plaintext is a multiple of 1024 bytes
}
```

## Rules

1. **Append-only.** Write `vault.<N+1>.bin` as an exact, never-overwritten filename (`Final: true` on Homefolder). `N` is the highest version number among **all** files in the location, including files that fail to verify. A conflict means another device won the race: re-read and re-apply the change.
2. **Reading.** Take the newest file that decrypts with the DEK. Skip and log files that don't.
3. **Rollback.** Each browser remembers the highest version it has verified, per storage location and `vault_id`. It refuses to load anything older from that location.
4. **Revoking** a slot stops it from opening **new** versions only. Older versions and exported files stay readable with it. If a key was lost, delete the older versions at the provider (browser storage keeps only the newest 10), or create a new vault.

## Export files

An export is one version file, byte for byte: canonical JSON as above, named `touchcode-vault-<first 8 characters of vault_id>-v<version>.json`. It holds everything needed to open the vault: the key slots, the recovery-code slot and the encrypted payload. Any `vault.<N>.bin` can be imported the same way.

Importing a file:
- **Empty location:** the file is stored unchanged as `vault.<version>.bin`. Its version number is sealed into the header, so it can't be renumbered without the DEK. It's refused if this browser has already seen a higher version of that vault there (rule 3).
- **Same vault, newer than every file there:** stored unchanged. This is how switching providers carries the vault along.
- **Same vault, not newer:** the vault must be unlocked. Entries the file has and the vault lacks (by `id`, or by `secret`) are added in a new version. Deleted codes come back this way.
- **Different vault:** the same merge, once the file opens with one of its security keys enrolled in this browser, or its recovery code.
