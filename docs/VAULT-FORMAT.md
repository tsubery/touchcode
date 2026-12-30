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
  "ancestors": ["<b64url SHA-256>", "..."],     // optional, most recent parent first
  "rekey": { "epoch": 1, "proof": "<b64url 32>" }, // absent until the DEK is first replaced
  "payload": { "alg": "A256GCM", "iv": "<b64url 12>", "ct": "<b64url>" }
}
```

Everything except `payload` is the **header**.

On each edit, prepend the SHA-256 digest of the canonical bytes of the verified parent envelope to its `ancestors` list. Keep at most 32 digests, encoded as unpadded base64url. This authenticated list bounds the header size and lets an importing browser recognize an exact ancestor even when versions have been pruned. Two copies can have the same vault ID and version number and still have different contents.

## Keys

- **DEK:** 32 random bytes. It encrypts the payload with AES-256-GCM. It stays the same from version to version until something is revoked (see [Replacing the DEK](#replacing-the-dek)).
- **Header authentication:** the GCM associated data is
  `"touchcode-vault/v1/header\n" + canonicalJson(header)`.
  Changing any header byte, such as the version or a slot, makes decryption fail.

## Key slots

Each slot wraps the DEK under its own key-encryption key (KEK):

```
KEK  = HKDF-SHA256(ikm = slot secret (32 bytes), salt = hkdf_salt (32 random bytes),
                   info = "touchcode-vault/v1/kek/<type>/<slot id>")
wrap = AES-256-GCM(KEK, iv, DEK, aad = "touchcode-vault/v1/slot\n<vault_id>\n<slot id>")
```

That is a **direct** wrap, made when the slot secret is at hand. Each slot secret also gives an X25519 key pair, so that a new DEK can be wrapped without it:

```
private key = HKDF-SHA256(ikm = slot secret, salt = hkdf_salt, info = "touchcode-vault/v1/x25519/<type>/<slot id>")
```

A **sealed** wrap has an extra field, `epk`, the public half of a key pair made for this one wrap. Its KEK is:

```
KEK = HKDF-SHA256(ikm = X25519(ephemeral private key, slot public key), salt = hkdf_salt,
                  info = "touchcode-vault/v1/seal/<type>/<slot id>/<epk>/<slot public key>")
```

Both public keys are written in base64url. To open it, recreate the private key from the slot secret and use `X25519(private key, epk)`. `hkdf_salt` never changes during a slot's life, because the key pair depends on it.

Slot public keys are in the payload (`slot_keys`), not the header. Anyone who knows them can wrap a DEK of their own choice for those slots, so a storage provider that saw them could forge a version.

| `type` | Slot secret | Extra fields |
|---|---|---|
| `fido2-prf` | The WebAuthn PRF output: the authenticator's `hmac-secret` over `SHA-256("WebAuthn PRF" ‖ 0x00 ‖ prf_salt)` | `rp_id`, `credential_id`, `prf_salt` |
| `recovery-code` | 32 random bytes, shown once as 13 groups of 4 base32 characters | none |
| `ssh-age` | 32 random bytes, in the same code form, encrypted to an SSH public key | `ssh_key`, `age` |

Common slot fields: `id`, `type`, `label`, `created_at`, `hkdf_salt`, `wrap: {iv, ct, epk?}`. Readers must reject unknown slot types; `ssh-age` was added without a format version bump, so builds older than it refuse vaults that contain one.

`label` names the key, such as "Blue YubiKey", 1 to 64 characters for security keys. It is in the header, so the unlock screen can say which keys to touch, and every browser shows the same names. Headers aren't encrypted, so the storage provider sees the names too. A vault can hold any number of security keys, up to 32 slots in all. Each browser install that should unlock with a key enrolls that key once, and the same key can't be enrolled twice for one install. Renaming a key writes a new version with only that `label` changed.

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

A backup taken from an older file opens that file, and newer ones until it is revoked.

## Replacing the DEK

Revoking a slot and replacing the recovery code both write a new version with a new random DEK:

1. The revoked slot is left out.
2. The new DEK is sealed to the public key of every other slot, from `slot_keys`. No key is touched and no code is typed.
3. `rekey` is set, and stays the same until the next replacement:
   - `epoch` counts the replacements.
   - `proof` is `HKDF-SHA256(ikm = previous DEK, salt = 32 zero bytes, info = "touchcode-vault/v1/rekey/<vault_id>/<epoch>")`. It lets a browser still unlocked with the previous DEK recognize the change, and tells it nothing about the new DEK.

## Payload (plaintext)

```jsonc
{
  "vault_id": "...", "version": 42,          // must equal the header's values
  "saved_at": "...", "saved_by": "Chrome extension",
  "entries": [{
    "id": "<b64url>", "issuer": "GitHub", "account": "alice",
    "secret": "<base32, normalized>", "algorithm": "SHA1|SHA256|SHA512",
    "digits": 6, "period": 30,
    "domains": ["github.com"],                // exact HTTPS hostnames only
    "autofill_off": [],                       // optional; those of "domains" filled only on a click
    "created_at": "...", "updated_at": "..."
  }],
  "key_models": { "<slot id>": "<AAGUID>" },   // optional; the model of each security key, for display
  "slot_keys": { "<slot id>": "<b64url 32>" }, // X25519 public key of each slot, see "Key slots"
  "pad": "    "                               // spaces so the plaintext is a multiple of 1024 bytes
}
```

Each `domains` value is a lowercase ASCII hostname, with internationalized names encoded as punycode and the final dot removed. List each permitted hostname separately, including any login subdomain. Wildcards are invalid. An empty list permits copying only. Each `autofill_off` value must also appear in `domains`. Bindings apply to HTTPS on any port, and the origin must stay the same from opening the codes window through filling.

## Rules

1. **Append-only.** Write `vault.<N+1>.bin` as an exact, never-overwritten filename (`Final: true` on Homefolder). `N` is the highest version number among **all** files in the location, including files that fail to verify. A conflict means another device won the race: re-read and re-apply the change.
2. **Reading.** Take the newest file that decrypts with the DEK. Skip and log files that don't, with one exception: if a file's `rekey.proof` matches the DEK in use, that DEK was replaced. Lock and unlock again. Never save on top with the old DEK, which would undo a revocation.
3. **Rollback.** Each browser remembers the highest version it has verified, per storage location and `vault_id`. It refuses to load anything older from that location. It also remembers the highest `rekey.epoch`, and skips files with a lower one.
4. **Revoking** a slot replaces the DEK, so the slot opens no version written from then on. Older versions and exported files stay readable with it: if a key was lost, delete them (browser storage keeps up to ten versions as space permits, and the extension offers to delete older versions).

## Export files

An export is one version file, byte for byte: canonical JSON as above, named `touchcode-vault-<first 8 characters of vault_id>-v<version>.json`. It holds everything needed to open the vault: the key slots, the recovery-code slot and the encrypted payload. Any `vault.<N>.bin` can be imported the same way.

Importing a file:
- **Empty location:** the file is stored unchanged as `vault.<version>.bin`. Its version number is sealed into the header, so it can't be renumbered without the DEK. It's refused if this browser has already seen a higher version of that vault there (rule 3).
- **Same vault with verified ancestry.** A newer file can be stored unchanged if its authenticated `ancestors` includes the exact newest destination file and its key epoch is at least as high. An unlocked import authenticates the incoming file. A locked provider switch requires a match to the verified source cache.
- **Other copies of the same vault.** Unlock the destination to merge, including when history is absent or too short to establish ancestry. The destination keeps its existing credentials, domains and edits. Entries the file has and the vault lacks (by `id`, or by `secret`) are added in a new version. Deleted codes come back this way. A file from another `rekey.epoch` has another DEK, so it needs one of its own keys or its recovery code, like a different vault.
- **Different vault:** the same merge, once the file opens with one of its security keys enrolled in this browser, or its recovery code.
