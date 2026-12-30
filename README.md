# Touchcode

**Your two-factor codes, protected by a FIDO2 security key.** Touchcode keeps TOTP codes in an end-to-end encrypted vault for Chrome, Edge and Firefox. Security-key unlock requires user verification, such as a fingerprint or a PIN. A recovery code or an enrolled SSH backup can also open the vault.

<table>
  <tr>
    <td valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/codes-window-dark.png"><img src="docs/screenshots/codes-window.png" width="380" alt="The codes window on login.northwind.example: one code, with a Fill button, and the other five codes behind “Show other codes · unlock again”"></picture></td>
    <td valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/codes-window-all-dark.png"><img src="docs/screenshots/codes-window-all.png" width="380" alt="The same window after a second touch, with every code listed"></picture></td>
  </tr>
  <tr>
    <td><em>Click the toolbar button and touch your key: only this site's code is kept. By default it is filled in for you and the window closes; here autofill is off, so you press <strong>Fill</strong>.</em></td>
    <td><em>The rest are one more touch away, and the window forgets them all within two minutes.</em></td>
  </tr>
</table>

## Why Touchcode

- **A touch for every code.** Getting a code never relies on an unlocked session. Each time, your key decrypts the vault (WebAuthn PRF, CTAP2 `hmac-secret`) into one small window, which closes after a fill, a copy or two minutes.
- **Only this site's code.** On a site that has a code, the others are dropped from memory right after decrypting. See [what that protects against, and what it doesn't](#malware-what-the-touch-limits).
- **Touch and done.** On a site with one code, the touch fills it in and closes the window, without showing the code. You can turn this off for any domain.
- **Phishing-resistant fill.** Both automatic and manual fill require HTTPS and an exact hostname match. Before typing, Touchcode checks that the page still has the same origin (scheme, hostname and port) as when the codes window opened.
- **No server to trust.** The vault lives in your browser. Cloud sync is optional, and the provider only ever stores ciphertext. Homefolder is the first provider, and adding others is straightforward ([`docs/STORAGE-PROVIDERS.md`](docs/STORAGE-PROVIDERS.md)).
- **Hard to lock yourself out.** Enroll several keys, such as an everyday key and a spare, and name each one. A recovery code opens the vault if every key is lost, and so can an **SSH key backup**: a code encrypted to your SSH public key with [age](https://age-encryption.org).
- **Bring your codes, take your vault.** Add codes from a QR image (file or pasted screenshot), the webcam, an `otpauth://` link or the secret. Bulk import from LastPass Authenticator. Export the whole encrypted vault to a file, and import it into another browser or provider.
- **Small enough to read.** Plain ES modules with no framework. The only third-party code is jsQR, pinned by its hash.

### Codes stay hidden until you ask

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vault-dark.png"><img src="docs/screenshots/vault.png" width="712" alt="The vault page: six codes listed by name and domain, all hidden except one"></picture>

The vault page lists your codes by name and domain, without showing them. Click one to show it, and click it again to copy. You can share your screen with the page open, and the page locks itself after 15 minutes.

### Add a code in seconds

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/add-code-dark.png"><img src="docs/screenshots/add-code.png" width="712" alt="The Add code panel with the Secret tab open: issuer, account, secret, and a domain guessed from the issuer"></picture>

Scan a QR screenshot or hold the code up to your webcam, paste an `otpauth://` link, or type the secret. The domain is guessed from the issuer: check it, since that's where the code may be filled.

<sub>Screenshots show a throwaway vault with made-up accounts. `npm run screenshots` regenerates them.</sub>

## Contents

| Path | What |
|---|---|
| `docs/VAULT-FORMAT.md` | Encrypted vault file format v1, export files and import rules |
| `docs/STORAGE-PROVIDERS.md` | Provider and backend contract, and how to add Dropbox, Google Drive, etc. |
| `extension/src/` | Extension source (plain ES modules; the only third-party code is jsQR, below) |
| `extension/src/vendor/jsqr/` | [jsQR](https://github.com/cozmo/jsQR) 1.4.0, Apache-2.0, unmodified. Reads QR codes where the browser has no `BarcodeDetector` (Firefox, Chrome on Linux and Windows). It runs only in a Web Worker (`qr-worker.js`), which has no extension APIs, and `build.mjs` refuses to build if its SHA-256 changes. |
| `extension/src/providers/` | Storage providers: `local.js` (browser storage), `homefolder/` |
| `extension/build.mjs` | Builds `dist/chrome` and `dist/firefox` and their zips |
| `extension/tests/unit.test.mjs` | Unit tests: RFC 6238 vectors, crypto, providers, vault service, import/export, SSH backups, bulk import |
| `extension/tests/qr.test.mjs` | The QR worker and jsQR, on the QR codes in `tests/fixtures/` |
| `extension/tests/age.test.mjs` | age encryption to SSH keys, checked against Node's crypto and the real `age` and `ssh-keygen` tools |
| `extension/tests/e2e/run.mjs` | Real Chromium + virtual FIDO2 key with PRF + fake Homefolder over HTTP |
| `extension/tests/e2e/firefox.mjs` | Real Firefox through geckodriver + WebDriver virtual key with PRF |
| `extension/scripts/crx.mjs` | Packs and signs the Chrome `.crx` (CRX3) for releases, and makes a new signing key |
| `extension/scripts/screenshots.mjs` | Regenerates `docs/screenshots/` from a demo vault, light and dark |
| `extension/tests/fake-homefolder.mjs` | Fake Homefolder tenant: the API calls the extension makes, over CORS |

## Build and test

```sh
cd extension
npm test           # unit tests (Node 20+)
npm run test:coverage  # first-party unit coverage (Node 26.7+), excludes vendor code
npm run build      # dist/chrome, dist/firefox, zips; prints the Chrome extension ID
npm run test:e2e   # needs Playwright + Chromium; TC_E2E_VERBOSE=1 for full logs
npm run screenshots  # README screenshots, also with Playwright + Chromium
npm run build && GECKODRIVER=/path/to/geckodriver node tests/e2e/firefox.mjs
                   # Needs OpenSSL for the local HTTPS toolbar test and a recent Firefox with virtual authenticators
```

### Releases

Bump `version` in `extension/package.json`, commit, then push a matching tag: `git tag v<version> && git push origin v<version>`. The release workflow (`.github/workflows/release.yml`) runs every CI job and checks that the tag matches the version. Then it publishes a GitHub release with build provenance attestations and `SHA256SUMS` for:

- `touchcode-<version>.crx`: the Chrome extension, signed by `scripts/crx.mjs` (no dependencies; its output matches Chromium's own packer byte for byte). The signing key comes from the `CHROME_CRX_KEY` repository secret. It must match `chrome-public-key.txt`, because Chrome takes the extension ID from the signing key; the release fails if it doesn't.
- `touchcode-<version>.xpi`: the Firefox extension, signed by addons.mozilla.org (unlisted) when the `AMO_API_KEY` and `AMO_API_SECRET` secrets hold AMO API credentials. Without them it is published unsigned, as `touchcode-<version>-unsigned.xpi`.

Release notes read the minimum browser versions from the built manifests. Separate jobs sign each browser package and publish the artifacts. Firefox signing installs the pinned web-ext tool from `.github/signing/package-lock.json` before the signing step receives its credentials.

A tag with a hyphen, such as `v<version>-beta.1`, makes a prerelease. `node scripts/crx.mjs keygen <private-key.pem>` makes a new Chrome signing key and replaces `chrome-public-key.txt`, which changes the extension ID.

## Install

Get the packed extension from the repository's Releases page, or build it yourself with `npm run build`, which writes `extension/dist/`. Each release lists SHA-256 checksums and has a build provenance attestation: `gh attestation verify <file> --repo tsubery/touchcode` checks that the file was built by this repository's release workflow.

- **Chrome / Edge:**
  - **On Linux,** open `chrome://extensions`, turn on Developer mode and drag the `.crx` onto the page.
  - **On Windows and macOS,** Chrome installs extensions from outside the Chrome Web Store only through enterprise policy. Instead, extract the `.crx` with `unzip` (it warns about the signed header at the start, which is expected), or use `extension/dist/chrome` from a build. Then turn on Developer mode, choose "Load unpacked" and pick that folder.
  - The manifest pins the ID, so it is the same in every install: `jenfdmmcojbdcmfeenjdibkfnhfdfmdj`. That keeps the sign-in redirect stable, and lets keys enrolled under the extension ID work in every Chrome. `npm run build` prints it again. `chrome-public-key.txt` defines it, so keep that file.
- **Firefox (130+):** open the signed `.xpi` in Firefox to install it. An unsigned `.xpi` or a build loads only as a temporary add-on: open `about:debugging`, then "This Firefox", then "Load Temporary Add-on", and pick the `.xpi` or `extension/dist/firefox/manifest.json`. Firefox gives each install a random `moz-extension://<uuid>` address.

## First run

1. The vault page opens automatically, with storage set to **This browser**.
2. **Create vault:**
   1. Name your key, for example "Blue YubiKey", and enroll it (touch 1). Repeat for a spare key if you have one.
   2. Write down the recovery code and confirm its last group.
   3. Create the vault. Most keys need one more touch each here; keys with CTAP 2.2 `hmac-secret-mc` don't.
3. **Add codes.** Press **Add code** and choose how:
   - **QR image:** pick a screenshot of the site's QR code, or paste one with Ctrl+V.
   - **Webcam:** hold the QR code (for example on your phone) up to the camera.
   - **otpauth:// link:** paste it.
   - **Secret:** type the base32 secret.

   Check the suggested hostname against the login page. Each hostname needs its own entry in the list. For example, enter `example.com, login.example.com` to allow both. If no code matches `www.example.com` but you have a code for `example.com`, the codes window asks whether to add that exact hostname. Choose the account to update or **Not now** to skip. The new hostname inherits the closest listed parent’s autofill setting. Check that you trust the full hostname before accepting. Wildcards are unsupported. Use **Domains** next to an existing code to add a login subdomain or switch off automatic fill for a specific host. These settings stay inside the encrypted vault.
4. **Use it.** Click the toolbar button and touch any enrolled key. If the site has one code and autofill is on, the code is filled in and the window closes. Autofill only uses an empty field that clearly asks for a one-time code. If it finds none, or several, or the site has more than one code, nothing is filled and the window shows the site's codes: press **Fill** (click the field on the page first if Touchcode doesn't recognize it), or click the code to copy it. Codes for other sites are dropped from memory right after decrypting: **Show other codes** takes another touch (or the recovery code again). On a site with no code, every code is kept but none is rendered until you press **Show all codes**. The window closes after a fill or copy, or after two minutes, and the next code takes another touch.

### Cloud sync and backup (optional)

At the bottom of the vault page, open **Cloud sync and backup** and choose **Connect to Homefolder**. The extension opens Homefolder's approval page with a public token link asking for `list`, `read` and `create` on `secrets/totp`. The link carries `name`, `authorization_details` ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)), `origins`, `redirect_uri` and `state`. `origins` lists this extension, because Homefolder requires that before it sends the token back or answers the extension's requests. It isn't a protection: a stolen token still works outside a browser. After you approve, the token comes back through `identity.launchWebAuthFlow`. If Homefolder shows the token instead, copy it into **Generate token manually**. That section also opens the same request in a normal tab, for browsers where the approval window doesn't work.

After connecting, the extension offers to copy your vault there. **Stop using Homefolder** offers to copy the newest version back into the browser.

**Adding a spare key later:** unlock the vault, name the key under **Keys** and press **Add security key**. Most keys need two touches. If your other key blinks at the second touch, unplug it: the browser gives up when a different key answers. The new key stays registered, so just press **Finish adding** and touch it.

**Key models:** the Keys table shows each key's AAGUID, an ID shared by all keys of the same model. Look it up in the [FIDO metadata](https://fidoalliance.org/metadata/). It is recorded when a key is added, so keys added by older versions don't have one, and Firefox before 150 may not give it. To get it, Touchcode asks Chrome and Edge for the key's make and model, and their dialog says so. It is stored in the encrypted part of the vault.

**On another browser:** connect the same provider (or import an exported file), then unlock with your key. Keys are registered under a shared name, `touchcode.invalid`, that Chrome, Edge and Firefox 150 or newer all accept, so one enrollment works in all of them.

A key marked ⚠ in the Keys table works in one browser only: it was enrolled by Firefox before 150, or without site access to `touchcode.invalid`, under that browser's own ID. Open the vault in a browser where that key works and press **Use in other browsers** next to it. Touch the key twice and it then works everywhere else too. The ⚠ entry stays, since Touchcode can't tell for sure that you touched the same key; revoke it if you like.

Otherwise, a browser that can't use any of the vault's keys (Firefox before 150, or Chrome with Touchcode's site access withheld) needs the recovery code or an SSH key backup once, then **Add security key**.

Unlocking first is unavoidable: adding a key means encrypting the vault's data key for the new key, and only an unlocked vault has the data key. That is also what stops someone who can write to your storage from adding their own key.

**Revoking a key:** press **Revoke** next to it under **Keys**. The vault gets a new data key, which the revoked key can't open. Your other keys, the recovery code and SSH key backups keep working, and you don't need them at hand: a backup key can stay in the safe. **Replace recovery code** works the same way.

When replacing the recovery code, save the new code before confirming the change. If the vault was saved but the cache update failed, unlock again with the new code or a security key.

Older versions and exported files still open with the revoked key. In browser storage, Touchcode offers to delete the older versions. At a cloud provider, delete them yourself: Touchcode names the folder and files, but its token can't delete anything. In Homefolder the files are also Final, which no token can delete.

### SSH key backup

Under **Keys**, choose **Add an SSH key backup** and paste a public key, such as `~/.ssh/id_ed25519.pub` (`ssh-ed25519` or `ssh-rsa`). Touchcode stores a new code in the vault, encrypted to that key in the age format. Only the public key is needed.

To use it, open the locked vault page, choose **Get the code from an SSH key backup**, download the file, and run `age -d -i ~/.ssh/id_ed25519 touchcode-ssh-backup-<name>.age` on a computer that has the private key. Enter the printed code where the recovery code goes. Without the extension, `docs/VAULT-FORMAT.md` shows how to pull the same file out of an export with `jq`.

### Import from another authenticator app

Press **Bulk import** and pick the export file. Supported: LastPass Authenticator's "export accounts to file" JSON. Its field names come from Bitwarden Authenticator's open-source importer, not from a real LastPass file; report any real export that doesn't parse. Review the list and the domains where each code may be filled, and import. Domains are guessed as the name plus `.com`, since LastPass Authenticator keeps no domains; clear one to make that code copy-only. Codes without domains can be copied but not filled. Codes already in the vault and LastPass push-only accounts are skipped. The export file holds your secrets unencrypted, so delete it afterwards. More apps can be added in `extension/src/lib/importers/`.

### Export and import

**Export encrypted vault** refreshes the vault first. When offline, Touchcode shows the cached version and date and asks before exporting it. The file is saved as `touchcode-vault-<id>-v<N>.json`. On a fresh browser or an empty provider, **import an exported vault file** stores it unchanged, and you unlock it with the recovery code. When importing into an existing vault, Touchcode can adopt a verified newer file if it includes the current version in its recent history. Otherwise unlock the destination to merge missing codes. Existing credentials, domains and edits are kept during a merge. Review both copies if they changed independently.

## Security model

| Threat | Outcome |
|---|---|
| Cloud provider or the account is compromised | Attacker gets ciphertext only. On Homefolder every version is immutable, and junk files are skipped. |
| An old version is served to hide newer ones | Detected: each browser refuses versions older than the newest it has verified in that location. |
| Homefolder token stolen | It works from anywhere until you revoke it in Homefolder, but only for `list`, `read` and `create` on the vault folder: the thief gets ciphertext and can add junk files, which are skipped. Existing versions can't be changed or deleted. |
| Lookalike phishing site | Fill requires a listed HTTPS hostname. The script rechecks the hostname and original tab origin before typing. |
| Lost security key | Unlock with another key or the recovery code, then revoke the lost key. It can't open anything saved from then on. Delete old versions and exported files, which it still opens (see VAULT-FORMAT rule 4). |
| Exported file stolen | Ciphertext only. It opens with the vault's keys, recovery code or SSH key backups as of the export, including those revoked later. |
| SSH private key stolen | Opens the vault, like the recovery code: revoke that SSH key backup. Only one key's backup is affected. |
| Malware on the computer | **Not covered, but limited.** Malware that controls your browser or account can wait for you to unlock. Touches and site-only decryption narrow what it gets: see [Malware: what the touch limits](#malware-what-the-touch-limits). |

### Malware: what the touch limits

No extension can protect secrets from malware that runs as you: it can read the browser's memory, inject script into extension pages, or show you a fake prompt to touch the key. What Touchcode does is make each exposure small, and make it cost a physical touch.

- **No standing access to codes.** The codes window decrypts only after a touch, and every opening takes a new one. It never uses the settings page's unlocked session. The key gives its unlock secret (the PRF output) only to a touch, so malware cannot pull codes whenever it likes: it has to wait until you touch the key, or trick you into it.
- **Only the current site's secrets are kept.** On a site that has codes, the window keeps just those entries and drops the rest right after decrypting. It zeroes the decrypted bytes and its copy of the data key. On a site without an exact match, a domain confirmation can hold the key for up to two minutes while you decide, so the window can save the change without another touch. So a memory dump, a screenshot or a script reaching into that window gets one site's secret, not the whole vault. **Show other codes** takes another touch.
- **Short lifetime.** The codes window closes after a fill, a copy or two minutes, and its memory goes with it.

What this does not cover:

- **The decrypted vault is still briefly in memory as a whole.** The vault is one encrypted document, so every entry is decoded for a moment before the others are dropped. JavaScript can't wipe strings, so copies can stay in the heap until garbage collection. This narrows the exposure; it does not remove it.
- **An unlocked settings page holds the whole vault.** While it is unlocked, the data key sits in `storage.session` (memory only), and anything that can read it can decrypt every entry. The auto-lock defaults to 15 minutes and restarts on every change: lock the page when you are done.
- **A touch is still a touch.** Malware that gets you to touch the key at the wrong moment gets what that touch opens: one site's codes in the codes window, or everything on the settings page.

### Known limitations

- **Revocation is forward-only.** A revoked key or recovery code can still open versions, and exports, written before the revocation. If someone may have had both, also reset the two-factor codes at your important sites.
- **A revoked key plus write access to your storage is still a risk.** Someone with both could read an old version and use what is in it to plant a forged newer one, which your browsers would accept. If the storage token or account may have leaked as well, revoke that too, and move to a new vault.
- **Key names are visible to the provider.** They are in the authenticated but unencrypted header, so the unlock screen can show them.
- **Browser storage is per profile.** Removing the extension deletes a vault stored only in the browser. Export it, or connect a provider.
- **Copied codes stay on the clipboard.** Extensions can't reliably clear it after the codes window closes, so prefer Fill.
- **One key name for every browser.** Keys are enrolled for `touchcode.invalid` (see VAULT-FORMAT). That needs host permission for that one reserved name: Chrome lists it at install as access to touchcode.invalid, and Firefox may ask the first time a key is used. Any other extension with access to that name, or to all sites, could also ask your key for a vault's PRF output, though still only with user verification and the vault's key IDs and salts.
- **Firefox: use version 150 or newer.** Older Firefox (tested: 147) only lets an extension use its own per-install address, so keys enrolled there work only in that install. A temporary add-on (about:debugging) gets a new address each time Firefox starts, so its keys stop working after a restart, and you need the recovery code. If your vault also contains a key enrolled only in this browser, choose the browser-only key button to use it. The Firefox build passes `web-ext lint` with 0 errors. Its two warnings concern `data_collection_permissions`, which Firefox versions older than 140 ignore.
- **Some fingerprint keys don't unlock in Chrome on Linux.** Seen with the Feitian BioPass FIDO2: it registers, but Chrome says it isn't registered when unlocking, because of [how Chrome words the request](todo/chrome-feitian-biopass.md). It works in Firefox. In Chrome, use another key, the recovery code or an SSH key backup.
- **The webcam** needs the browser's camera permission for the extension. Chrome and Firefox ask the first time.

## Logging

Every module logs through `src/lib/log.js` with a timestamp, level and namespace. The default level is `debug`, and you can change it under Settings on the vault page. Logs never contain secrets, data keys, PRF outputs, recovery codes or tokens: only IDs, versions, counts and HTTP statuses with provider request IDs. Assertions (`src/lib/assert.js`) stop on any broken invariant and include context.

Where to read the logs:
- **Codes window:** right-click in it, then Inspect.
- **Vault page:** DevTools on that tab.
- **Chrome service worker:** `chrome://extensions`, then "service worker".
