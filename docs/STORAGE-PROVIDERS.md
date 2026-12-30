# Storage providers

Where a vault's version files live is up to a storage provider. Touchcode ships two providers:

| Provider | Files live in | Folder |
|---|---|---|
| `local` (default) | This browser profile's extension storage. Nothing leaves the machine. | `extension/src/providers/local.js` |
| `homefolder` | One Homefolder folder, as immutable (Final) documents | `extension/src/providers/homefolder/` |

The vault service (`src/lib/vault-service.js`) knows nothing about any provider. It does all crypto, versioning, conflict retry and rollback detection on top of the **backend contract** below, so a provider only moves opaque bytes. Providers only ever see ciphertext.

The rest of the extension reaches providers only through `src/providers/index.js`.

## Adding a provider (Dropbox, Google Drive, ...)

1. Create `src/providers/<id>/index.js` exporting a provider object (below).
2. Add it to `PROVIDERS` in `src/providers/index.js`.
3. If its API doesn't answer CORS for extension origins, add its host to `permissions`/`host_permissions` in `build.mjs`.
4. Add unit tests against a fake of its API, like `tests/fake-homefolder.mjs`.

The vault page builds the provider's connect forms from `connectMethods`, so no UI code is needed.

## Provider object

```js
export const dropbox = {
  id: 'dropbox',             // lowercase, stored in the saved config as `provider`
  name: 'Dropbox',           // shown in the UI
  cloud: true,               // false only for the built-in local provider

  // Ways to connect. Each becomes a small form: its fields, then a button.
  connectMethods: [{
    id: 'oauth',                       // form element ids: `${provider.id}-${method.id}-${field.name}`
    label: 'Connect to Dropbox',       // button text
    collapsed: undefined,              // optional: summary text to hide the form in a <details>
    help: 'Opens Dropbox to approve access to one app folder.', // or an array: numbered steps
    open: undefined,                   // optional: { label, url(values, env) }, a button that opens a page in a new tab
    fields: [{ name: 'folder', label: 'Folder', value: '/touchcode', placeholder: '', secret: false }],
    async run(values, env) {           // values: { [field.name]: string }
      const redirected = await env.launchWebAuthFlow(buildAuthUrl(env.redirectUri(), values));
      return { provider: 'dropbox', folder: values.folder, token: tokenFrom(redirected) };   // the saved config
    },
  }],

  validateConfig(config) { /* assert; return config */ },
  describe(config) { return { where: `folder ${config.folder}`, note: 'Token expires …' }; },
  openBackend(config) { return new DropboxBackend(config); },
  async check(config, env) { return { level: 'ok' | 'warn', message: '…' }; },   // optional: "Test connection"
};
```

`env`, passed to `run` and `check`:

| Field | What |
|---|---|
| `origin` | This extension's origin, for providers that must list it before they answer its requests |
| `clientName` | `Touchcode (Chrome)` or `Touchcode (Firefox)` |
| `redirectUri()` | `identity.getRedirectURL()` |
| `launchWebAuthFlow(url)` | `identity.launchWebAuthFlow({ url, interactive: true })`: resolves to the redirected URL |

The saved config sits in `storage.local` under `tc.config`, credentials included, like the Homefolder token. Request the narrowest access the API allows: one folder, without overwrite or delete if possible.

## Backend contract

`openBackend(config)` returns an object with:

| Member | Contract |
|---|---|
| `id` | Stable string for this exact location, such as `homefolder:<tenant>/<folder>`. Rollback records are scoped to the backend and vault. The single offline cache records its originating backend. |
| `name` | Human-readable, for messages |
| `list()` | All filenames in the location. Unrelated files are fine: they're ignored. |
| `read(filename)` | The file's bytes as a `Uint8Array`, or the parsed JSON object if the API insists on parsing it |
| `createFinal(filename, bytes)` | Creates the file with exactly these bytes. The filename must be exact. |
| `remove(filenames)` | Optional: deletes files. With it, Touchcode offers to delete older versions after a revocation. Leave it out for cloud providers unless the access you request includes delete, which a stolen token would then have too. |

`createFinal` rules:
- **Never overwrite.** If the name exists with **different** bytes, throw `BackendConflictError` (from `src/providers/errors.js`). This is the compare-and-swap that keeps two devices from losing each other's changes. If the API can only overwrite, it needs a conditional create (for example Dropbox `mode: add` with `autorename: false`, or Google Drive checking for the name first and accepting a small race).
- Creating the same name with **identical** bytes again succeeds, so retries are safe.
- If the provider can make files immutable, do so. Then a compromised account can't rewrite history.

Errors:
- Unreachable, or rejected before the API answered (for example missing CORS): throw `BackendOfflineError`. The vault then unlocks from the encrypted cache, read-only.
- Anything else: throw `BackendError`, or a subclass, with a message a person can act on. Include request IDs, never tokens.

## Moving between providers

Touchcode locks the page and checks a proposed connection before saving it. A failed check leaves the original configuration in place and the vault locked. Switching offers to copy the latest verified file from the previous location. An empty destination accepts it. With an existing vault, the copy must prove it descends from the newest destination file. Otherwise unlock the destination and import an export of the source to merge the missing codes. See [export files](VAULT-FORMAT.md#export-files).

## Provider limits

Browser storage keeps at most ten versions and prunes older files to fit its byte budget. The budget accounts for base64 expansion and reserves room for the cache and metadata. If the durable write succeeds but the cache update fails, unlock again and check the saved version before retrying.

Homefolder rejects malformed lists, repeated cursors and listings still incomplete after 100 pages. A created or duplicate document must have the exact requested folder and filename. An accepted write requires a read from that path and a byte-for-byte match.
