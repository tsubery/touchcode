# Feitian BioPass FIDO2 can't unlock in Chrome on Linux

**Status:** won't work around it (decided 2026-12-22): Firefox works with this key. The cause was found from a `chrome://device-log` capture. It is a problem between Chromium and the key, so Touchcode can't fix the request itself.

## What happens

Registering the key works. Every request for the secret that opens the vault fails at once, before the key blinks:

- Adding the key in Chrome fails at the second touch.
- Unlocking in Chrome fails, also when the key was added in Firefox.
- Firefox works.

Chromium sends `pinUvAuthProtocol` (0x07) without `pinUvAuthParam` (0x06). This key answers `CTAP2_ERR_MISSING_PARAMETER` (0x14). Firefox (authenticator-rs) only sends the two together.

It needs a key that verifies fingerprints itself and has no `pinUvAuthToken` support, as in CTAP 2.0 and 2.1 preview. The other key tested, an Excelsecu eSecu FIDO2 Fingerprint Key, has that support and works. Chrome on Windows uses the system's own WebAuthn, so it may behave differently. Not tested there or on macOS.

## Workarounds

- Use Firefox, another key, the recovery code, or an SSH key backup.
- Untested: remove the fingerprints from the key and use its PIN. Going by Chromium's source, it then gets a PIN token and sends both fields. The key would need its PIN everywhere.

## Bug report for https://issues.chromium.org (component Blink>WebAuthentication)

> **PRF/hmac-secret assertions fail on security keys with built-in UV but no pinUvAuthToken (CTAP2_ERR_MISSING_PARAMETER)**
>
> Key: Feitian BioPass FIDO2, AAGUID 77010bd7-212a-4fc9-b236-d2ca5e9d4084. getInfo: versions U2F_V2, FIDO_2_0, FIDO_2_1_PRE; `uv: true`, `clientPin: true`, no `pinUvAuthToken`; pinUvAuthProtocols [1]. OS: Linux.
>
> Steps: create a credential with `extensions: {prf: {}}` and `userVerification: "required"`. Then call `navigator.credentials.get()` for it with `extensions: {prf: {eval: {first: <32 bytes>}}}`.
>
> Expected: the key asks for a fingerprint and returns the PRF output, as it does in Firefox.
>
> Actual: the key rejects authenticatorGetAssertion with 0x14 at once and never blinks. The request has 0x07 (pinUvAuthProtocol) = 1 but no 0x06 (pinUvAuthParam). Silent up=false probes with 0x07 and no 0x06 fail the same way.
>
> Cause: `FidoDeviceAuthenticator::OnHaveEphemeralKeyForGetAssertion` sets `request.pin_protocol` whenever a PRF is evaluated, and `AsCTAPRequestValuePair(const CtapGetAssertionRequest&)` writes 0x07 whenever `pin_protocol` is set, even without `pin_auth`. Writing 0x07 only together with 0x06 should fix it.

## Idea: a second way to get a secret from a key

Without PRF, Chromium doesn't add the field, so a plain request should work. The secret could then be kept in the credential's user handle: a random value that the key returns only after a fingerprint or PIN, if the credential is discoverable and requires user verification.

- **Weaker than PRF:** the key hands out the stored secret itself. Anyone with the key and its PIN can read it with key management tools.
- It takes one of the key's limited slots for discoverable credentials, and a new slot type in the vault format, which older versions couldn't use.
- Whether this key returns the handle correctly needs a test on the real key first.
