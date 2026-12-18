# Remote attestation research for v0.5

**Status** · Design study. The current server verifies a P-256 signature against
an administrator-approved key. It has no evidence verifier and makes no
hardware-backed claim.

## Which question can the server answer?

A valid release signature identifies bytes approved by a signing key. A device
signature proves use of an enrolled key for one operation. Platform evidence
can add claims about the device or app. These checks leave code visible on
a machine controlled by its operator. Keep operations that must remain secret
on a trusted server. See [OWASP MASVS resilience](https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/).

Use the roles in [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334.html).
The client supplies evidence. A verifier checks it against trusted references
and returns a result with a limited lifetime. The service applies its own
access policy to that result. It must never accept a client-supplied flag
such as `isTrusted`.

## Platform choices

| Platform | Evidence to evaluate | Limit |
| --- | --- | --- |
| Windows | [TPM quotes](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm) over selected platform configuration registers and a fresh challenge. Compare the [measured boot log](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/protect-high-value-assets-by-controlling-the-health-of-windows-10-based-devices) against the quote and approved boot policy. | Boot measurements alone cannot identify a particular running Tauri process. |
| iOS | [App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity) for key enrollment and per-request assertions. Check the app identity, challenge and assertion counter on the [server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server). | A CryptoKit signature alone supplies no App Attest evidence. App Attest keys and the Rivet device key have separate roles. |
| Android | Bind a [Play Integrity standard request](https://developer.android.com/google/play/integrity/standard) to the operation via `requestHash`. Check the returned request details, app and device verdicts on the server. Where hardware key provenance matters, independently validate the [key attestation chain](https://developer.android.com/privacy-and-security/security-key-attestation), roots, challenge, security level and revocation status. | A valid Android Keystore signature can come from different key storage implementations. Evaluate distribution channels and devices without Google Play separately. |

## Proposed evidence binding

1. At enrollment, associate an approved tenant and device with the device
   public key, platform, expected app identifier and provider key identity.
   Require explicit approval when a reset or reinstallation changes a key.
2. Issue a single-use challenge. For a new, versioned protocol, bind the
   complete operation, audience, tenant, device, nonce, enrollment key
   fingerprint and relevant request bytes to the provider's evidence.
   Keep the existing device v1 message stable for compatible clients.
3. Verify provider evidence on a trusted server. Check freshness and reject
   mismatched bindings before the operation can run. Atomically consume the
   nonce and update any provider replay counter once.
4. Recheck enrollment, revocation and action permission before releasing data.
   For a policy that requires attestation, deny missing, unsupported, stale or
   unavailable evidence. Report an outage separately from invalid evidence.
5. Record a short decision code, policy revision and expiry. Limit retention.
   Keep raw evidence, identifiers, keys and user data out of routine logs.

## Experiments before enabling a policy

- Test a supported device, an unsupported device and a key reset per platform.
- Reject replayed assertions, a stale quote, an incorrect app or audience,
  swapped device keys, a different tenant, and a modified request body.
- Simulate provider outage, root rotation and a revoked certificate.
- Measure false denials, verification latency and recovery after OS updates.
- Review enrollment privacy and account recovery with the application owner.

A simulator exercises serialization and signatures. Only tests with the actual
provider and a supported device can establish the corresponding evidence path.
