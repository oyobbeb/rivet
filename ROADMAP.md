# Rivet roadmap

## Available in the local prototype

Detached signing and offline file verification work on ordinary files.
The separate identifier lab measures compiler behavior on a fixed example.

## Proposed milestones

1. **Release verification library.** Publish stable test vectors, document key
   rotation and design a signed release manifest with explicit version policy.
   Preserve independent platform and updater signatures.
2. **Device enrollment.** Prototype possession checks using per-device keys,
   server challenges and explicit administrator approval. Test replay, lost
   devices, expiration and revocation. Scope permissions to a device and tenant.
3. **Application evidence.** Evaluate platform-specific attestation independently
   of file signatures. A client-reported hash alone cannot establish which code
   is running. Document unsupported hardware and recovery paths.
4. **Server authorization.** Check permissions for each protected operation on
   the server. Define retry and outage handling before adding a native or Tauri
   adapter. Revocation applies to future authorization decisions.

These are design topics. No server, enrollment service, remote code execution
or Tauri plugin ships in the prototype. Future package names remain open.

## What a server decision would mean

A healthy network connection establishes reachability. The proposed service would
handle authentication and authorization separately, with different outcomes for
failures at each step.

| Situation | Decision for a protected online operation |
| --- | --- |
| Service unreachable | Report the outage. No fresh authorization is available. |
| Connected, device unknown | Deny until the device is enrolled. |
| Valid key proof, permission revoked | Deny even though authentication succeeded. |
| Valid key proof, permitted action | Allow only the requested operation within policy. |
| Valid key proof, runtime integrity required | Require independent evidence about the running software. |

Keep long-lived server signing keys on the server. A device can prove possession
of its own key without receiving a shared master secret. Any future offline
grace period would introduce a delay before revocation takes effect. This is a
design sketch. The current CLI makes no network requests.

Relevant standards include [OAuth DPoP](https://www.rfc-editor.org/rfc/rfc9449.html)
for sender-constrained tokens and [RATS Architecture](https://www.rfc-editor.org/rfc/rfc9334.html)
for remote attestation.
