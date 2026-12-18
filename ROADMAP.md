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
