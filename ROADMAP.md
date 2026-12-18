# Rivet roadmap

These are milestones. The working packages are development builds.
See the [verification record](docs/verification.md) for tested environments and gaps.
No tag, publication or security certification is implied.

| Milestone | Deliverable | Current evidence |
| --- | --- | --- |
| v0.2 | Standalone [release verifier](crates/verify/README.md) | File and byte APIs, independent OpenSSL vector, CLI interoperability |
| v0.3 | [Device enrollment and authentication](crates/device/README.md) | Administrator-approved P-256 keys, scoped challenges, expiry and replay tests |
| v0.4 | [Server access control](server/README.md) | Loopback launch profile service with revocation and key rotation. Production deployment remains open. |
| v0.5 | [TPM and remote attestation research](docs/attestation.md) | Request binding and a software TPM launch test with pinned PCRs 0 and 7. Hardware provenance and mobile providers remain open. |
| v1.0 | Validated native application protection SDK | Release criteria below remain open. |

The [Tauri](integrations/tauri/README.md) adapter verifies release data during
startup. The [mobile](integrations/mobile/README.md) adapters check signed
bytes and create launch proofs on iOS and Android. The core stays independent
of all UI frameworks.

## Before a production access service

- Authenticate the administrator and enrollment channel. Test device loss,
  replacement, rotation and least-privilege tenant administration.
- Authenticate the service with TLS. Apply request limits and atomically
  consume challenges across replicas. Test concurrent requests and outages.
- Check each sensitive operation on the server. A client can ignore its own
  launch screen. Revocation only affects future authorization decisions.

## v1.0 release criteria

- Freeze versioned wire formats and cross-language test vectors. Define a signed
  release manifest, key rotation, rollback policy and migration from v1 file signatures.
- Publish supported OS, compiler and ABI combinations. Test packaged desktop apps,
  physical iOS and Android devices, install upgrades and recovery on each.
- Validate every advertised hardware claim against a real provider or mark it
  unsupported. Run the [attestation experiments](docs/attestation.md).
- Complete independent security review, including the native memory boundary,
  protocol, replay protection, enrollment process and server configuration.
- Document performance and resource limits, release provenance, security response
  and key compromise recovery. Preserve platform code signing and updater checks.
