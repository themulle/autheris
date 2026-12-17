# ADR-021: In-Tree Modules Versioned in Lockstep with the Host

## Status

Accepted by the owner on 2026-12-17 (default decision on issue #1857, option (a)).

## Context

Runtime modules (`modules/Autheris.Modules.*`) implement `IAutherisModule` from `Autheris.Modules.Abstractions`, but they also reference `Autheris.Application` and `Autheris.Domain` directly and use many of their public types. The module manifest carries two version fields:

- `hostVersion`: the loader has always required an exact match with the host version.
- `abstractionsVersion`: the loader compared its major.minor against a constant in the host that was not tied to the content of `Autheris.Modules.Abstractions`, so the check could neither detect an incompatible change nor allow a compatible module from another release.

Two contracts were possible: (a) modules are in-tree packages released with the host, or (b) a real host-services facade in `Autheris.Modules.Abstractions` with a semantic-versioned ABI that third parties can build against.

## Decision

Option (a). Modules are built from this repository and released together with the host:

1. **Compatibility rule:** the loader accepts a module only when its manifest `hostVersion` equals the host version exactly (major, minor, patch and pre-release; build metadata is ignored). This is the only version check.
2. **`abstractionsVersion`** stays in the manifest format and in the signed canonical form, so existing signed packages and the signer keep working. It is informational; the loader does not compare it.
3. **No third-party module ABI.** Modules may use `Autheris.Application` and `Autheris.Domain` types; refactoring them is allowed as long as the in-tree modules build and their tests pass. `ModuleBoundaryArchitectureTests` keeps modules off `Autheris.Api` and `Autheris.Infrastructure`.
4. **Trust is unchanged:** ECDSA-signed manifest, embedded release keyring, revoked key ids, SHA-256 of every file, verified-bytes loading, directory ownership checks.

## Consequences

- Every host release, including a patch release, ships rebuilt and re-signed modules. Mixing module and host versions fails startup with a `hostVersion` error.
- No promise is made to external module authors. Operators who need custom code use plugins (hash-pinned through `Plugins:TrustedPluginHashes`), not modules.
- Moving vendor-specific code and options from core into the owning modules remains desirable for build-time separation, but it is not needed for compatibility.
- Option (b) stays possible later; it would need a facade in `Autheris.Modules.Abstractions`, a ratchet on the `Autheris.Application` namespaces modules import, and a real version policy for that facade.
