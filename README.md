````markdown
# zkSwarm Membership Verification

zk-STARK-based anonymous membership verification prototype for robotic swarm systems.

This repository explores how a robot can prove that it is a valid member of a swarm without revealing its long-term identity. The current implementation focuses on a compact membership statement combining:

- Merkle-tree based membership verification
- Public nullifier generation
- Freshness/context binding
- zk-STARK proof generation and verification
- Poseidon-style hash relations over a Goldilocks-like field

The project is developed as a research-oriented prototype for privacy-preserving and decentralized authentication in multi-agent robotic systems.

---

## Motivation

Robotic swarms and autonomous multi-agent systems often operate under conditions where centralized identity verification is fragile or unavailable. This is especially relevant in environments such as:

- Planetary exploration robot swarms
- UAV/UGV teams
- Satellite or space swarm systems
- Adversarial field robotics
- Intermittently connected autonomous systems

In such systems, each agent should be able to locally verify whether another agent is a legitimate swarm participant.

However, directly revealing long-term identity may create privacy, linkability, and targeting risks. This project investigates whether zero-knowledge proofs, specifically zk-STARKs, can provide a practical foundation for anonymous yet verifiable swarm membership.

---

## Core Idea

A swarm member proves the following statement:

> I know a valid membership secret corresponding to a leaf in the authorized swarm Merkle tree, and I can derive a valid nullifier and freshness binding for the current context, without revealing my long-term identity or secret witness.

At a high level, the verifier checks:

1. The claimed member belongs to the authorized Merkle root.
2. The proof binds to a public nullifier.
3. The proof binds to a freshness/context value.
4. The proof verifies under the zk-STARK verifier.
5. The private witness is not revealed.

---

## Current Scope

The current prototype implements a compact zk-STARK membership verification pipeline.

Implemented components include:

- Field abstraction based on a Goldilocks-like field
- Poseidon-style baseline hash scaffold
- Merkle membership path handling
- Compact membership AIR structure
- Trace construction
- STARK proof generation
- STARK proof verification
- CLI-based proving and verification
- Demo artifacts for valid and invalid proof scenarios
- Reporting and timing outputs

This repository is not a production-ready authentication system. It is intended for experimentation, research, benchmarking, and architecture exploration.

---

## Repository Structure

```text
.
├── Cargo.toml
├── Cargo.lock
├── README.md
├── src/
│   ├── air/
│   │   ├── compact_membership_air.rs
│   │   ├── mod.rs
│   │   └── types.rs
│   ├── api/
│   ├── config/
│   ├── field/
│   │   └── goldilocks.rs
│   ├── hash/
│   │   ├── poseidon_baseline.rs
│   │   └── poseidon_scaffold.rs
│   ├── merkle/
│   ├── protocol/
│   │   ├── repeat.rs
│   │   ├── report.rs
│   │   └── types.rs
│   ├── prover/
│   │   └── compact_membership_prover.rs
│   ├── simulator/
│   ├── trace/
│   │   ├── builder.rs
│   │   └── types.rs
│   ├── verifier/
│   │   └── compact_membership_verifier.rs
│   ├── lib.rs
│   └── main.rs
└── artifacts/
    └── examples/
        ├── fake_member_generation_fail/
        ├── fake_member_verify_fail/
        ├── report.json
        └── report_compare.json
````

---

## Architecture Overview

The prototype follows a layered structure:

```text
Witness / Private Inputs
        |
        v
Trace Builder
        |
        v
Compact Membership AIR
        |
        v
zk-STARK Prover
        |
        v
Proof + Public Inputs
        |
        v
zk-STARK Verifier
        |
        v
Accept / Reject
```

The private witness contains membership-related data such as the leaf preimage, Merkle authentication path, direction bits, and secret material used for nullifier and freshness derivation.

The public verifier sees only the public inputs and the generated proof.

---

## Public Statement

The compact public statement includes the following conceptual elements:

| Component           | Purpose                                                   |
| ------------------- | --------------------------------------------------------- |
| `merkle_root`       | Represents the authorized swarm membership set            |
| `nullifier`         | Prevents double-use or replay under the same context      |
| `freshness_binding` | Binds the proof to a current epoch, challenge, or context |
| `statement_version` | Allows protocol versioning                                |
| `action_tag`        | Binds proof to a specific action or operation type        |
| `challenge_nonce`   | Provides verifier-side freshness                          |
| `epoch_id`          | Limits validity to a specific time or operational epoch   |

The exact serialization and internal representation may evolve as the prototype matures.

---

## Threat Model

The prototype is designed around the following threat scenarios:

| Threat                        | Description                                            | Intended Mitigation                     |
| ----------------------------- | ------------------------------------------------------ | --------------------------------------- |
| Fake member injection         | A non-member tries to impersonate a swarm participant  | Merkle membership proof inside zk-STARK |
| Replay attack                 | A captured proof is reused in a later context          | Freshness and challenge binding         |
| Double-use                    | The same authorization context is used multiple times  | Public nullifier                        |
| Identity linkability          | Verifier learns long-term identity from authentication | Zero-knowledge membership proof         |
| Stale root acceptance         | Old membership set is accepted                         | Epoch/root management                   |
| Malformed artifact acceptance | Invalid proof or public input is accepted              | Verifier-side proof validation          |

This implementation is a prototype and does not yet provide a complete production threat-mitigation stack.

---

## Build

```bash
cargo build --release
```

---

## Test

```bash
cargo test --release
```

For a more verbose test run:

```bash
cargo test --release -- --nocapture
```

---

## Run

Example CLI flow:

```bash
cargo run --release -- prove-and-verify --fixture canonical
```

Depending on the current CLI configuration, outputs may include:

```text
proof.bin
public_inputs.json
verification.json
timings.json
run_summary.json
```

Generated runtime artifacts are intentionally excluded from version control unless they are curated example artifacts.

---

## Example Artifacts

The repository may include curated example artifacts under:

```text
artifacts/examples/
```

These files are intended to demonstrate successful or failed verification flows using controlled demo data.

Generated proof binaries, local run outputs, repeated benchmark runs, and real-member artifacts should not be committed unless explicitly sanitized.

---

## Security Notice

This repository is a research prototype.

Do not use this code as-is for production swarm authentication, spacecraft systems, robotics security, military systems, or safety-critical autonomous systems.

Do not commit or publish:

* Real membership secrets
* Private keys
* Real witness files
* Operational swarm credentials
* Production Merkle trees
* Real nullifier secret material
* Real robot identity material
* Unreviewed generated proof artifacts

Use only dummy, synthetic, or explicitly sanitized data in public artifacts.

---

## Current Limitations

The current implementation should be interpreted carefully.

Known limitations include:

* The Poseidon/AIR relation may still be partially scaffolded rather than fully round-constrained.
* Some hash relations may be exposed through intermediate state bindings rather than fully arithmetized round-by-round constraints.
* The replay-resistance model depends on correct freshness/context management outside the proof.
* The current artifact structure is intended for demonstration, not operational deployment.
* The prototype does not yet implement a full swarm communication layer.
* Root rotation, revocation, and live membership governance are not yet fully modeled.
* Real-time deployment constraints on embedded or companion computers require further benchmarking.

---

## Design Philosophy

This project prioritizes:

* Transparent cryptographic reasoning
* Local verification without a central online authority
* Anonymous membership verification
* STARK-based proof systems without trusted setup
* Deterministic and auditable implementation structure
* Explicit separation between source code, generated artifacts, and private witness data

The long-term direction is to explore whether privacy-preserving proof systems can become a practical security primitive for autonomous multi-agent systems.

---

## Potential Applications

Possible application domains include:

* Secure robotic swarm coordination
* Anonymous swarm membership verification
* Decentralized UAV/UGV authentication
* Satellite swarm identity validation
* Privacy-preserving multi-agent authorization
* Adversarial robotics research
* Zero-knowledge based cyber-physical security

---

## Development Status

This project is under active research and development.

The current implementation should be treated as an experimental prototype. APIs, public input formats, AIR constraints, artifact schemas, and CLI commands may change.

---

## Roadmap

Possible next development steps:

* Complete round-by-round Poseidon arithmetization
* Strengthen AIR constraints for Merkle parent hash semantics
* Add clearer public input schema documentation
* Add deterministic fixture generation
* Add stronger replay-resistance tests
* Add batch verification experiments
* Add Raspberry Pi / companion-computer benchmarks
* Add communication-layer integration mockups
* Add root-rotation and revocation modeling
* Add formal threat-model documentation
* Add end-to-end swarm authentication simulation

---

## Citation / Academic Context

This repository is part of an ongoing exploration of zero-knowledge proof based membership verification for robotic swarm systems.

If you reference this work, please describe it as:

> A research prototype for zk-STARK-based anonymous membership verification in robotic swarm systems.

---

## License

License information is not yet finalized.

Until a license is added, all rights are reserved by the repository owner.

---

## Disclaimer

This project is experimental software.

No security guarantees are provided. The implementation has not undergone formal verification, third-party cryptographic audit, or production-level adversarial testing.

```
```
