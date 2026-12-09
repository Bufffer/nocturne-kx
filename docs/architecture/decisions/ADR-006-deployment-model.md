---
title: "ADR-006: Deployment model"
description: "CLI-first; Docker for reproducible builds, CLI distribution, CI validation and evaluation; Kubernetes and Compose out of the active scope."
---

# ADR-006: Deployment model

- Status: Proposed (items labelled "Owner decision" restate the decisions the owner made on 2026-12-08; everything else needs sign-off)
- Date: 2026-12-08

## Context

Nocturne-KX ships a one-shot CLI. The repository also carries a `Dockerfile`, a Kubernetes manifest (`k8s/deployment.yaml`), a Docker Compose file (`docker-compose.yml`) and a release workflow that publishes binaries on tags (`.github/workflows/release.yml:3-6`). The internal finding NKX-AUD-025 (documented) states that the image and the manifest do not work. The owner decided: CLI-first; the Dockerfile stays and must really work, for reproducible builds, portable CLI distribution, CI validation and developer evaluation, validated in CI and never on the owner's local Docker; Kubernetes and Compose leave the active deployment scope while their design notes are kept; an untrustworthy release workflow may not auto-publish; existing releases are never deleted.

## Problem

None of the deployment artifacts is known to work (`Dockerfile:9-13`, `k8s/deployment.yaml:1-13`, `docker-compose.yml:1-14`), CI builds the image without ever running it (`.github/workflows/security-scan.yml:190`), and a tag push publishes a binary that no test has run (`release.yml:35`, `:72-77`). A CLI must not be presented as a long-running service.

## Current implementation

- Dockerfile: self-described as not production-ready (`Dockerfile:2`). The Alpine (musl) builder feeds a glibc runtime, so the binary is expected not to start (`:9-13`). PQC and TLS are off (`:59-60`) while hardening and LTO are on (`:61-62`). The ELF check ends in `|| exit 0` (`:70`). Labels claim version "3.0.0" and `security.hardened="true"` (`:81`, `:85`). Sound parts: multi-stage build, base images pinned by digest (`:28`, `:75`), distroless non-root runtime (`:75`, `:97`).
- CI builds and scans the image (Trivy, Dockle) but never runs it (`.github/workflows/security-scan.yml:190`, `:204`, `:218`, `:243`).
- The Kubernetes and Compose files call themselves templates that do not work (`k8s/deployment.yaml:1-13`, `docker-compose.yml:1-14`).
- Release: any `v*` tag builds with `BUILD_TESTS=OFF` and immediately publishes a prerelease using a workflow-wide write token (`.github/workflows/release.yml:3-9`, `:35`, `:72-77`). The only release is `v1.0.0-alpha`.

## Alternatives

1. Delete the Dockerfile with the Kubernetes and Compose files. Rejected by the owner: a working image serves builds, distribution and CI.
2. Fix the Kubernetes manifest as a Deployment. Rejected: the CLI has no daemon mode, health check, state model or storage model.
3. Keep everything as it is with warnings. Rejected: artifacts that do not work erode trust in the ones that do.

## Security implications

- Today: an image that is scanned but never run gives no evidence; the released binary is untested, and its `.sha256` is computed by the same workflow (`release.yml:62`), so it proves integrity of the download, not origin.
- Implemented: digest-pinned base images and a non-root distroless runtime (`Dockerfile:28`, `:75`, `:97`).
- Planned: PQC and TLS verified inside the image, tested release bytes, provenance attestation, a reviewed draft release.
- The image must hold no keys, PINs or passphrases; key material is mounted at run time and never baked in.

## Performance implications

CI gains one image build and a short run (self-test and a round trip); the PQC build inside the image adds compile time that a layer cache can absorb.

## Maintenance cost

One Dockerfile kept working in CI; the Kubernetes and Compose files no longer need upkeep as deployable artifacts.

## Compatibility implications

Image labels and tags change (the version comes from CMake). Nobody can depend on the Kubernetes or Compose setup, since neither works (`k8s/deployment.yaml:1-13`, `docker-compose.yml:1-14`). The release flow changes from automatic to reviewed.

## Decision

Owner decision (2026-12-08):
1. CLI-first. The supported distribution is the CLI binary; no long-running service is implied.
2. Docker serves reproducible builds, portable CLI distribution, CI validation and developer evaluation. It must really work: pinned and verifiable dependencies, a multi-stage build, minimal runtime dependencies, non-root execution, PQC and TLS enabled and verified, `self-test` and real CLI operations run in the container, no secrets in the image, no development tools in the runtime image. It is validated in CI, never on the owner's local machine.
3. Kubernetes and Docker Compose leave the active deployment scope. Their design notes, such as the one-shot Job sketch in `k8s/deployment.yaml`, are kept as documentation, not as deployable artifacts.
4. An untrustworthy release workflow does not auto-publish. Existing releases are never deleted.

Proposed:

5. Builder and runtime share one C library: a Debian 12 builder for the distroless `cc-debian12` runtime, or a static musl binary on `scratch`. The implementing pull request picks one and shows a CI run as evidence.
6. CI: build the image, run `docker run --rm <image> self-test` (exit 0 required) and a hybrid-KEM encrypt/decrypt round trip; Trivy fails on fixable CRITICAL or HIGH findings once the image runs.
7. Release: a tag builds with the release flags and `BUILD_TESTS=ON`, tests the exact bytes that ship, attests provenance, and creates only a draft that a required reviewer publishes from a protected environment; each job gets only the permissions it needs; release tags are protected from update and deletion.
8. Labels tell the truth: the version comes from `project(VERSION)`; the `security.hardened` label goes.
9. The Kubernetes and Compose files move under a design-notes directory in `docs/`, each headed "not deployable", and drop out of the image scan.

## Consequences

- Users get a container that runs the same CLI as the release, or no container claim at all.
- A tag no longer publishes anything by itself; publishing becomes a reviewed step.
- Questions about running Nocturne-KX as a service are answered with "not supported" plus the revisit criteria below.

## Validation strategy

- The CI image job (build, `self-test`, round trip) is a required check.
- A later rebuild-and-compare job shows that two builds of one commit give identical binaries; until then "reproducible" means pinned inputs, not identical outputs.
- The release workflow is exercised on a test tag in a fork or through manual dispatch to a draft, never by publishing.
- No secrets reach the image: a `.dockerignore` (none exists today) keeps key files out of the build context, and secret scanning runs on the image layers.

## Revisit criteria

Kubernetes or Compose return to scope only when all of these exist: a real long-lived service with defined service semantics (daemon mode, health checks, shutdown), a state-management model, a concurrency model and a storage model for keys and replay state. A customer deployment requirement or a server mode in Phase 3 would trigger that design work.
