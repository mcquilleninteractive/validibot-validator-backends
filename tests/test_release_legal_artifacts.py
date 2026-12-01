"""Tests for reproducible dependency and legal evidence in released images.

Released backends process customer files outside the Django process, so their
dependency inventory must be independently reviewable. These tests keep the
human-authored direct pins aligned with ``uv.lock``, require committed
application SBOMs, and ensure the release license policy accepts the actual
Python environment used by the test job.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from scripts.backend_artifacts import check, render_application_sbom, render_artifacts
from scripts.backend_inventory import validated_backends
from scripts.generate_legal_artifacts import installed_records, load_policy


if TYPE_CHECKING:
    import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "legal" / "license-policy.toml"


def test_application_sbom_is_independent_of_exporter_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Local and CI exporters must agree when the dependency inventory is unchanged."""
    exported: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"bom-ref": "project"}},
        "components": [{"type": "library", "name": "certifi", "version": "2026.10.19"}],
        "dependencies": [{"ref": "project", "dependsOn": []}],
    }

    def export(_arguments: list[str]) -> str:
        """Keep the dependency graph fixed while varying exporter provenance."""
        return json.dumps(exported)

    monkeypatch.setattr("scripts.backend_artifacts._run_uv", export)
    backend = validated_backends()[0]
    documents = []
    for version in ("0.11.19", "0.13.5"):
        exported["metadata"]["tools"] = [{"name": "uv", "version": version}]
        documents.append(render_application_sbom(backend))

    assert documents[0] == documents[1]


def test_generated_locks_and_application_sboms_match_uv_lock():
    """A tagged release must not publish stale transitives or SBOM evidence."""
    backends = validated_backends()

    check(backends)

    for backend in backends:
        artifacts = render_artifacts(backend)
        requirements_path = REPO_ROOT / backend.values["requirements_lock"]
        sbom_path = REPO_ROOT / backend.values["application_sbom"]
        assert requirements_path in artifacts
        assert sbom_path in artifacts
        sbom = json.loads(artifacts[sbom_path])
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.5"
        assert sbom["metadata"]["component"]["name"] == backend.values["image_name"]


def test_installed_python_environment_passes_reviewed_license_policy():
    """Unknown or newly disallowed runtime licenses must stop release CI."""
    policy = load_policy(POLICY_PATH)

    records = installed_records(policy)

    assert records
    assert all(record.license_expression in policy.allowed_expressions for record in records)


def test_backend_installers_bootstrap_patched_pip_with_a_verified_wheel() -> None:
    """Image builds must replace pip's vulnerable bundled CA store before fetching deps."""
    expected_wheel = (
        "pip-26.3-py3-none-any.whl#sha256="
        "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13"
    )
    for backend in validated_backends():
        dockerfile = (REPO_ROOT / backend.values["dockerfile"]).read_text(encoding="utf-8")
        assert "apt-get install -y --no-install-recommends ca-certificates" in dockerfile
        assert dockerfile.index(expected_wheel) < dockerfile.index("--require-hashes")


def test_every_backend_dockerfile_embeds_legal_artifacts_and_minimal_source():
    """No release image may omit notices or absorb unrelated backend files."""
    expected_base = (
        "python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604"
    )
    for backend in validated_backends():
        dockerfile = (REPO_ROOT / backend.values["dockerfile"]).read_text(encoding="utf-8")

        assert f"FROM {expected_base}" in dockerfile
        assert backend.values["requirements_lock"] in dockerfile
        assert backend.values["application_sbom"] in dockerfile
        assert "LICENSE NOTICE /app/legal/" in dockerfile
        assert "generate_legal_artifacts.py" in dockerfile
        assert (
            "COPY --chown=validibot:validibot validator_backends /app/validator_backends"
        ) not in dockerfile


def test_energyplus_builder_and_upstream_archive_are_immutable():
    """EnergyPlus must be verified before its third-party bytes are extracted.

    EnergyPlus is the largest native-code component in the validator fleet.
    Pinning both its builder filesystem and its release asset prevents a mutable
    tag, redirect, or replaced download from silently changing a trusted image.
    """
    dockerfile = (REPO_ROOT / "validator_backends" / "energyplus" / "Dockerfile").read_text(
        encoding="utf-8"
    )

    assert (
        "FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db"
    ) in dockerfile
    assert "FROM ubuntu:26.04 AS" not in dockerfile
    assert "--https-only --secure-protocol=TLSv1_2" in dockerfile
    assert "e454fecd0f40be2e7ad8b574722b58ef8b9adc15aadfa31716f1c70a93ced4da" in dockerfile
    assert "sha256sum --check --strict -" in dockerfile
    assert dockerfile.index("sha256sum --check --strict -") < dockerfile.index("tar -xzf")


def test_pdf_image_bundles_the_native_qpdf_license_and_notice():
    """The qpdf binary inside pikepdf must remain legally discoverable.

    Python distribution metadata covers pikepdf itself, but qpdf is a bundled
    native library rather than a separately installed Python distribution.
    Keep its Apache license and upstream notice explicit in the image.
    """
    dockerfile = (REPO_ROOT / "validator_backends" / "pdf" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    qpdf_legal_dir = REPO_ROOT / "legal" / "qpdf-12.4.2"

    assert "legal/qpdf-12.4.2/LICENSE.txt" in dockerfile
    assert "legal/qpdf-12.4.2/NOTICE.md" in dockerfile
    assert (
        (qpdf_legal_dir / "LICENSE.txt").read_text(encoding="utf-8").startswith("Apache License")
    )
    assert "qpdf is copyright" in (qpdf_legal_dir / "NOTICE.md").read_text(encoding="utf-8")
