"""
AG018: Container-related abuse vectors.

Detects security risks related to Docker containers in GitHub Actions,
such as running containers with excessive privileges or mounting
sensitive paths.

CWE-250: Execution with Unnecessary Privileges
CWE-269: Improper Privilege Management
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class ContainerAbuseRule(BaseRule):
    """Detect container-related abuse vectors."""

    rule_id = "AG018"
    name = "Container Abuse Vectors"
    description = (
        "Detects security risks related to Docker containers in GitHub "
        "Actions, such as privileged execution, sensitive volume mounts, "
        "or running untrusted images."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-250"
    category = "container"
    remediation = (
        "1) Avoid running containers in privileged mode. 2) Do not mount "
        "the Docker socket or sensitive host paths. 3) Pin container images "
        "to specific digests. 4) Use minimal base images. 5) Scan container "
        "images for vulnerabilities."
    )

    # Risky container options
    RISKY_OPTIONS = {
        "privileged": "Container running in privileged mode gives full host access",
        "docker://": "Running untrusted container image from Docker Hub",
    }

    RISKY_VOLUME_MOUNTS = [
        "/var/run/docker.sock",
        "/",
        "/etc",
        "/root",
        "/home",
    ]

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue

            # Check job-level container
            container = job_config.get("container")
            if container:
                findings.extend(
                    self._check_container(container, workflow, job_name, "job")
                )

            # Check services
            services = job_config.get("services", {})
            if services and isinstance(services, dict):
                for svc_name, svc_config in services.items():
                    if isinstance(svc_config, dict):
                        findings.extend(
                            self._check_container(svc_config, workflow, job_name, f"service '{svc_name}'")
                        )

            # Check steps for docker actions
            steps = job_config.get("steps", [])
            if not isinstance(steps, list):
                continue

            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue

                # Check step-level container
                step_container = step.get("container")
                if step_container:
                    findings.extend(
                        self._check_container(step_container, workflow, job_name, f"step {step_idx + 1}")
                    )

                # Check uses: docker://
                uses = step.get("uses", "")
                if isinstance(uses, str) and uses.startswith("docker://"):
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Step {step_idx + 1} in job '{job_name}' runs "
                                f"container directly from Docker Hub: '{uses}'. "
                                f"Pin to a specific digest for reproducibility."
                            ),
                            workflow=workflow,
                            context=f"uses: {uses}",
                            severity=Severity.MEDIUM,
                        )
                    )

                # Check for docker/build-push-action or similar
                if isinstance(uses, str) and "docker" in uses.lower():
                    with_config = step.get("with", {})
                    if isinstance(with_config, dict):
                        if with_config.get("privileged"):
                            findings.append(
                                self._make_finding(
                                    message=(
                                        f"Step {step_idx + 1} in job '{job_name}' "
                                        f"uses privileged Docker execution."
                                    ),
                                    workflow=workflow,
                                    severity=Severity.HIGH,
                                )
                            )

        return findings

    def _check_container(
        self, container: Any, workflow: WorkflowFile,
        job_name: str, location: str
    ) -> List[Finding]:
        """Check a container configuration for security issues."""
        findings = []

        if isinstance(container, str):
            # Just an image reference
            if "@" not in container:
                # Not pinned to a digest - could be using a tag or no tag
                findings.append(
                    self._make_finding(
                        message=(
                            f"Container in {location} of job '{job_name}' uses "
                            f"unpinned image: '{container}'. Pin to a digest for security."
                        ),
                        workflow=workflow,
                        context=f"image: {container}",
                        severity=Severity.LOW,
                    )
                )
            return findings

        if not isinstance(container, dict):
            return findings

        image = container.get("image", "")
        if isinstance(image, str):
            if "@" not in image:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Container image in {location} of job '{job_name}' "
                            f"is not pinned to a digest: '{image}'. Use a digest for security."
                        ),
                        workflow=workflow,
                        context=f"image: {image}",
                        severity=Severity.LOW,
                    )
                )

        # Check for privileged mode
        if container.get("options") and isinstance(container["options"], str):
            if "--privileged" in container["options"]:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Container in {location} of job '{job_name}' "
                            f"runs with --privileged flag."
                        ),
                        workflow=workflow,
                        severity=Severity.HIGH,
                    )
                )

        # Check for risky volume mounts
        volumes = container.get("volumes", [])
        if isinstance(volumes, list):
            for vol in volumes:
                if isinstance(vol, str):
                    for risky in self.RISKY_VOLUME_MOUNTS:
                        if risky in vol:
                            findings.append(
                                self._make_finding(
                                    message=(
                                        f"Container in {location} of job '{job_name}' "
                                        f"mounts sensitive path: '{vol}'."
                                    ),
                                    workflow=workflow,
                                    context=f"volumes: {vol}",
                                    severity=Severity.HIGH,
                                )
                            )
                            break

        return findings
