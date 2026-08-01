"""
Compliance control catalogue.

Findings are mapped to the frameworks organisations are actually audited
against, so a finding is not just "this looks wrong" but "this fails CIS 1.16,
which your auditor will ask about".

Two frameworks are covered:

  CIS   CIS Amazon Web Services Foundations Benchmark v3.0.0, section 1
        (Identity and Access Management). Prescriptive and directly testable.

  NIST  NIST Cybersecurity Framework 2.0 subcategories. Broader and
        outcome-based; used by organisations that report against CSF rather
        than a cloud-specific benchmark.

Control text is paraphrased. The canonical wording lives with the publishing
body and should be cited from there in a formal audit.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    """One control in a compliance framework."""

    id: str
    framework: str
    title: str
    description: str

    @property
    def reference(self) -> str:
        return f"{self.framework} {self.id}"


CIS = "CIS AWS Foundations v3.0"
NIST = "NIST CSF 2.0"


CONTROLS: dict[str, Control] = {
    # ── CIS AWS Foundations Benchmark, section 1: IAM ─────────────────────────
    "CIS-1.4": Control(
        id="1.4",
        framework=CIS,
        title="No root user access keys exist",
        description=(
            "The root account has unrestricted access to every resource. Access keys for it "
            "cannot be scoped down and are not needed for any routine operation."
        ),
    ),
    "CIS-1.5": Control(
        id="1.5",
        framework=CIS,
        title="MFA is enabled for the root user",
        description="The root account must require a second factor to authenticate.",
    ),
    "CIS-1.6": Control(
        id="1.6",
        framework=CIS,
        title="Hardware MFA is enabled for the root user",
        description="Root access warrants a hardware factor rather than a virtual one.",
    ),
    "CIS-1.8": Control(
        id="1.8",
        framework=CIS,
        title="Password policy requires a minimum length of 14",
        description="Short passwords fall to offline cracking once a hash is obtained.",
    ),
    "CIS-1.9": Control(
        id="1.9",
        framework=CIS,
        title="Password policy prevents password reuse",
        description="Reuse undermines rotation — a leaked historical password becomes valid again.",
    ),
    "CIS-1.10": Control(
        id="1.10",
        framework=CIS,
        title="MFA is enabled for all users with console access",
        description=(
            "A console password alone is a single factor. Any user who can sign in "
            "interactively must present a second one."
        ),
    ),
    "CIS-1.11": Control(
        id="1.11",
        framework=CIS,
        title="Access keys are not set up during initial user creation",
        description=(
            "Keys created with the user are frequently unused and unrotated, widening the "
            "credential surface for no benefit."
        ),
    ),
    "CIS-1.12": Control(
        id="1.12",
        framework=CIS,
        title="Credentials unused for 45 days or more are disabled",
        description=(
            "Dormant credentials retain their full privilege while nobody is watching them. "
            "They are a favoured target precisely because their misuse is not noticed."
        ),
    ),
    "CIS-1.13": Control(
        id="1.13",
        framework=CIS,
        title="Only one active access key per user",
        description="A second key doubles the credential surface and is rarely needed outside rotation.",
    ),
    "CIS-1.14": Control(
        id="1.14",
        framework=CIS,
        title="Access keys are rotated every 90 days or less",
        description="An unrotated key that leaks stays valid indefinitely.",
    ),
    "CIS-1.15": Control(
        id="1.15",
        framework=CIS,
        title="Users receive permissions only through groups",
        description=(
            "Permissions attached directly to a user bypass the group model, making effective "
            "access hard to audit and easy to forget when the user changes role."
        ),
    ),
    "CIS-1.16": Control(
        id="1.16",
        framework=CIS,
        title="No IAM policy allows full administrative privileges",
        description=(
            'A policy granting Action "*" on Resource "*" makes least privilege unachievable — '
            "the holder can do anything, including granting themselves more."
        ),
    ),
    "CIS-1.17": Control(
        id="1.17",
        framework=CIS,
        title="A support role exists to manage incidents",
        description="Incident handling should not require handing out administrative access.",
    ),
    "CIS-1.19": Control(
        id="1.19",
        framework=CIS,
        title="Expired TLS certificates are removed",
        description="Expired certificates in IAM indicate unmanaged infrastructure.",
    ),
    "CIS-1.21": Control(
        id="1.21",
        framework=CIS,
        title="IAM Access Analyzer is enabled",
        description="External access to resources should be detected continuously.",
    ),
    "CIS-1.22": Control(
        id="1.22",
        framework=CIS,
        title="IAM users are managed centrally in multi-account environments",
        description="Per-account users multiply the identity surface and drift apart.",
    ),

    # ── NIST Cybersecurity Framework 2.0 ──────────────────────────────────────
    "NIST-PR.AA-01": Control(
        id="PR.AA-01",
        framework=NIST,
        title="Identities and credentials are managed",
        description="Identities are issued, verified, and revoked through a managed lifecycle.",
    ),
    "NIST-PR.AA-05": Control(
        id="PR.AA-05",
        framework=NIST,
        title="Access permissions enforce least privilege and separation of duties",
        description=(
            "Each identity holds only the access its function requires, and no single identity "
            "can complete a sensitive operation unchecked."
        ),
    ),
    "NIST-PR.AA-03": Control(
        id="PR.AA-03",
        framework=NIST,
        title="Users and services are authenticated",
        description="Authentication strength is proportionate to the risk of the access granted.",
    ),
    "NIST-ID.AM-05": Control(
        id="ID.AM-05",
        framework=NIST,
        title="Resources are prioritised by classification and business value",
        description="Protection effort follows the value of what is being protected.",
    ),
    "NIST-ID.RA-01": Control(
        id="ID.RA-01",
        framework=NIST,
        title="Asset vulnerabilities are identified and recorded",
        description="Weaknesses are catalogued so they can be prioritised and tracked to closure.",
    ),
    "NIST-ID.RA-05": Control(
        id="ID.RA-05",
        framework=NIST,
        title="Threats and vulnerabilities are used to prioritise risk response",
        description=(
            "Remediation order reflects likelihood and impact, not the order findings were "
            "discovered."
        ),
    ),
    "NIST-DE.CM-09": Control(
        id="DE.CM-09",
        framework=NIST,
        title="Computing hardware, software, and services are monitored",
        description="Configuration drift is detected rather than discovered during an incident.",
    ),
    "NIST-PR.IR-01": Control(
        id="PR.IR-01",
        framework=NIST,
        title="Networks and environments are protected from unauthorised access",
        description="Trust boundaries are enforced, including between accounts.",
    ),
}


def get_control(control_id: str) -> Control | None:
    return CONTROLS.get(control_id)


def resolve(control_ids: list[str]) -> list[dict]:
    """Expand control ids into displayable references."""
    resolved = []
    for control_id in control_ids:
        control = CONTROLS.get(control_id)
        if control:
            resolved.append(
                {
                    "id": control_id,
                    "framework": control.framework,
                    "control": control.id,
                    "title": control.title,
                    "reference": control.reference,
                }
            )
    return resolved


def frameworks() -> list[str]:
    return sorted({control.framework for control in CONTROLS.values()})
