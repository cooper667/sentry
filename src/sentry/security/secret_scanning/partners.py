from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sentry.security.secret_scanning.findings import ParsedFinding


@dataclass(frozen=True)
class PartnerConfig:
    """
    A secret-scanning partner that reports exposed Sentry tokens to
    `secret-scanning/<slug>/`. Each delivery is a JSON array of findings, signed
    with ECDSA P-256 over the raw body.
    """

    slug: str
    # Names the signature headers, `<prefix>-Public-Key-Identifier` and
    # `<prefix>-Public-Key-Signature`.
    header_prefix: str
    # Serves the partner's public keys as {"public_keys": [{"key_identifier", "key"}]}.
    keys_url: str
    # Without it, findings are only recorded.
    revoke: bool
    # Whether findings that weren't revoked show up in the daily deadline report.
    track_deadline: bool
    # Bool option that turns the endpoint on for this partner.
    enabled_option: str
    max_findings: int = 100
    # Builds a JSON body for the 202 response, for partners that expect one.
    response_body: Callable[[Sequence[ParsedFinding]], object] | None = None


PARTNERS: dict[str, PartnerConfig] = {
    config.slug: config
    for config in (
        PartnerConfig(
            slug="truffle",
            header_prefix="Truffle",
            keys_url="https://labs.trufflehog.com/partner-revocation/public_key",
            revoke=True,
            track_deadline=True,
            enabled_option="secret-scanning.partners.truffle.enabled",
        ),
    )
}
