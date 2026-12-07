import logging
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

import orjson
from django.utils import timezone

from sentry import options
from sentry.security.exposed_token_notices import send_exposed_token_notices
from sentry.security.exposed_tokens import ExposedToken, revoke_exposed_tokens
from sentry.security.models.exposedtokenpartnerfinding import (
    FINDING_ID_MAX_LENGTH,
    SOURCE_MAX_LENGTH,
    URL_MAX_LENGTH,
    ExposedTokenPartnerFinding,
    PartnerFindingOutcome,
    PartnerFindingStatus,
)
from sentry.security.models.exposedtokenrevocation import (
    ExposedTokenNotificationStatus,
    ExposedTokenRevocation,
)
from sentry.security.secret_scanning.partners import PARTNERS
from sentry.types.token import AuthTokenType
from sentry.utils import metrics
from sentry.utils.security.orgauthtoken_token import hash_token

logger = logging.getLogger(__name__)

UNRECOGNIZED_TOKEN_TYPE = "unrecognized"
REFERENCE_PREFIX = "partner:"

_LEGACY_USER_TOKEN = re.compile(r"[0-9a-f]{64}")

_RESOLVED_OUTCOMES = (PartnerFindingOutcome.REVOKED, PartnerFindingOutcome.ALREADY_INACTIVE)

STALE_PENDING = timedelta(minutes=10)
STALE_PROCESSING = timedelta(hours=1)
SWEEP_LIMIT = 1000
RETENTION = timedelta(days=90)
CLEANUP_BATCH_SIZE = 1000


class InvalidPayload(Exception):
    pass


class TooManyFindings(InvalidPayload):
    pass


@dataclass(frozen=True)
class ParsedFinding:
    finding_id: str
    token_type: str
    hashes: frozenset[str]
    url: str
    source: str


def parse_findings(payload: bytes, *, max_findings: int) -> list[ParsedFinding]:
    """
    Parse a partner delivery, a JSON array of {id, token, url, source}, into
    findings that hold only the token's type and hashes. Raises InvalidPayload.
    """
    try:
        items = orjson.loads(payload)
    except orjson.JSONDecodeError as e:
        raise InvalidPayload("Body is not JSON") from e
    if not isinstance(items, list):
        raise InvalidPayload("Body is not a JSON array")
    if len(items) > max_findings:
        raise TooManyFindings(f"At most {max_findings} findings per request")
    return [_parse_finding(item) for item in items]


def _parse_finding(item: object) -> ParsedFinding:
    if not isinstance(item, dict):
        raise InvalidPayload("Finding is not an object")
    finding_id, token = item.get("id"), item.get("token")
    url, source = item.get("url") or "", item.get("source") or ""
    if not isinstance(finding_id, str) or not finding_id:
        raise InvalidPayload("Finding has no id")
    if len(finding_id) > FINDING_ID_MAX_LENGTH:
        raise InvalidPayload("Finding id is too long")
    if not isinstance(token, str) or not token.strip():
        raise InvalidPayload("Finding has no token")
    if not isinstance(url, str) or not isinstance(source, str):
        raise InvalidPayload("Finding url and source must be strings")
    token_type, hashes = _classify(token)
    return ParsedFinding(
        finding_id=finding_id,
        token_type=token_type,
        hashes=hashes,
        url=url[:URL_MAX_LENGTH],
        source=source[:SOURCE_MAX_LENGTH],
    )


def _classify(token: str) -> tuple[str, frozenset[str]]:
    token = token.strip()
    if token.startswith(tuple(AuthTokenType)) or _LEGACY_USER_TOKEN.fullmatch(token):
        exposed = ExposedToken.from_plaintext(token)
        return exposed.token_type, exposed.hashes
    # Recorded rather than rejected, so the partner doesn't retry it forever.
    return UNRECOGNIZED_TOKEN_TYPE, frozenset({hash_token(token)})


def save_findings(partner: str, findings: Sequence[ParsedFinding]) -> list[int]:
    """
    Save new findings as pending and return the ids of the partner's findings
    that are still pending. A finding the partner delivered before is not saved
    again.
    """
    if not findings:
        return []
    ExposedTokenPartnerFinding.objects.bulk_create(
        [
            ExposedTokenPartnerFinding(
                partner=partner,
                finding_id=finding.finding_id,
                token_type=finding.token_type,
                hashes=sorted(finding.hashes),
                url=finding.url,
                source=finding.source,
            )
            for finding in findings
        ],
        ignore_conflicts=True,
    )
    return list(
        ExposedTokenPartnerFinding.objects.filter(
            partner=partner,
            finding_id__in=[finding.finding_id for finding in findings],
            status=PartnerFindingStatus.PENDING,
        )
        .order_by("id")
        .values_list("id", flat=True)
    )


def process_findings(finding_ids: Sequence[int]) -> None:
    """
    Revoke the token of each pending finding, record the outcome, then notify
    the owners of what was revoked. A finding that fails goes back to pending
    for the sweeper to retry.
    """
    references: set[str] = set()
    for finding_id in finding_ids:
        finding = _claim(finding_id)
        if finding is None:
            continue
        try:
            outcome, reference = _process(finding)
        except Exception:
            ExposedTokenPartnerFinding.objects.filter(
                id=finding.id, status=PartnerFindingStatus.PROCESSING
            ).update(status=PartnerFindingStatus.PENDING)
            logger.exception(
                "secret_scanning.partner.finding-failure", extra={"finding": finding.id}
            )
            continue
        _finish(finding, outcome)
        if reference is not None:
            references.add(reference)
        metrics.incr(
            "secret_scanning.partner.findings",
            tags={"partner": finding.partner, "outcome": outcome},
        )
    for reference in sorted(references):
        send_exposed_token_notices(reference, dry_run=False, found_by_partner=True)


def _claim(finding_id: int) -> ExposedTokenPartnerFinding | None:
    # Claim first, so a finding delivered twice is revoked once: a second run
    # would find a deleted personal token gone and record it as not found.
    claimed = ExposedTokenPartnerFinding.objects.filter(
        id=finding_id, status=PartnerFindingStatus.PENDING
    ).update(status=PartnerFindingStatus.PROCESSING, processed_at=timezone.now())
    if not claimed:
        return None
    return ExposedTokenPartnerFinding.objects.get(id=finding_id)


def _process(finding: ExposedTokenPartnerFinding) -> tuple[PartnerFindingOutcome, str | None]:
    if finding.token_type == UNRECOGNIZED_TOKEN_TYPE:
        return PartnerFindingOutcome.UNRECOGNIZED, None
    config = PARTNERS.get(finding.partner)
    if config is None or not config.revoke:
        return PartnerFindingOutcome.NOT_REVOKED, None

    reference = f"{REFERENCE_PREFIX}{finding.partner}:{timezone.now().date().isoformat()}"
    (result,) = revoke_exposed_tokens(
        [ExposedToken.from_hashes(finding.token_type, finding.hashes)],
        reference=reference,
        source=f"{finding.source} {finding.url}".strip(),
        dry_run=False,
    )
    outcome = PartnerFindingOutcome(result.outcome)
    if (
        outcome == PartnerFindingOutcome.NOT_FOUND
        and ExposedTokenRevocation.objects.filter(token_hash__in=finding.hashes).exists()
    ):
        # Revoking a personal token deletes it, so a later report of the same
        # token finds nothing.
        outcome = PartnerFindingOutcome.ALREADY_INACTIVE
    return outcome, reference


def _finish(finding: ExposedTokenPartnerFinding, outcome: PartnerFindingOutcome) -> None:
    now = timezone.now()
    config = PARTNERS.get(finding.partner)
    owes_follow_up = config is not None and config.track_deadline
    resolved = outcome in _RESOLVED_OUTCOMES or not owes_follow_up
    ExposedTokenPartnerFinding.objects.filter(
        id=finding.id, status=PartnerFindingStatus.PROCESSING
    ).update(
        status=PartnerFindingStatus.PROCESSED,
        outcome=outcome,
        processed_at=now,
        resolved_at=now if resolved else None,
    )


def stale_finding_ids(now: datetime) -> list[int]:
    """
    Put findings whose processing died back to pending, and return the ids of
    findings that have been pending too long, oldest first.
    """
    ExposedTokenPartnerFinding.objects.filter(
        status=PartnerFindingStatus.PROCESSING, processed_at__lt=now - STALE_PROCESSING
    ).update(status=PartnerFindingStatus.PENDING)
    return list(
        ExposedTokenPartnerFinding.objects.filter(
            status=PartnerFindingStatus.PENDING, received_at__lt=now - STALE_PENDING
        )
        .order_by("id")
        .values_list("id", flat=True)[:SWEEP_LIMIT]
    )


def send_pending_notices() -> None:
    """
    Send the partner notices that a failed run left pending.
    """
    references = (
        ExposedTokenRevocation.objects.filter(
            reference__startswith=REFERENCE_PREFIX,
            notification_status=ExposedTokenNotificationStatus.PENDING,
        )
        .order_by("reference")
        .values_list("reference", flat=True)
        .distinct()
    )
    for reference in references:
        send_exposed_token_notices(reference, dry_run=False, found_by_partner=True)


def report_overdue_findings(now: datetime) -> dict[str, Counter[str]]:
    """
    Count, by outcome, each deadline-tracking partner's findings that are older
    than the report age and still unresolved, and log their finding ids.
    """
    cutoff = now - timedelta(days=options.get("secret-scanning.partners.deadline-report-days"))
    report: dict[str, Counter[str]] = {}
    for slug, config in sorted(PARTNERS.items()):
        if not config.track_deadline:
            continue
        overdue = list(
            ExposedTokenPartnerFinding.objects.filter(
                partner=slug, received_at__lt=cutoff, resolved_at__isnull=True
            )
            .order_by("received_at")
            .values_list("finding_id", "outcome")
        )
        counts = Counter(outcome or PartnerFindingStatus.PENDING for _, outcome in overdue)
        report[slug] = counts
        metrics.gauge(
            "secret_scanning.partner.overdue_findings", len(overdue), tags={"partner": slug}
        )
        if overdue:
            logger.warning(
                "secret_scanning.partner.overdue-findings",
                extra={
                    "partner": slug,
                    "count": len(overdue),
                    "outcomes": dict(sorted(counts.items())),
                    "finding_ids": [finding_id for finding_id, _ in overdue[:100]],
                },
            )
    return report


def delete_old_findings(now: datetime) -> int:
    ids = list(
        ExposedTokenPartnerFinding.objects.filter(resolved_at__lt=now - RETENTION)
        .order_by("id")
        .values_list("id", flat=True)[:CLEANUP_BATCH_SIZE]
    )
    deleted, _ = ExposedTokenPartnerFinding.objects.filter(id__in=ids).delete()
    return deleted
