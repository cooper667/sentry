import hashlib
import logging
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

import orjson
from django.db.models import Count, F, Q
from django.utils import timezone

from sentry import options
from sentry.security.exposed_token_notices import (
    PARTNER_REFERENCE_PREFIX,
    send_exposed_token_notices,
    unnotified_references,
)
from sentry.security.exposed_tokens import ExposedToken, revoke_exposed_tokens
from sentry.security.models.exposedtokenpartnerfinding import (
    FINDING_ID_MAX_LENGTH,
    SOURCE_MAX_LENGTH,
    URL_MAX_LENGTH,
    ExposedTokenPartnerFinding,
    PartnerFindingOutcome,
    PartnerFindingStatus,
)
from sentry.security.models.exposedtokenrevocation import ExposedTokenRevocation
from sentry.security.secret_scanning.partners import PARTNERS
from sentry.types.token import AuthTokenType
from sentry.utils import metrics
from sentry.utils.security.orgauthtoken_token import hash_token

logger = logging.getLogger(__name__)

UNRECOGNIZED_TOKEN_TYPE = "unrecognized"

_LEGACY_USER_TOKEN = re.compile(r"[0-9a-f]{64}")

# Nothing more is owed for these. An unrecognized token isn't a Sentry token.
_RESOLVED_OUTCOMES = (
    PartnerFindingOutcome.REVOKED,
    PartnerFindingOutcome.ALREADY_INACTIVE,
    PartnerFindingOutcome.UNRECOGNIZED,
)

MAX_FINDINGS = 100
# Findings per processing task. Each one is revoked in its own transaction.
TASK_BATCH_SIZE = 10

STALE_PENDING = timedelta(minutes=10)
STALE_PROCESSING = timedelta(hours=1)
# A finding that fails this many times is recorded as failed instead of retried.
MAX_ATTEMPTS = 10
SWEEP_LIMIT = 1000
RETENTION = timedelta(days=90)
# Unresolved findings are kept longer, but not forever.
UNRESOLVED_RETENTION = timedelta(days=365)
# Not-found findings are rechecked daily for this long, since a legacy personal
# token only becomes matchable once its hash is backfilled.
NOT_FOUND_RECHECK = timedelta(days=30)
# Pending partner notices are sent by the sweeper for this long. A notice that
# fails to queue partway through goes back to pending, so a short window bounds
# repeats to owners queued before the failure. Later, resend it by hand.
NOTICE_SEND_WINDOW = timedelta(hours=1)
# Notices with no recipients are retried for this long, in case an owner is added.
NO_RECIPIENTS_RETRY = timedelta(days=7)
CLEANUP_BATCH_SIZE = 1000
CLEANUP_MAX_BATCHES = 50
REPORT_FINDING_IDS = 100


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


def parse_findings(payload: bytes) -> list[ParsedFinding]:
    """
    Parse a partner delivery, a JSON array of {id, token, url, source}, into
    findings that hold only the token's type and hashes. Raises InvalidPayload
    when the body isn't an array. Malformed findings are skipped, so they don't
    hold up the rest of the delivery.
    """
    try:
        items = orjson.loads(payload)
    except orjson.JSONDecodeError as e:
        raise InvalidPayload("Body is not JSON") from e
    if not isinstance(items, list):
        raise InvalidPayload("Body is not a JSON array")
    if len(items) > MAX_FINDINGS:
        raise TooManyFindings(f"At most {MAX_FINDINGS} findings per request")
    findings = []
    for item in items:
        try:
            findings.append(_parse_finding(item))
        except InvalidPayload:
            metrics.incr("secret_scanning.partner.invalid_findings")
    return findings


def _parse_finding(item: object) -> ParsedFinding:
    if not isinstance(item, dict):
        raise InvalidPayload("Finding is not an object")
    token = item.get("token")
    if not isinstance(token, str) or not token.strip():
        raise InvalidPayload("Finding has no token")
    token_type, hashes = _classify(token)
    # Anything else that's off is fixed up rather than dropping a live token.
    url, source = item.get("url"), item.get("source")
    return ParsedFinding(
        finding_id=_finding_id(item.get("id"), hashes),
        token_type=token_type,
        hashes=hashes,
        url=url[:URL_MAX_LENGTH] if isinstance(url, str) else "",
        source=source[:SOURCE_MAX_LENGTH] if isinstance(source, str) else "",
    )


def _finding_id(finding_id: object, hashes: frozenset[str]) -> str:
    """
    The partner's id, or a stable stand-in when it's missing or too long, so
    retries still dedupe.
    """
    if isinstance(finding_id, str) and 0 < len(finding_id) <= FINDING_ID_MAX_LENGTH:
        return finding_id
    if isinstance(finding_id, str) and finding_id:
        return "sha256:" + hashlib.sha256(finding_id.encode()).hexdigest()
    return "token:" + min(hashes)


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
    Revoke the token of each pending finding and record the outcome. A finding
    that fails goes back to pending for the sweeper to retry. Notices are left
    to the sweeper, so an organization with many exposed tokens gets one email
    rather than one per token.
    """
    for finding_id in finding_ids:
        finding = _claim(finding_id)
        if finding is None:
            continue
        try:
            outcome = _process(finding)
        except Exception:
            logger.exception(
                "secret_scanning.partner.finding-failure", extra={"finding": finding.id}
            )
            if finding.attempts < MAX_ATTEMPTS:
                ExposedTokenPartnerFinding.objects.filter(
                    id=finding.id, status=PartnerFindingStatus.PROCESSING
                ).update(status=PartnerFindingStatus.PENDING)
                continue
            outcome = PartnerFindingOutcome.FAILED
        _finish(finding, outcome)
        metrics.incr(
            "secret_scanning.partner.findings",
            tags={"partner": finding.partner, "outcome": outcome},
        )


def _claim(finding_id: int) -> ExposedTokenPartnerFinding | None:
    # Claim first, so a finding delivered twice is revoked once: a second run
    # would find a deleted personal token gone and record it as not found.
    claimed = ExposedTokenPartnerFinding.objects.filter(
        id=finding_id, status=PartnerFindingStatus.PENDING
    ).update(
        status=PartnerFindingStatus.PROCESSING,
        processed_at=timezone.now(),
        attempts=F("attempts") + 1,
    )
    if not claimed:
        return None
    return ExposedTokenPartnerFinding.objects.get(id=finding_id)


def _process(finding: ExposedTokenPartnerFinding) -> PartnerFindingOutcome:
    if finding.token_type == UNRECOGNIZED_TOKEN_TYPE:
        return PartnerFindingOutcome.UNRECOGNIZED

    reference = f"{PARTNER_REFERENCE_PREFIX}{finding.partner}:{timezone.now().date().isoformat()}"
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
    return outcome


def _finish(finding: ExposedTokenPartnerFinding, outcome: PartnerFindingOutcome) -> None:
    now = timezone.now()
    ExposedTokenPartnerFinding.objects.filter(
        id=finding.id, status=PartnerFindingStatus.PROCESSING
    ).update(
        status=PartnerFindingStatus.PROCESSED,
        outcome=outcome,
        processed_at=now,
        resolved_at=now if outcome in _RESOLVED_OUTCOMES else None,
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


def send_pending_notices(now: datetime) -> None:
    """
    Send recent partner notices that are still pending, one per organization or
    user for each day's reference.
    """
    references = unnotified_references(
        PARTNER_REFERENCE_PREFIX,
        pending_since=now - NOTICE_SEND_WINDOW,
        no_recipients_since=now - NO_RECIPIENTS_RETRY,
    )
    for reference in references:
        send_exposed_token_notices(reference, dry_run=False)


def recheck_not_found_findings(now: datetime) -> list[int]:
    """
    Put recent unresolved not-found findings back to pending and return their
    ids, so tokens whose hash was backfilled since get revoked.
    """
    ids = list(
        ExposedTokenPartnerFinding.objects.filter(
            status=PartnerFindingStatus.PROCESSED,
            outcome=PartnerFindingOutcome.NOT_FOUND,
            resolved_at__isnull=True,
            received_at__gte=now - NOT_FOUND_RECHECK,
        )
        .order_by("id")
        .values_list("id", flat=True)[:SWEEP_LIMIT]
    )
    ExposedTokenPartnerFinding.objects.filter(
        id__in=ids, status=PartnerFindingStatus.PROCESSED
    ).update(status=PartnerFindingStatus.PENDING)
    return ids


def resolve_findings(partner: str, finding_ids: Iterable[str], now: datetime) -> int:
    """
    Mark processed findings as resolved, once the partner has been told that
    their tokens can't be revoked. Returns how many were resolved.
    """
    return ExposedTokenPartnerFinding.objects.filter(
        partner=partner,
        finding_id__in=list(finding_ids),
        status=PartnerFindingStatus.PROCESSED,
        resolved_at__isnull=True,
    ).update(resolved_at=now)


def report_overdue_findings(now: datetime) -> dict[str, Counter[str]]:
    """
    Count, by outcome, each partner's findings that are older than the report
    age and still unresolved, and log some of their finding ids.
    """
    cutoff = now - timedelta(days=options.get("secret-scanning.partners.deadline-report-days"))
    report: dict[str, Counter[str]] = {}
    for slug in sorted(PARTNERS):
        overdue = ExposedTokenPartnerFinding.objects.filter(
            partner=slug, received_at__lt=cutoff, resolved_at__isnull=True
        )
        counts = Counter(
            {
                outcome or PartnerFindingStatus.PENDING: count
                for outcome, count in overdue.values_list("outcome")
                .annotate(count=Count("id"))
                .order_by()
            }
        )
        report[slug] = counts
        total = sum(counts.values())
        metrics.gauge("secret_scanning.partner.overdue_findings", total, tags={"partner": slug})
        if total:
            logger.warning(
                "secret_scanning.partner.overdue-findings",
                extra={
                    "partner": slug,
                    "count": total,
                    "outcomes": dict(sorted(counts.items())),
                    "finding_ids": list(
                        overdue.order_by("received_at").values_list("finding_id", flat=True)[
                            :REPORT_FINDING_IDS
                        ]
                    ),
                },
            )
    return report


def delete_old_findings(now: datetime) -> int:
    """
    Delete findings resolved long ago, and unresolved ones received even longer
    ago, in batches.
    """
    old = Q(resolved_at__lt=now - RETENTION) | Q(received_at__lt=now - UNRESOLVED_RETENTION)
    total = 0
    for _ in range(CLEANUP_MAX_BATCHES):
        ids = list(
            ExposedTokenPartnerFinding.objects.filter(old)
            .order_by("id")
            .values_list("id", flat=True)[:CLEANUP_BATCH_SIZE]
        )
        if not ids:
            break
        deleted, _ = ExposedTokenPartnerFinding.objects.filter(id__in=ids).delete()
        total += deleted
    return total
