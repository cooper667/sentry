from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from django.core import mail

from sentry.security.models.exposedtokenpartnerfinding import (
    ExposedTokenPartnerFinding,
    PartnerFindingOutcome,
    PartnerFindingStatus,
)
from sentry.security.models.exposedtokenrevocation import (
    ExposedTokenNotificationStatus,
    ExposedTokenRevocation,
)
from sentry.security.secret_scanning import findings
from sentry.security.secret_scanning.partners import PARTNERS, PartnerConfig
from sentry.security.secret_scanning.tasks import requeue_stale_partner_findings
from sentry.testutils.cases import TestCase
from sentry.testutils.helpers.datetime import freeze_time
from sentry.testutils.helpers.options import override_options
from sentry.testutils.outbox import outbox_runner
from sentry.testutils.silo import control_silo_test
from sentry.utils.security.orgauthtoken_token import generate_token, hash_token

NOW = datetime(2024, 3, 1, 12, 0, tzinfo=UTC)


@control_silo_test
class PartnerFindingsTest(TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(freeze_time(NOW))
        self.owner = self.create_user(email="owner@example.com")
        self.organization = self.create_organization(owner=self.owner)

    def create_finding(
        self,
        finding_id: str = "finding-1",
        *,
        token: str = "sntrys_abc",
        received_at: datetime = NOW,
        **fields: object,
    ) -> ExposedTokenPartnerFinding:
        token_type = "unrecognized" if not token.startswith("sntry") else token[:7]
        return ExposedTokenPartnerFinding.objects.create(
            partner="truffle",
            finding_id=finding_id,
            token_type=token_type,
            hashes=[hash_token(token)],
            url="https://example.com/repo",
            source="github",
            received_at=received_at,
            **fields,
        )

    def create_org_token(self) -> str:
        plaintext = generate_token(self.organization.slug, "https://us.sentry.io")
        with outbox_runner():
            self.create_org_auth_token(
                organization_id=self.organization.id,
                name="ci",
                token_hashed=hash_token(plaintext),
                token_last_characters=plaintext[-4:],
                scope_list=["org:ci"],
            )
        return plaintext

    def test_revocation_is_recorded_under_a_daily_partner_reference(self) -> None:
        finding = self.create_finding(token=self.create_org_token())

        with self.tasks(), outbox_runner():
            findings.process_findings([finding.id])

        record = ExposedTokenRevocation.objects.get()
        assert record.reference == "partner:truffle:2024-03-01"
        assert record.source == "github https://example.com/repo"
        assert record.notification_status == ExposedTokenNotificationStatus.SENT

    def test_failed_finding_goes_back_to_pending(self) -> None:
        finding = self.create_finding()

        with patch(
            "sentry.security.secret_scanning.findings.revoke_exposed_tokens",
            side_effect=RuntimeError("boom"),
        ):
            findings.process_findings([finding.id])

        finding.refresh_from_db()
        assert finding.status == PartnerFindingStatus.PENDING
        assert finding.outcome is None

    def test_processed_finding_is_not_processed_again(self) -> None:
        finding = self.create_finding(status=PartnerFindingStatus.PROCESSED)

        with patch("sentry.security.secret_scanning.findings.revoke_exposed_tokens") as revoke:
            findings.process_findings([finding.id])

        revoke.assert_not_called()

    def test_report_only_partner_records_without_revoking(self) -> None:
        plaintext = self.create_org_token()
        finding = self.create_finding(token=plaintext)
        report_only = PartnerConfig(
            slug="truffle",
            header_prefix="Truffle",
            keys_url="https://partner.example.com/keys",
            revoke=False,
            track_deadline=False,
            enabled_option="secret-scanning.partners.truffle.enabled",
        )

        with patch.dict(PARTNERS, {"truffle": report_only}):
            findings.process_findings([finding.id])

        finding.refresh_from_db()
        assert finding.outcome == PartnerFindingOutcome.NOT_REVOKED
        assert finding.resolved_at == NOW
        assert not ExposedTokenRevocation.objects.exists()

    def test_sweeper_requeues_stale_findings_and_pending_notices(self) -> None:
        fresh = self.create_finding("fresh", received_at=NOW - timedelta(minutes=5))
        stale = self.create_finding("stale", received_at=NOW - timedelta(minutes=30))
        stuck = self.create_finding(
            "stuck",
            received_at=NOW - timedelta(hours=3),
            status=PartnerFindingStatus.PROCESSING,
            processed_at=NOW - timedelta(hours=2),
        )
        running = self.create_finding(
            "running",
            received_at=NOW - timedelta(hours=3),
            status=PartnerFindingStatus.PROCESSING,
            processed_at=NOW - timedelta(minutes=5),
        )

        with (
            patch("sentry.security.secret_scanning.tasks.process_partner_findings") as queue,
            patch("sentry.security.secret_scanning.findings.send_exposed_token_notices"),
        ):
            requeue_stale_partner_findings()

        queue.delay.assert_called_once_with(finding_ids=[stale.id, stuck.id])
        fresh.refresh_from_db()
        running.refresh_from_db()
        assert fresh.status == PartnerFindingStatus.PENDING
        assert running.status == PartnerFindingStatus.PROCESSING

    def test_pending_partner_notices_are_resent(self) -> None:
        finding = self.create_finding(token=self.create_org_token())
        with (
            patch(
                "sentry.security.secret_scanning.findings.send_exposed_token_notices",
                side_effect=RuntimeError("mail down"),
            ),
            outbox_runner(),
            pytest.raises(RuntimeError),
        ):
            findings.process_findings([finding.id])
        assert not mail.outbox

        with self.tasks():
            findings.send_pending_notices()

        assert [m.to for m in mail.outbox] == [["owner@example.com"]]
        assert "found in a public location" in str(mail.outbox[0].body)

    def test_deadline_report_counts_unresolved_findings_past_the_report_age(self) -> None:
        old = NOW - timedelta(days=8)
        self.create_finding("pending", received_at=old)
        self.create_finding(
            "not-found",
            received_at=old,
            status=PartnerFindingStatus.PROCESSED,
            outcome=PartnerFindingOutcome.NOT_FOUND,
        )
        self.create_finding(
            "unsupported",
            received_at=old,
            status=PartnerFindingStatus.PROCESSED,
            outcome=PartnerFindingOutcome.SKIPPED_UNSUPPORTED,
        )
        self.create_finding(
            "revoked",
            received_at=old,
            status=PartnerFindingStatus.PROCESSED,
            outcome=PartnerFindingOutcome.REVOKED,
            resolved_at=old,
        )
        self.create_finding(
            "told-partner",
            received_at=old,
            status=PartnerFindingStatus.PROCESSED,
            outcome=PartnerFindingOutcome.SKIPPED_UNSUPPORTED,
            resolved_at=NOW,
        )
        self.create_finding("recent", received_at=NOW - timedelta(days=6))

        with (
            override_options({"secret-scanning.partners.deadline-report-days": 7}),
            patch("sentry.security.secret_scanning.findings.metrics") as metrics,
        ):
            report = findings.report_overdue_findings(NOW)

        assert report == {
            "truffle": {"pending": 1, "not_found": 1, "skipped_unsupported": 1},
        }
        metrics.gauge.assert_called_once_with(
            "secret_scanning.partner.overdue_findings", 3, tags={"partner": "truffle"}
        )

    def test_cleanup_deletes_only_long_resolved_findings(self) -> None:
        self.create_finding("old", resolved_at=NOW - timedelta(days=91))
        self.create_finding("recent", resolved_at=NOW - timedelta(days=89))
        self.create_finding("unresolved", received_at=NOW - timedelta(days=200))

        assert findings.delete_old_findings(NOW) == 1

        assert sorted(ExposedTokenPartnerFinding.objects.values_list("finding_id", flat=True)) == [
            "recent",
            "unresolved",
        ]
