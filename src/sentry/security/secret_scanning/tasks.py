from django.utils import timezone

from sentry.security.secret_scanning import findings
from sentry.silo.base import SiloMode
from sentry.tasks.base import instrumented_task
from sentry.taskworker.namespaces import auth_control_tasks

REQUEUE_BATCH_SIZE = 10


@instrumented_task(
    name="sentry.security.secret_scanning.tasks.process_partner_findings",
    namespace=auth_control_tasks,
    processing_deadline_duration=300,
    silo_mode=SiloMode.CONTROL,
)
def process_partner_findings(finding_ids: list[int], **kwargs: object) -> None:
    findings.process_findings(finding_ids)


@instrumented_task(
    name="sentry.security.secret_scanning.tasks.requeue_stale_partner_findings",
    namespace=auth_control_tasks,
    processing_deadline_duration=60,
    silo_mode=SiloMode.CONTROL,
)
def requeue_stale_partner_findings(**kwargs: object) -> None:
    ids = findings.stale_finding_ids(timezone.now())
    for start in range(0, len(ids), REQUEUE_BATCH_SIZE):
        process_partner_findings.delay(finding_ids=ids[start : start + REQUEUE_BATCH_SIZE])
    findings.send_pending_notices()


@instrumented_task(
    name="sentry.security.secret_scanning.tasks.report_overdue_partner_findings",
    namespace=auth_control_tasks,
    processing_deadline_duration=60,
    silo_mode=SiloMode.CONTROL,
)
def report_overdue_partner_findings(**kwargs: object) -> None:
    findings.report_overdue_findings(timezone.now())


@instrumented_task(
    name="sentry.security.secret_scanning.tasks.cleanup_partner_findings",
    namespace=auth_control_tasks,
    processing_deadline_duration=60,
    silo_mode=SiloMode.CONTROL,
)
def cleanup_partner_findings(**kwargs: object) -> None:
    findings.delete_old_findings(timezone.now())
