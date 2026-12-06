"""One error taxonomy, two envelopes: OpenAI's on `/v1/*`, so SDKs raise a useful
error, and Sentrara's on `/api/*`. Internal detail never reaches a client."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta, timezone
from enum import StrEnum
from typing import Any

_IST = timezone(timedelta(hours=5, minutes=30), "IST")


class ErrorCode(StrEnum):
    INVALID_REQUEST = "INVALID_REQUEST"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    TOTP_REQUIRED = "TOTP_REQUIRED"
    TOTP_ENROLMENT_REQUIRED = "TOTP_ENROLMENT_REQUIRED"
    CSRF_FAILED = "CSRF_FAILED"
    STEP_UP_REQUIRED = "STEP_UP_REQUIRED"
    INVALID_API_KEY = "INVALID_API_KEY"
    IP_NOT_ALLOWED = "IP_NOT_ALLOWED"
    INSUFFICIENT_SCOPE = "INSUFFICIENT_SCOPE"
    NOT_FOUND = "NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    CONFLICT = "CONFLICT"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    RATE_LIMITED = "RATE_LIMITED"

    POLICY_BLOCKED = "POLICY_BLOCKED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    ALLOWANCE_EXHAUSTED = "ALLOWANCE_EXHAUSTED"
    CUSTOMER_SUSPENDED = "CUSTOMER_SUSPENDED"
    MODEL_NOT_ALLOWED = "MODEL_NOT_ALLOWED"
    CUSTOMER_REQUIRED = "CUSTOMER_REQUIRED"
    IDEMPOTENCY_KEY_REUSED = "IDEMPOTENCY_KEY_REUSED"
    IDEMPOTENCY_KEY_IN_PROGRESS = "IDEMPOTENCY_KEY_IN_PROGRESS"
    RECORDING_UNAVAILABLE = "RECORDING_UNAVAILABLE"
    DATABASE_UNAVAILABLE = "DATABASE_UNAVAILABLE"
    BUSY = "BUSY"

    NO_PROVIDER_CONFIGURED = "NO_PROVIDER_CONFIGURED"
    PROVIDER_KEY_REFUSED = "PROVIDER_KEY_REFUSED"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"
    UPSTREAM_TIMEOUT = "UPSTREAM_TIMEOUT"
    UPSTREAM_UNAVAILABLE = "UPSTREAM_UNAVAILABLE"

    INTERNAL_ERROR = "INTERNAL_ERROR"
    MISCONFIGURED = "MISCONFIGURED"


# OpenAI's `type` field, per code. Their SDKs branch on it.
_OPENAI_TYPE: dict[ErrorCode, str] = {
    ErrorCode.INVALID_API_KEY: "invalid_request_error",
    ErrorCode.IP_NOT_ALLOWED: "invalid_request_error",
    ErrorCode.INSUFFICIENT_SCOPE: "invalid_request_error",
    ErrorCode.POLICY_BLOCKED: "invalid_request_error",
    ErrorCode.BUDGET_EXHAUSTED: "invalid_request_error",
    ErrorCode.ALLOWANCE_EXHAUSTED: "rate_limit_error",
    ErrorCode.CUSTOMER_SUSPENDED: "invalid_request_error",
    ErrorCode.MODEL_NOT_ALLOWED: "invalid_request_error",
    ErrorCode.CUSTOMER_REQUIRED: "invalid_request_error",
    ErrorCode.IDEMPOTENCY_KEY_REUSED: "invalid_request_error",
    ErrorCode.IDEMPOTENCY_KEY_IN_PROGRESS: "invalid_request_error",
    ErrorCode.RECORDING_UNAVAILABLE: "api_error",
    ErrorCode.DATABASE_UNAVAILABLE: "api_error",
    ErrorCode.RATE_LIMITED: "rate_limit_error",
    ErrorCode.UPSTREAM_ERROR: "api_error",
    ErrorCode.UPSTREAM_TIMEOUT: "api_error",
    ErrorCode.UPSTREAM_UNAVAILABLE: "api_error",
    ErrorCode.NO_PROVIDER_CONFIGURED: "api_error",
    ErrorCode.PROVIDER_KEY_REFUSED: "api_error",
    ErrorCode.INTERNAL_ERROR: "api_error",
}


class AppError(Exception):
    """Every deliberate failure. Anything else reaching the handler is a bug."""

    status_code: int = 500
    code: ErrorCode = ErrorCode.INTERNAL_ERROR

    def __init__(
        self,
        message: str,
        *,
        param: str | None = None,
        meta: dict[str, Any] | None = None,
        retry_after_s: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.param = param
        self.meta = meta or {}
        self.retry_after_s = retry_after_s
        # Additive fields on the OpenAI envelope, such as when a limit resets.
        self.extra = extra or {}
        # Set by the gateway on a refused call: its call id and outcome, so the
        # company's app can still point a dispute at it.
        self.response_headers: dict[str, str] = {}

    def openai_envelope(self, request_id: str) -> dict[str, Any]:
        return {
            "error": {
                "message": self.message,
                "type": _OPENAI_TYPE.get(self.code, "invalid_request_error"),
                "param": self.param,
                "code": str(self.code).lower(),
                # Additive field; every client we care about ignores it, and it
                # is the difference between a support ticket and a log lookup.
                "request_id": request_id,
                **self.extra,
            }
        }

    def envelope(self, request_id: str) -> dict[str, Any]:
        body: dict[str, Any] = {
            "error": {
                "code": str(self.code),
                "message": self.message,
                "request_id": request_id,
            }
        }
        if self.param:
            body["error"]["param"] = self.param
        if self.meta:
            body["error"]["meta"] = self.meta
        return body

    def headers(self) -> dict[str, str]:
        out = dict(self.response_headers)
        if self.retry_after_s:
            # Whole seconds, rounded up: "0" would tell an SDK to retry at once.
            out["Retry-After"] = str(max(1, math.ceil(self.retry_after_s)))
        return out


class BadRequest(AppError):
    status_code = 400
    code = ErrorCode.INVALID_REQUEST


class Unauthenticated(AppError):
    status_code = 401
    code = ErrorCode.UNAUTHENTICATED


class InvalidCredentials(Unauthenticated):
    """One message for an unknown user, a wrong password, a wrong code and a
    locked account, so the answer never confirms that a username exists."""

    code = ErrorCode.INVALID_CREDENTIALS

    def __init__(self) -> None:
        super().__init__(
            "Incorrect username, password or code. Repeated failures pause sign-in "
            "for this account for a while."
        )


class TotpRequired(Unauthenticated):
    """The password was right and this member has two-factor on: ask for the code."""

    code = ErrorCode.TOTP_REQUIRED

    def __init__(self) -> None:
        super().__init__("Enter the 6-digit code from your authenticator app.", param="code")


class InvalidApiKey(Unauthenticated):
    code = ErrorCode.INVALID_API_KEY


class Forbidden(AppError):
    status_code = 403
    code = ErrorCode.INSUFFICIENT_SCOPE


class EnrolmentRequired(Forbidden):
    """Owner, Admin and Privacy officer must set up two-factor before anything else."""

    code = ErrorCode.TOTP_ENROLMENT_REQUIRED

    def __init__(self) -> None:
        super().__init__("Set up two-factor authentication before continuing.")


class StepUpRequired(Forbidden):
    """A sensitive action needs a two-factor code entered within the last few minutes."""

    code = ErrorCode.STEP_UP_REQUIRED

    def __init__(self) -> None:
        super().__init__("Enter a code from your authenticator app to confirm this.", param="code")


class CsrfFailed(Forbidden):
    code = ErrorCode.CSRF_FAILED

    def __init__(self) -> None:
        super().__init__("Missing or invalid CSRF token. Reload the page and try again.")


class IpNotAllowed(Forbidden):
    code = ErrorCode.IP_NOT_ALLOWED

    def __init__(self) -> None:
        super().__init__("This API key cannot be used from this address.")


class NotFound(AppError):
    status_code = 404
    code = ErrorCode.NOT_FOUND


class Conflict(AppError):
    status_code = 409
    code = ErrorCode.CONFLICT


class Gone(AppError):
    """Existed once and was deleted on purpose, such as a fetched access report."""

    status_code = 410
    code = ErrorCode.NOT_FOUND


class PayloadTooLarge(AppError):
    status_code = 413
    code = ErrorCode.PAYLOAD_TOO_LARGE


class RateLimited(AppError):
    status_code = 429
    code = ErrorCode.RATE_LIMITED


class PolicyBlocked(AppError):
    """An enforcing policy refused the request (403: well formed, refused by the
    company's own rules). The message is the rule's customer message; no rule name leaves."""

    status_code = 403
    code = ErrorCode.POLICY_BLOCKED

    def __init__(self, customer_message: str | None) -> None:
        super().__init__(customer_message or "This request can't be answered.")


class SpendCapReached(AppError):
    """The application has spent its monthly budget. 402, not 429: SDKs retry a 429,
    and this cannot succeed until the month turns or the budget is raised."""

    status_code = 402
    code = ErrorCode.BUDGET_EXHAUSTED

    def __init__(self, spent: str, cap: str) -> None:
        super().__init__(
            f"This application has spent ${spent} of its ${cap} monthly cap. "
            f"An Admin can raise the budget in the application's settings.",
            meta={"month_to_date_usd": spent, "cap_usd": cap},
        )


class AllowanceExhausted(AppError):
    """The customer has used this month's tokens. Worded for the customer."""

    status_code = 429
    code = ErrorCode.ALLOWANCE_EXHAUSTED

    def __init__(self, resets_on: str, *, retry_after_s: float | None = None) -> None:
        super().__init__(
            f"You've used this month's allowance. It resets on {resets_on}.",
            extra={"resets_on": resets_on},
            retry_after_s=retry_after_s,
        )


class CustomerSuspended(AppError):
    """Says when it lifts, in the customer's words and in retry-after, as every
    limit does. India time, which is where the company's customers are."""

    status_code = 403
    code = ErrorCode.CUSTOMER_SUSPENDED

    def __init__(self, until: datetime) -> None:
        local = until.astimezone(_IST)
        hour = local.strftime("%I:%M %p").lstrip("0").lower()
        super().__init__(
            f"You can't use the assistant until {hour} IST on {local.day} "
            f"{local:%b %Y}. Please try again then.",
            extra={"suspended_until": until.isoformat()},
            retry_after_s=max(1.0, (until - datetime.now(UTC)).total_seconds()),
        )


class ModelNotAllowed(AppError):
    status_code = 400
    code = ErrorCode.MODEL_NOT_ALLOWED

    def __init__(self, model: str) -> None:
        super().__init__(
            f"The model {model!r} is not enabled for this application. "
            "GET /v1/models lists the ones that are.",
            param="model",
        )


class CustomerRequired(AppError):
    status_code = 400
    code = ErrorCode.CUSTOMER_REQUIRED

    def __init__(self) -> None:
        super().__init__(
            "This application needs the customer's id on every call: send it as OpenAI's "
            "`user` field or the X-Sentrara-User header.",
            param="user",
        )


class IdempotencyKeyReused(AppError):
    status_code = 409
    code = ErrorCode.IDEMPOTENCY_KEY_REUSED

    def __init__(self) -> None:
        super().__init__(
            "This Idempotency-Key was already used for a different request. "
            "Send a new key with a new request.",
        )


class IdempotencyInProgress(AppError):
    status_code = 409
    code = ErrorCode.IDEMPOTENCY_KEY_IN_PROGRESS

    def __init__(self) -> None:
        super().__init__(
            "A request with this Idempotency-Key is still being answered. "
            "Send it again in a moment to get its answer.",
            retry_after_s=2,
        )


class Busy(AppError):
    """Every detector thread is serving live calls; a tool waits its turn."""

    status_code = 503
    code = ErrorCode.BUSY

    def __init__(self) -> None:
        super().__init__("Busy, try again in a moment.", retry_after_s=2)


class DatabaseUnavailable(AppError):
    """Postgres cannot be reached: nothing is served that cannot be checked or recorded."""

    status_code = 503
    code = ErrorCode.DATABASE_UNAVAILABLE

    def __init__(self) -> None:
        super().__init__(
            "The service cannot reach its database right now. Try again shortly.",
            retry_after_s=5,
        )


class RecordingUnavailable(AppError):
    """No call reaches the provider that cannot be recorded."""

    status_code = 503
    code = ErrorCode.RECORDING_UNAVAILABLE

    def __init__(self) -> None:
        super().__init__(
            "The service cannot record calls right now, so none are being sent. Try again shortly.",
            retry_after_s=5,
        )


class UpstreamError(AppError):
    """The provider failed: 502, so the customer knows whom to page. A provider's own
    4xx keeps its status (429 stays a rate limit), so SDK retry logic behaves as it would directly."""

    status_code = 502
    code = ErrorCode.UPSTREAM_ERROR

    def __init__(self, message: str, *, upstream_status: int | None = None, **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        if upstream_status is not None and 400 <= upstream_status < 500:
            # 429 keeps its meaning; the rest surface as a plain bad request so
            # an SDK's retry logic behaves the way it would against the
            # provider directly.
            self.status_code = upstream_status
            self.code = (
                ErrorCode.RATE_LIMITED if upstream_status == 429 else ErrorCode.INVALID_REQUEST
            )


class UpstreamTimeout(UpstreamError):
    status_code = 504
    code = ErrorCode.UPSTREAM_TIMEOUT


class UpstreamUnavailable(UpstreamError):
    status_code = 503
    code = ErrorCode.UPSTREAM_UNAVAILABLE


class ProviderKeyRefused(UpstreamError):
    """The provider refused the key the application connected (revoked, or wrong).
    Neither the caller nor a retry can fix that, and its own 401 would read as the
    caller's Sentrara key being wrong, so it is named for what it is."""

    status_code = 502
    code = ErrorCode.PROVIDER_KEY_REFUSED

    def __init__(self, provider_id: str, provider_label: str) -> None:
        super().__init__(
            f"The {provider_label} key connected to this application was refused. "
            "An Admin can update it in the application's settings.",
            meta={"provider": provider_id},
        )


class NoProviderConfigured(AppError):
    status_code = 400
    code = ErrorCode.NO_PROVIDER_CONFIGURED

    def __init__(self, provider: str, *, instead: str | None = None) -> None:
        hint = f" The connected provider serves it as {instead!r}." if instead else ""
        super().__init__(
            f"No {provider} key is connected to this application. An Admin can add "
            f"one in the application's settings.{hint}",
            param="model",
            meta={"provider": provider},
        )


class ConfigurationError(AppError):
    """Raised at boot, never per request."""

    code = ErrorCode.MISCONFIGURED
