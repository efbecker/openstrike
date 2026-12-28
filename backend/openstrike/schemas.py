import ipaddress
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, EmailStr, Field, StringConstraints, field_validator


def _no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("O texto tem caracteres não aceitos.")
    return value


def _text(max_length: int, min_length: int = 1):  # noqa: ANN202
    return Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=min_length, max_length=max_length),
        AfterValidator(_no_nul),
    ]


Name = _text(120)
Note = _text(2000, 0)
Email = Annotated[EmailStr, AfterValidator(str.lower)]
NewPassword = Annotated[str, StringConstraints(min_length=12, max_length=200)]
Role = Literal["admin", "analyst"]
FindingStatus = Literal["open", "in_progress", "resolved", "accepted"]
Verdict = Literal["useful", "false_positive", "wrong_fix"]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class LoginIn(In):
    email: Email
    password: Annotated[str, StringConstraints(max_length=200)]


class PasswordChangeIn(In):
    current_password: Annotated[str, StringConstraints(max_length=200)]
    new_password: NewPassword


class UserRef(Out):
    id: UUID
    name: str


class UserOut(UserRef):
    email: str
    role: Role
    is_active: bool
    must_change_password: bool
    created_at: datetime
    last_login_at: datetime | None


class UserCreateIn(In):
    email: Email
    name: Name
    role: Role
    password: NewPassword


class UserUpdateIn(In):
    name: Name | None = None
    role: Role | None = None
    is_active: bool | None = None
    password: NewPassword | None = None


class NetworkIn(In):
    cidr: str
    description: _text(200)  # type: ignore[valid-type]

    @field_validator("cidr")
    @classmethod
    def _valid(cls, value: str) -> str:
        try:
            network = ipaddress.ip_network(value.strip())
        except ValueError as exc:
            raise ValueError("Use uma faixa no formato 10.20.0.0/16, com o endereço inicial da rede.") from exc
        if network.prefixlen < (8 if network.version == 4 else 32):
            raise ValueError("Esta faixa é ampla demais. Libere só as redes que serão verificadas.")
        return str(network)


class NetworkOut(Out):
    id: UUID
    cidr: str
    description: str
    created_at: datetime

    @field_validator("cidr", mode="before")
    @classmethod
    def _stringify(cls, value: object) -> str:
        return str(value)


Ports = Annotated[
    list[Annotated[int, Field(ge=1, le=65535)]],
    Field(max_length=200),
    AfterValidator(lambda ports: sorted(set(ports))),
]
Tags = Annotated[list[_text(40)], Field(max_length=10)]  # type: ignore[valid-type]


class TargetCreateIn(In):
    address: Annotated[str, StringConstraints(max_length=600)]
    name: _text(120, 0) = ""  # type: ignore[valid-type]
    tags: Tags = []
    expected_ports: Ports | None = None
    include_subdomains: bool = False
    authorization_note: _text(2000, 5)  # type: ignore[valid-type]
    authorization_confirmed: Literal[True]


class TargetUpdateIn(In):
    name: Name | None = None
    tags: Tags | None = None
    expected_ports: Ports | None = None  # nulo explícito apaga a lista
    is_active: bool | None = None
    include_subdomains: bool | None = None


class TargetRef(Out):
    id: UUID
    name: str
    address: str


class TargetOut(TargetRef):
    host: str
    http_port: int | None
    https_port: int | None
    path: str
    include_subdomains: bool
    tags: list[str]
    expected_ports: list[int] | None
    is_active: bool
    authorization_note: str
    authorized_by: UserRef | None
    authorized_at: datetime
    last_score: int | None = None
    last_scan_id: UUID | None = None
    last_scan_at: datetime | None = None


class ScanCreateIn(In):
    target_id: UUID
    profile: Literal["quick", "discreet", "web_full", "infra"]
    authorization_confirmed: Literal[True]
    use_ai: bool = False


class CdnOut(BaseModel):
    name: str
    evidence: str


class ScanOut(Out):
    id: UUID
    target: TargetRef
    profile: str
    status: str
    progress: int
    current_step: str
    score: int | None
    error: str | None
    interference: list[str]
    cdn: CdnOut | None
    requested_by: UserRef | None
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanPage(BaseModel):
    items: list[ScanOut]
    total: int


class LabelValue(BaseModel):
    label: str
    value: str


class FixOut(BaseModel):
    label: str
    code: str


class ModuleOut(Out):
    module: str
    status: str
    notes: list[str]
    facts: list[LabelValue]


class FeedbackOut(BaseModel):
    verdict: Verdict
    comment: str


class ReferenceOut(BaseModel):
    label: str
    url: str


class CveOut(BaseModel):
    id: str
    confirmed: bool
    score: float | None
    severity: str | None
    exploited: bool


class FindingOut(BaseModel):
    id: UUID
    occurrence_id: UUID
    check_id: str
    category: str
    severity: str
    title: str
    description: str
    why: str
    recommendation: str
    fixes: list[FixOut]
    evidence: list[LabelValue]
    cves: list[CveOut]
    references: list[ReferenceOut]
    status: FindingStatus
    first_seen_at: datetime
    is_new: bool
    my_feedback: FeedbackOut | None
    feedback_counts: dict[str, int]


class SnippetOut(BaseModel):
    label: str
    code: str


class FindingReviewOut(BaseModel):
    assessment: Literal["confirmed", "needs_review", "likely_false_positive"]
    assessment_reason: str
    diagnosis: str
    steps: list[str]
    snippets: list[SnippetOut]


class PriorityOut(BaseModel):
    action: str
    reason: str
    occurrence_ids: list[UUID]


class RiskChainOut(BaseModel):
    title: str
    explanation: str
    occurrence_ids: list[UUID]


class AnalysisResult(BaseModel):
    summary: str
    priorities: list[PriorityOut]
    risk_chains: list[RiskChainOut]
    findings: dict[UUID, FindingReviewOut]


class AnalysisOut(Out):
    status: Literal["queued", "running", "completed", "failed"]
    error: str | None
    model: str | None
    result: AnalysisResult | None
    input_tokens: int | None
    output_tokens: int | None
    finished_at: datetime | None


class ComparedFindingOut(BaseModel):
    title: str
    severity: str
    occurrence_id: UUID | None = None  # nulo se o achado não está no scan atual
    previous_severity: str | None = None  # só se mudou
    untested_before: bool = False  # a verificação anterior não fez esta checagem


class ComparisonOut(BaseModel):
    """Com algum motivo em `reasons`, os dois scans não são comparáveis e as listas ficam vazias."""

    previous_id: UUID
    previous_profile: str
    previous_at: datetime
    previous_score: int | None
    reasons: list[str]
    new: list[ComparedFindingOut] = []
    worse: list[ComparedFindingOut] = []
    resolved: list[ComparedFindingOut] = []
    unconfirmed: list[ComparedFindingOut] = []  # sumiram, mas nada mostrou que foram corrigidos
    same: list[ComparedFindingOut] = []


class ReportOut(ScanOut):
    analysis: AnalysisOut | None
    ai_available: bool
    modules: list[ModuleOut]
    findings: list[FindingOut]
    comparison: ComparisonOut | None


class FindingStatusIn(In):
    status: FindingStatus
    note: Note = ""


class FindingEventOut(Out):
    id: int
    from_status: str
    to_status: str
    note: str
    created_at: datetime
    user: UserRef | None


class FeedbackIn(In):
    verdict: Verdict
    comment: Note = ""


ApiKey = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9_-]{20,300}$")]
ModelId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,120}$")]


class AiTestIn(In):
    api_key: ApiKey | None = None
    model: ModelId | None = None


class AiSettingsIn(In):
    api_key: ApiKey | None = None
    model: ModelId
    is_active: bool = True


class AiModel(BaseModel):
    id: str
    name: str


class AiConnectionOut(BaseModel):
    models: list[AiModel]
    model: str


class AiSettingsOut(Out):
    key_last4: str
    model: str
    is_active: bool
    updated_at: datetime


class AiStatusOut(BaseModel):
    available: bool


class DashboardOut(BaseModel):
    score: int | None
    targets_total: int
    targets_scanned: int
    severities: dict[str, int]
    attention: list[TargetOut]
    recent: list[ScanOut]


class AuditOut(Out):
    id: int
    created_at: datetime
    user_email: str | None
    action: str
    subject: str | None
    ip: str | None
    detail: dict

    @field_validator("ip", mode="before")
    @classmethod
    def _stringify(cls, value: object) -> str | None:
        return None if value is None else str(value)
