"""Modelo de dados.

Um `Finding` é a identidade estável de um problema em um alvo: ele sobrevive entre scans e guarda o
status de remediação. Cada vez que um scan encontra o problema, cria-se uma `FindingOccurrence` com a
evidência daquele momento, que nunca é alterada depois.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

ROLES = ("admin", "analyst")
PROFILES = ("quick", "discreet", "web_full", "infra")
SCAN_STATUSES = ("queued", "running", "completed", "failed", "cancelled")
MODULE_STATUSES = ("completed", "partial", "failed", "skipped")
SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_STATUSES = ("open", "in_progress", "resolved", "accepted")
ANALYSIS_STATUSES = ("queued", "running", "completed", "failed")
VERDICTS = ("useful", "false_positive", "wrong_fix")


def _one_of(column: str, values: tuple[str, ...]) -> CheckConstraint:
    options = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({options})", name=f"{column}_valid")


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {datetime: DateTime(timezone=True)}


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _now() -> Mapped[datetime]:
    return mapped_column(server_default=func.now())


class User(Base):
    __tablename__ = "users"
    __table_args__ = (_one_of("role", ROLES),)

    id: Mapped[uuid.UUID] = _pk()
    email: Mapped[str] = mapped_column(String(254), unique=True)  # sempre em minúsculas
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(20))
    is_active: Mapped[bool] = mapped_column(server_default=text("true"), default=True)
    must_change_password: Mapped[bool] = mapped_column(server_default=text("false"), default=False)
    created_at: Mapped[datetime] = _now()
    last_login_at: Mapped[datetime | None]


class UserSession(Base):
    """Sessão no servidor, para que logout e desativação valham na hora. Só o hash do token é salvo."""

    __tablename__ = "user_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime] = mapped_column(index=True)

    user: Mapped[User] = relationship(lazy="joined")


class AllowedNetwork(Base):
    """Faixa não pública liberada por um admin. Sem registro aqui, o scanner recusa a conexão."""

    __tablename__ = "allowed_networks"

    id: Mapped[uuid.UUID] = _pk()
    cidr: Mapped[str] = mapped_column(CIDR, unique=True)
    description: Mapped[str] = mapped_column(String(200))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = _pk()
    # Forma canônica do endereço cadastrado, usada para impedir alvos duplicados.
    address: Mapped[str] = mapped_column(String(600), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    host: Mapped[str] = mapped_column(String(253), index=True)
    http_port: Mapped[int | None]
    https_port: Mapped[int | None]
    path: Mapped[str] = mapped_column(String(300), default="/")
    include_subdomains: Mapped[bool] = mapped_column(default=False)
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(40)), server_default="{}", default=list)
    # Portas que a equipe considera normais. Nulo enquanto ninguém definiu.
    expected_ports: Mapped[list[int] | None] = mapped_column(ARRAY(Integer))
    is_active: Mapped[bool] = mapped_column(server_default=text("true"), default=True)
    authorization_note: Mapped[str] = mapped_column(Text)
    authorized_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    authorized_at: Mapped[datetime] = _now()
    created_at: Mapped[datetime] = _now()

    authorized_by: Mapped[User | None] = relationship()


class Scan(Base):
    """Também é a fila: o worker pega linhas `queued` com FOR UPDATE SKIP LOCKED."""

    __tablename__ = "scans"
    __table_args__ = (
        _one_of("profile", PROFILES),
        _one_of("status", SCAN_STATUSES),
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress_range"),
        CheckConstraint("score BETWEEN 0 AND 100", name="score_range"),
        Index("ix_scans_status_queued_at", "status", "queued_at"),
        Index("ix_scans_target_id_queued_at", "target_id", "queued_at"),
        # No máximo um scan ativo por alvo, mesmo com cliques simultâneos.
        Index(
            "uq_scans_active_target",
            "target_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )

    id: Mapped[uuid.UUID] = _pk()
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="RESTRICT"))
    profile: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    progress: Mapped[int] = mapped_column(default=0)
    current_step: Mapped[str] = mapped_column(String(200), default="Na fila")
    score: Mapped[int | None]
    error: Mapped[str | None] = mapped_column(Text)
    # Sinais de firewall ou IPS no caminho. Com algum, o resultado não é confiável e não há score.
    interference: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"), default=list)
    # Nome e evidência do CDN na frente do alvo. Nulo se nenhum foi reconhecido.
    cdn: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    authorization_confirmed_at: Mapped[datetime]
    cancel_requested: Mapped[bool] = mapped_column(server_default=text("false"), default=False)
    ai_requested: Mapped[bool] = mapped_column(server_default=text("false"), default=False)
    queued_at: Mapped[datetime] = _now()
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    # `attempts` também identifica a execução atual: um worker atrasado não grava por cima de outro.
    attempts: Mapped[int] = mapped_column(default=0)
    heartbeat_at: Mapped[datetime | None]

    target: Mapped[Target] = relationship()
    requested_by: Mapped[User | None] = relationship()
    modules: Mapped[list["ScanModule"]] = relationship(order_by="ScanModule.position")


class ScanModule(Base):
    """O que cada módulo conseguiu verificar. Módulo que falhou nunca aparece como 'sem problemas'."""

    __tablename__ = "scan_modules"
    __table_args__ = (_one_of("status", MODULE_STATUSES),)

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    module: Mapped[str] = mapped_column(String(20), primary_key=True)
    position: Mapped[int]
    status: Mapped[str] = mapped_column(String(20))
    notes: Mapped[list[str]] = mapped_column(JSONB)
    facts: Mapped[list[dict]] = mapped_column(JSONB)
    checks_evaluated: Mapped[list[str]] = mapped_column(JSONB)
    # Achados, pela identidade, que o módulo confirmou que sumiram mesmo sem concluir a checagem inteira.
    findings_cleared: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"), default=list)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("target_id", "fingerprint"),
        _one_of("status", FINDING_STATUSES),
        CheckConstraint(
            "accepted_severity IS NULL OR status = 'accepted'", name="accepted_severity_only_when_accepted"
        ),
    )

    id: Mapped[uuid.UUID] = _pk()
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(200))
    check_id: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    # Severidade no momento em que o risco foi aceito; se piorar, o achado reabre.
    accepted_severity: Mapped[str | None] = mapped_column(String(20))
    first_seen_at: Mapped[datetime] = _now()
    last_seen_at: Mapped[datetime] = _now()


class FindingOccurrence(Base):
    __tablename__ = "finding_occurrences"
    __table_args__ = (UniqueConstraint("scan_id", "finding_id"), _one_of("severity", SEVERITIES))

    id: Mapped[uuid.UUID] = _pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    category: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    why: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    fixes: Mapped[list[dict]] = mapped_column(JSONB)
    evidence: Mapped[list[dict]] = mapped_column(JSONB)
    cves: Mapped[list[dict]] = mapped_column(JSONB, server_default="[]", default=list)
    references: Mapped[list[dict]] = mapped_column(JSONB, server_default="[]", default=list)

    finding: Mapped[Finding] = relationship()


class FindingEvent(Base):
    """Histórico de status. `user_id` nulo significa mudança feita pelo próprio OpenStrike."""

    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    from_status: Mapped[str] = mapped_column(String(20))
    to_status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = _now()

    user: Mapped[User | None] = relationship()


class FindingFeedback(Base):
    """Avaliação da equipe, ligada à ocorrência avaliada, para servir de exemplo à IA depois."""

    __tablename__ = "finding_feedback"
    __table_args__ = (UniqueConstraint("occurrence_id", "user_id"), _one_of("verdict", VERDICTS))

    id: Mapped[uuid.UUID] = _pk()
    occurrence_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding_occurrences.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    verdict: Mapped[str] = mapped_column(String(20))
    comment: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())

    user: Mapped[User] = relationship()


class CveCache(Base):
    """Cópia do que a NVD e a CISA publicam, para não repetir a consulta em cada scan."""

    __tablename__ = "cve_cache"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    data: Mapped[list] = mapped_column(JSONB)
    fetched_at: Mapped[datetime]


class AiProvider(Base):
    """Provedor de IA configurado. A chave de API é gravada só criptografada (ver vault.py)."""

    __tablename__ = "ai_providers"

    provider: Mapped[str] = mapped_column(String(20), primary_key=True)
    api_key_encrypted: Mapped[str] = mapped_column(Text)
    key_last4: Mapped[str] = mapped_column(String(4))
    model: Mapped[str] = mapped_column(String(120))
    is_active: Mapped[bool] = mapped_column(server_default=text("true"), default=True)
    updated_at: Mapped[datetime] = _now()


class AiAnalysis(Base):
    """Análise da IA sobre um scan, separada da evidência. Também é a fila das análises."""

    __tablename__ = "ai_analyses"
    __table_args__ = (
        _one_of("status", ANALYSIS_STATUSES),
        Index("ix_ai_analyses_status_queued_at", "status", "queued_at"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    attempts: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(String(120))
    result: Mapped[dict | None] = mapped_column(JSONB)
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    queued_at: Mapped[datetime] = _now()
    # Também identifica a execução atual, como `attempts` faz nos scans.
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_action_created_at", "action", "created_at"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    # Cópia do e-mail: o registro continua legível se o usuário for removido.
    user_email: Mapped[str | None] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(60))
    subject: Mapped[str | None] = mapped_column(String(600))
    ip: Mapped[str | None] = mapped_column(INET)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)
