from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator
from sqlalchemy import JSON, Float, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

Scope = Literal["lab", "agents"]
Status = Literal["Open", "Investigating", "Resolved"]
Signal = Literal[
    "metrics", "auth_failure", "info", "security", "down", "up", "db_error", "service_error", "investigation"
]
Scenario = Literal["database", "auth", "cpu", "memory", "outage", "service", "normal", "network"]
HostName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")]


class Sample(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    cpu: float = Field(ge=0, le=100)
    memory: float = Field(ge=0, le=100)
    disk: float = Field(ge=0, le=100)
    network: float = Field(ge=0, le=1e9)

    def vector(self):
        return [self.cpu, self.memory, self.disk, self.network]


class AppMemory(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str = Field(pattern=r"^[\w .()+-]{1,64}$")
    count: int = Field(ge=1, le=1_000_000)
    mib: int = Field(ge=1, le=2**30)


class MemoryProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    total_mib: int = Field(ge=1, le=2**30)
    available_mib: int = Field(ge=0, le=2**30)
    apps: list[AppMemory] = Field(min_length=1, max_length=5)

    @model_validator(mode="after")
    def check_totals(self):
        names = {app.name.strip().casefold() for app in self.apps}
        if "" in names or len(names) != len(self.apps):
            raise ValueError("App names must be nonempty and grouped")
        if self.available_mib > self.total_mib or sum(a.mib for a in self.apps) > self.total_mib:
            raise ValueError("Invalid physical memory totals")
        return self


class WindowsRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    code: int = Field(ge=0, le=65535)
    record: int = Field(ge=0, lt=2**63)
    at: int = Field(ge=1, lt=2**53)
    level: int = Field(ge=0, le=5)
    source: IPvAnyAddress | None = None


class WindowsBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    channel: Literal["system", "security", "defender", "tasks"]
    state: Literal["connected", "denied", "error", "partial"]
    checked: int = Field(ge=0, lt=2**53)
    visible: int | None = Field(default=None, ge=0, le=1_000_000)
    events: list[WindowsRecord] = Field(max_length=64)

    @model_validator(mode="after")
    def filter_fields(self):
        for event in self.events:
            if event.source is not None and (self.channel != "security" or event.code != 4625):
                raise ValueError("Source addresses apply only to failed sign-ins")
            if self.channel == "tasks" and event.code != 0:
                raise ValueError("Task snapshots have no Windows event ID")
        return self


Program = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_().+ -]{1,72}$")]
Millis = Annotated[int, Field(ge=0, lt=2**53)]


class ProcessStart(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    app: Program
    parent: Program
    at: Millis
    hour: int = Field(ge=0, le=23)
    ref: str = Field(pattern="^[0-9a-f]{16}$")


class LaunchPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    app: Program
    source: Literal["task", "run", "folder"]
    mode: Literal["app", "script", "inline", "shortcut"]
    ref: str = Field(pattern="^[0-9a-f]{12}$")
    tag: str = Field(pattern="^[0-9a-f]{32}$")
    enabled: bool
    last: Millis
    hour: int = Field(ge=0, le=23)


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    checked: Millis
    state: Literal["connected", "partial", "error"]
    items: list[LaunchPlan] = Field(max_length=512)


class BehaviorBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    checked: Millis
    state: Literal["connected", "waiting", "error", "sampled"]
    dropped: int = Field(ge=0)
    starts: list[ProcessStart] = Field(max_length=256)
    plans: Inventory | None = None


class ImageReview(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    app: Program
    signature: Literal["valid", "no_embedded", "unverified", "skipped", "mismatch"]
    location: Literal["windows", "installed", "temp", "downloads", "profile", "other"]
    sha256: str | None = Field(pattern=r"^[a-f0-9]{64}$")
    tcp: int | None = Field(ge=0, le=1000000)
    ram: int = Field(ge=0, le=2**30)
    cpu: float | None = Field(ge=0, le=100)
    count: int = Field(ge=1, le=1000000)


class ImageSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    at: Millis
    images: list[ImageReview] = Field(max_length=256)
    total: int = Field(ge=0, le=1000000)


class DecoyRead(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    record: int = Field(gt=0, lt=2**63)
    at: Millis
    target: Literal["folder", "keys", "passwords"]
    app: Program
    parent: Program | None = None
    image: ImageReview | None = None

    @model_validator(mode="after")
    def check_identity(self):
        if self.image and (self.image.app != self.app or self.image.count != 1):
            raise ValueError("Image evidence must match the accessing process")
        return self


class InvestigationBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    checked: Millis
    state: Literal["starting", "armed", "missing", "policy", "rules", "error"]
    policy: Literal["existing", "enabled", "unknown"]
    dropped: int = Field(ge=0)
    events: list[DecoyRead] = Field(max_length=64)
    snapshot: ImageSnapshot | None = None


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    host: HostName
    platform: str = Field(default="Other", max_length=48)
    kind: Signal
    source: IPvAnyAddress | None = None
    sample: Sample | None = None
    memory_profile: MemoryProfile | None = None
    windows: list[WindowsBatch] | None = Field(default=None, max_length=4)
    behavior: BehaviorBatch | None = None
    investigation: InvestigationBatch | None = None
    message: str = Field(default="", max_length=300)
    dependencies: list[HostName] | None = Field(default=None, max_length=24)

    @model_validator(mode="after")
    def validate_payload(self):
        if (self.kind == "investigation" or self.investigation is not None) and (
            self.kind != "investigation"
            or self.investigation is None
            or self.host != "local-host"
            or self.platform != "Windows"
            or self.sample is not None
            or self.dependencies is not None
            or self.message
            or self.source
        ):
            raise ValueError("Only local Windows investigation metadata is accepted")
        if self.kind == "metrics" and self.sample is None:
            raise ValueError("A metrics report requires a sample")
        if self.behavior is not None and (
            self.kind != "metrics" or self.platform != "Windows" or self.host != "local-host"
        ):
            raise ValueError("Behavior reports require local Windows metrics")
        if self.windows is not None:
            if self.kind != "metrics" or self.platform != "Windows" or self.host != "local-host":
                raise ValueError("Windows logs require local Windows metrics")
            if len({batch.channel for batch in self.windows}) != len(self.windows):
                raise ValueError("Duplicate event channel")
        if self.memory_profile is not None:
            if self.kind != "metrics" or self.platform != "Windows" or self.host != "local-host":
                raise ValueError("Memory profiles require local Windows metrics")
            pct = 100 * (1 - self.memory_profile.available_mib / self.memory_profile.total_mib)
            if abs(pct - self.sample.memory) > 1:
                raise ValueError("Memory profile does not match the sample")
        if self.kind == "auth_failure" and self.source is None:
            raise ValueError("A failed sign-in requires a source IP")
        return self


class Update(BaseModel):
    status: Status | None = None
    note: str = Field(default="", max_length=800)


class Base(DeclarativeBase):
    pass


class Host(Base):
    __tablename__ = "hosts"
    scope: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(primary_key=True)
    platform: Mapped[str]
    seen: Mapped[float]
    online: Mapped[bool]
    dependencies: Mapped[list] = mapped_column(JSON)
    sample: Mapped[dict | None] = mapped_column(JSON)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    scope: Mapped[str] = mapped_column(index=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    host: Mapped[str] = mapped_column(index=True)
    kind: Mapped[str]
    message: Mapped[str]
    source: Mapped[str | None]
    sample: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    count: Mapped[int] = mapped_column(default=1)
    anomaly: Mapped[bool] = mapped_column(default=False)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    scope: Mapped[str] = mapped_column(index=True)
    ts: Mapped[float] = mapped_column(index=True)
    updated: Mapped[float]
    kind: Mapped[str]
    host: Mapped[str]
    severity: Mapped[str]
    status: Mapped[str]
    evidence: Mapped[str]
    affected: Mapped[list] = mapped_column(JSON)
    history: Mapped[list] = mapped_column(JSON)


class MemoryEvidence(Base):
    """Only the last above-threshold diagnosis per incident, separate from metric histories."""

    __tablename__ = "memory_evidence"
    incident_id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float] = mapped_column(index=True)
    details: Mapped[dict] = mapped_column(JSON)


class Trial(Base):
    __tablename__ = "trials"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float]
    scenario: Mapped[str]
    expected: Mapped[int]
    detected: Mapped[int]
    false_positives: Mapped[int]
    duration_ms: Mapped[float]
    events: Mapped[int]
    incidents: Mapped[list] = mapped_column(JSON)


class Receipt(Base):
    __tablename__ = "receipts"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    ts: Mapped[float]


class BehaviorState(Base):
    """Compact per-program history and the last successful local inventory."""

    __tablename__ = "behavior_state"
    key: Mapped[str] = mapped_column(primary_key=True)
    ts: Mapped[float]
    data: Mapped[dict] = mapped_column(JSON)


class CaseFile(Base):
    __tablename__ = "case_files"
    incident_id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float] = mapped_column(index=True)
    data: Mapped[dict] = mapped_column(JSON)


class AlertChannel(Base):
    __tablename__ = "alert_channels"
    name: Mapped[str] = mapped_column(primary_key=True)
    enabled: Mapped[bool]
    heartbeat: Mapped[float] = mapped_column(default=0)
    destination: Mapped[str | None]


class Delivery(Base):
    """Transactional outbox. Never store raw evidence, host names or commands here."""

    __tablename__ = "alert_deliveries"
    id: Mapped[int] = mapped_column(primary_key=True)
    channel: Mapped[str] = mapped_column(index=True)
    incident: Mapped[int | None] = mapped_column(index=True)
    kind: Mapped[str]
    severity: Mapped[str]
    created: Mapped[float] = mapped_column(index=True)
    due: Mapped[float] = mapped_column(index=True)
    attempts: Mapped[int] = mapped_column(default=0)
    state: Mapped[str] = mapped_column(index=True)
    lease: Mapped[str | None]
    updated: Mapped[float]
