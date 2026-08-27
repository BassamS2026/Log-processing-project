from datetime import datetime
import enum
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy import Column, Integer, BigInteger, String, Text, Boolean, DateTime, Numeric, ForeignKey, Index, CheckConstraint, text
from sqlalchemy.orm import relationship
from app.db import Base

class SeverityEnum(str, enum.Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class Log(Base):
    __tablename__ = "logs"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    source_ip = Column(INET, nullable=True, index=True)
    destination_ip = Column(INET, nullable=True, index=True)
    event_type = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    raw_message = Column(Text, nullable=True)
    parsed_data = Column(JSONB, nullable=True)
    created_id_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False) # Keep as created_at if preferred, matching your schema
    
    # Remap name to match original attribute
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    threat_alerts = relationship(
        "ThreatAlert", back_populates="log", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("idx_logs_parsed_data", parsed_data, postgresql_using="gin"),
    )

class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    log_id = Column(
        BigInteger,
        ForeignKey("logs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    threat_type = Column(String(100), nullable=False)
    threat_score = Column(Numeric(5, 2), nullable=True, index=True)
    severity = Column(String(20), nullable=False, default="High", index=True)
    description = Column(Text, nullable=True)
    is_resolved = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    log = relationship("Log", back_populates="threat_alerts")

    __table_args__ = (
        CheckConstraint(
            "threat_score >= 0 AND threat_score <= 100",
            name="chk_threat_score",
        ),
        Index(
            "idx_threat_alerts_unresolved",
            "is_resolved",
            postgresql_where=text("is_resolved = false"),
        ),
    )

class BlacklistedIP(Base):
    __tablename__ = "blacklisted_ips"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ip_address = Column(INET, unique=True, nullable=False, index=True)
    reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

class FirewallRule(Base):
    __tablename__ = "firewall_rules"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    rule_name = Column(String(100), nullable=False, unique=True)
    action = Column(String(20), nullable=False)  # ALLOW, BLOCK, DROP
    source_ip = Column(INET, nullable=True)
    destination_ip = Column(INET, nullable=True)
    port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)  # TCP, UDP, ICMP
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)


class SystemAuditLog(Base):
    __tablename__ = "system_audit_logs"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_identifier = Column(String(100), nullable=False, index=True)
    action_performed = Column(String(150), nullable=False)
    target_resource = Column(String(100), nullable=True)
    status = Column(String(50), nullable=False)  # SUCCESS, FAILURE
    ip_address = Column(INET, nullable=True)
    details = Column(JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("idx_audit_logs_details", details, postgresql_using="gin"),
    )