import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, Float, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from .db import Base

def generate_uuid():
    return str(uuid.uuid4())

class Tenant(Base):
    __tablename__ = "tenants"
    
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, nullable=False)
    domain = Column(String, nullable=False, unique=True)
    plan = Column(String, nullable=False, default="trial")  # trial | protect | shield
    status = Column(String, nullable=False, default="active")  # active | suspended
    tier2_threshold = Column(Integer, nullable=False, default=45)
    tier3_threshold = Column(Integer, nullable=False, default=72)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    integrations = relationship("ChannelIntegration", back_populates="tenant", cascade="all, delete-orphan")
    mailboxes = relationship("MonitoredMailbox", back_populates="tenant", cascade="all, delete-orphan")
    events = relationship("DetectionEvent", back_populates="tenant", cascade="all, delete-orphan")
    users = relationship("User", back_populates="tenant", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="tenant", cascade="all, delete-orphan")


class ChannelIntegration(Base):
    __tablename__ = "channel_integrations"
    
    id = Column(String, primary_key=True, default=generate_uuid)
    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    channel = Column(String, nullable=False)  # m365 | google
    status = Column(String, nullable=False, default="active")  # active | paused | error
    access_token = Column(String, nullable=True)  # In-prod encrypted
    refresh_token = Column(String, nullable=True)
    token_expiry = Column(DateTime, nullable=True)
    config = Column(JSON, nullable=False, default=dict)
    last_sync_at = Column(DateTime, nullable=True)
    error_message = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    tenant = relationship("Tenant", back_populates="integrations")
    mailboxes = relationship("MonitoredMailbox", back_populates="integration", cascade="all, delete-orphan")


class MonitoredMailbox(Base):
    __tablename__ = "monitored_mailboxes"
    
    id = Column(String, primary_key=True, default=generate_uuid)
    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    integration_id = Column(String, ForeignKey("channel_integrations.id", ondelete="CASCADE"), nullable=False)
    email_address = Column(String, nullable=False)
    display_name = Column(String, nullable=True)
    department = Column(String, nullable=True)
    subscription_id = Column(String, nullable=True)
    subscription_expiry = Column(DateTime, nullable=True)
    status = Column(String, nullable=False, default="active")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    tenant = relationship("Tenant", back_populates="mailboxes")
    integration = relationship("ChannelIntegration", back_populates="mailboxes")


class DetectionEvent(Base):
    __tablename__ = "detection_events"
    
    id = Column(String, primary_key=True, default=generate_uuid)
    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    channel = Column(String, nullable=False)  # m365 | google
    external_msg_id = Column(String, nullable=False)
    recipient_email = Column(String, nullable=False)
    recipient_dept = Column(String, nullable=True)
    sender_email = Column(String, nullable=True)
    sender_name = Column(String, nullable=True)
    sender_domain = Column(String, nullable=True)
    subject_hash = Column(String, nullable=True)  # SHA-256 hash for privacy
    risk_score = Column(Integer, nullable=False)
    verdict = Column(String, nullable=False)  # CLEAN | SUSPICIOUS | HIGH_RISK | BLOCKED
    attack_type = Column(String, nullable=True)  # BEC | CREDENTIAL_HARVEST | IMPERSONATION | AI_GENERATED
    recommended_action = Column(String, nullable=False)
    confidence = Column(Float, nullable=True)
    signals = Column(JSON, nullable=False, default=list)  # list of alert text
    layer_scores = Column(JSON, nullable=False, default=dict)  # linguistic, behavioral, infrastructure, context
    tier_response = Column(Integer, nullable=False)  # 1 | 2 | 3
    analysis_ms = Column(Integer, nullable=True)
    action_taken = Column(String, nullable=True)  # RELEASED | BLOCKED | WHITELISTED | AUTO_RELEASED
    action_taken_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action_taken_at = Column(DateTime, nullable=True)
    correlation_id = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    tenant = relationship("Tenant", back_populates="events")


class User(Base):
    __tablename__ = "users"
    
    id = Column(String, primary_key=True, default=generate_uuid)
    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    email = Column(String, nullable=False, unique=True)
    name = Column(String, nullable=True)
    role = Column(String, nullable=False, default="analyst")  # admin | analyst | viewer
    last_login_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    tenant = relationship("Tenant", back_populates="users")
    audit_logs = relationship("AuditLog", back_populates="user", cascade="all, delete-orphan")


class AuditLog(Base):
    __tablename__ = "audit_log"
    
    id = Column(String, primary_key=True, default=generate_uuid)
    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String, nullable=False)  # e.g., "RELEASE_EVENT"
    resource_type = Column(String, nullable=False)  # e.g., "event"
    resource_id = Column(String, nullable=True)
    action_metadata = Column(JSON, nullable=False, default=dict)
    ip_address = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    tenant = relationship("Tenant", back_populates="audit_logs")
    user = relationship("User", back_populates="audit_logs")
