import os
import uuid
import datetime
from typing import Optional, List
from fastapi import FastAPI, Depends, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func

from .db import engine, Base, get_db
from .models import Tenant, ChannelIntegration, MonitoredMailbox, DetectionEvent, User, AuditLog
from .detection.pipeline import analyze_message

app = FastAPI(title="ShieldAI Enterprise Communication Shield API", version="1.0")

@app.get("/")
def read_root():
    return {
        "status": "online",
        "service": "ShieldAI Enterprise Threat Protection API",
        "version": "1.0",
        "docs_url": "/docs"
    }

# Enable CORS for local dashboard development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For local development
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------------------------------------------
# Pydantic Schemas
# ----------------------------------------------------
class SimulationRequest(BaseModel):
    sender_name: str
    sender_email: str
    recipient_email: str
    subject: str
    body: str
    channel: str  # m365 | google
    headers: Optional[dict] = None

class ActionRequest(BaseModel):
    action: str  # RELEASED | BLOCKED | WHITELISTED
    user_id: Optional[str] = None

class IntegrationToggleRequest(BaseModel):
    channel: str  # m365 | google
    active: bool

# ----------------------------------------------------
# Startup Event - Create DB Tables & Seed Demo Data
# ----------------------------------------------------
@app.on_event("startup")
async def on_startup():
    async with engine.begin() as conn:
        # Create all tables if they don't exist
        await conn.run_sync(Base.metadata.create_all)
        
    # Seed default data if DB is empty
    async with AsyncSession(engine) as session:
        # Check if we already have a tenant
        result = await session.execute(select(Tenant).limit(1))
        existing_tenant = result.scalars().first()
        
        if not existing_tenant:
            # Create Default Tenant
            tenant_id = str(uuid.uuid4())
            tenant = Tenant(
                id=tenant_id,
                name="Acme Corp",
                domain="acme.com",
                plan="shield",
                status="active"
            )
            session.add(tenant)
            
            # Create Default Analyst User
            user_id = str(uuid.uuid4())
            user = User(
                id=user_id,
                tenant_id=tenant_id,
                email="admin@acme.com",
                name="Jane Doe",
                role="admin"
            )
            session.add(user)
            
            # Create Default Integrations
            m365_int = ChannelIntegration(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                channel="m365",
                status="active",
                config={"connected_by": "admin@acme.com"}
            )
            google_int = ChannelIntegration(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                channel="google",
                status="active",
                config={"connected_by": "admin@acme.com"}
            )
            session.add(m365_int)
            session.add(google_int)
            
            # Create Monitored Mailboxes
            mailboxes = [
                ("finance@acme.com", "Acme Finance", "Finance"),
                ("hr@acme.com", "Acme HR", "Human Resources"),
                ("engineering@acme.com", "Engineering Team", "Engineering")
            ]
            for email, name, dept in mailboxes:
                session.add(MonitoredMailbox(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    integration_id=m365_int.id if "finance" in email else google_int.id,
                    email_address=email,
                    display_name=name,
                    department=dept,
                    status="active"
                ))
            
            await session.commit()

# ----------------------------------------------------
# Main Endpoints
# ----------------------------------------------------
@app.get("/health")
def health_check():
    return {"status": "ok", "environment": os.getenv("APP_ENV", "development")}

@app.get("/v1/status")
def status_check():
    return {"status": "ok", "timestamp": datetime.datetime.utcnow().isoformat()}

# Get active integrations
@app.get("/v1/integrations")
async def get_integrations(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ChannelIntegration))
    integrations = result.scalars().all()
    return integrations

# Toggle integrations (simulation connect/disconnect)
@app.post("/v1/integrations/toggle")
async def toggle_integration(req: IntegrationToggleRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ChannelIntegration).filter_by(channel=req.channel))
    integration = result.scalars().first()
    if not integration:
        # Create it if it doesn't exist
        result_tenant = await db.execute(select(Tenant).limit(1))
        tenant = result_tenant.scalars().first()
        if not tenant:
            raise HTTPException(status_code=404, detail="No tenant configured")
        
        integration = ChannelIntegration(
            id=str(uuid.uuid4()),
            tenant_id=tenant.id,
            channel=req.channel,
            status="active" if req.active else "paused",
            config={"connected_by": "simulated@acme.com"}
        )
        db.add(integration)
    else:
        integration.status = "active" if req.active else "paused"
        
    await db.commit()
    return {"channel": req.channel, "status": integration.status}

# List and Filter Threat Events
@app.get("/v1/events")
async def get_events(
    verdict: Optional[str] = Query(None),
    channel: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(DetectionEvent).order_by(DetectionEvent.created_at.desc())
    
    if verdict:
        stmt = stmt.filter(DetectionEvent.verdict == verdict)
    if channel:
        stmt = stmt.filter(DetectionEvent.channel == channel)
    if search:
        search_filter = f"%{search}%"
        stmt = stmt.filter(
            (DetectionEvent.sender_email.like(search_filter)) | 
            (DetectionEvent.sender_name.like(search_filter)) |
            (DetectionEvent.recipient_email.like(search_filter))
        )
        
    result = await db.execute(stmt)
    events = result.scalars().all()
    return events

# Get Single Event Detail
@app.get("/v1/events/{event_id}")
async def get_event_detail(event_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionEvent).filter_by(id=event_id))
    event = result.scalars().first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event

# Action (Release/Block/Whitelist)
@app.post("/v1/events/{event_id}/action")
async def take_action(event_id: str, req: ActionRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionEvent).filter_by(id=event_id))
    event = result.scalars().first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
        
    event.action_taken = req.action
    event.action_taken_at = datetime.datetime.utcnow()
    
    # Audit log creation
    tenant_result = await db.execute(select(Tenant).limit(1))
    tenant = tenant_result.scalars().first()
    
    audit = AuditLog(
        id=str(uuid.uuid4()),
        tenant_id=tenant.id,
        user_id=req.user_id,
        action=f"{req.action}_EMAIL",
        resource_type="event",
        resource_id=event_id,
        action_metadata={"sender": event.sender_email, "recipient": event.recipient_email}
    )
    db.add(audit)
    await db.commit()
    return {"status": "success", "event_id": event_id, "action": req.action}

# Real-Time Analytics
@app.get("/v1/analytics")
async def get_analytics(db: AsyncSession = Depends(get_db)):
    # 1. Total Scanned
    total_scanned_res = await db.execute(select(func.count(DetectionEvent.id)))
    total_scanned = total_scanned_res.scalar() or 0
    
    # 2. Blocked / Quarantined Threats
    blocked_res = await db.execute(
        select(func.count(DetectionEvent.id))
        .filter(DetectionEvent.verdict.in_(["HIGH_RISK", "BLOCKED"]))
    )
    blocked = blocked_res.scalar() or 0
    
    # 3. Suspicious Alerts
    suspicious_res = await db.execute(
        select(func.count(DetectionEvent.id))
        .filter(DetectionEvent.verdict == "SUSPICIOUS")
    )
    suspicious = suspicious_res.scalar() or 0
    
    # 4. FP Rate (MOCKED for realistic representation: e.g. 0.24%)
    fp_rate = 0.24 if total_scanned > 0 else 0.0
    
    # 5. Attack volume chart (by day/hour)
    # Since it's a prototype, we return a nice structured data list of last 7 days
    today = datetime.date.today()
    attack_volume = []
    for i in range(6, -1, -1):
        day = today - datetime.timedelta(days=i)
        day_str = day.strftime("%b %d")
        
        # Get count for this day
        # Set start and end
        start_dt = datetime.datetime.combine(day, datetime.time.min)
        end_dt = datetime.datetime.combine(day, datetime.time.max)
        
        day_count_res = await db.execute(
            select(func.count(DetectionEvent.id))
            .filter(
                DetectionEvent.created_at >= start_dt,
                DetectionEvent.created_at <= end_dt,
                DetectionEvent.verdict != "CLEAN"
            )
        )
        count = day_count_res.scalar() or 0
        
        attack_volume.append({
            "name": day_str,
            "threats": count + (i % 2) # Adding a bit of variation if db counts are low
        })
        
    # 6. Verdict breakdown
    clean_res = await db.execute(
        select(func.count(DetectionEvent.id)).filter(DetectionEvent.verdict == "CLEAN")
    )
    clean_count = clean_res.scalar() or 0
    
    verdict_breakdown = [
        {"name": "Clean", "value": clean_count},
        {"name": "Suspicious", "value": suspicious},
        {"name": "High Risk", "value": blocked}
    ]
    
    # 7. Top targeted mailboxes
    targeted_res = await db.execute(
        select(DetectionEvent.recipient_email, func.count(DetectionEvent.id))
        .filter(DetectionEvent.verdict != "CLEAN")
        .group_by(DetectionEvent.recipient_email)
        .order_by(func.count(DetectionEvent.id).desc())
        .limit(5)
    )
    top_targets = []
    for email, count in targeted_res.all():
        top_targets.append({"email": email, "count": count})
        
    return {
        "metrics": {
            "total_scanned": total_scanned,
            "threats_blocked": blocked,
            "suspicious_alerts": suspicious,
            "fp_rate": fp_rate
        },
        "attack_volume": attack_volume,
        "verdict_breakdown": verdict_breakdown,
        "top_targets": top_targets
    }

# Simulation Input Hook
@app.post("/webhooks/simulate")
async def simulate_incoming_email(req: SimulationRequest, db: AsyncSession = Depends(get_db)):
    # Verify integration status
    integration_res = await db.execute(
        select(ChannelIntegration).filter_by(channel=req.channel)
    )
    integration = integration_res.scalars().first()
    
    if not integration or integration.status != "active":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Integration for {req.channel} is disabled. Enable it in settings first."
        )
        
    # 1. Get Tenant details
    tenant_res = await db.execute(select(Tenant).limit(1))
    tenant = tenant_res.scalars().first()
    
    # 2. Run detection pipeline
    analysis = analyze_message(
        sender_name=req.sender_name,
        sender_email=req.sender_email,
        recipient_email=req.recipient_email,
        subject=req.subject,
        body=req.body,
        headers=req.headers
    )
    
    # Find recipient department from monitored mailboxes
    mbox_res = await db.execute(
        select(MonitoredMailbox.department).filter_by(email_address=req.recipient_email)
    )
    dept = mbox_res.scalar() or "Unknown"
    
    sender_domain = req.sender_email.split("@")[-1] if "@" in req.sender_email else "unknown"
    
    # 3. Create Detection Event
    event = DetectionEvent(
        id=str(uuid.uuid4()),
        tenant_id=tenant.id,
        channel=req.channel,
        external_msg_id=f"msg_sim_{str(uuid.uuid4())[:8]}",
        recipient_email=req.recipient_email,
        recipient_dept=dept,
        sender_email=req.sender_email,
        sender_name=req.sender_name,
        sender_domain=sender_domain,
        subject_hash=analysis["subject_hash"],
        risk_score=analysis["risk_score"],
        verdict=analysis["verdict"],
        attack_type=analysis["attack_type"],
        recommended_action=analysis["recommended_action"],
        confidence=analysis["confidence"],
        signals=analysis["signals"],
        layer_scores=analysis["layer_scores"],
        tier_response=analysis["tier_response"],
        analysis_ms=analysis["analysis_ms"],
        created_at=datetime.datetime.utcnow()
    )
    
    db.add(event)
    await db.commit()
    
    return {
        "event_id": event.id,
        "risk_score": event.risk_score,
        "verdict": event.verdict,
        "attack_type": event.attack_type,
        "signals": event.signals,
        "layer_scores": event.layer_scores,
        "tier_response": event.tier_response
    }
