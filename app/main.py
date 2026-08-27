from datetime import datetime, timedelta
from collections import defaultdict
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from socketio import AsyncServer

from app.db import get_db
from app.models import Log, ThreatAlert, BlacklistedIP
from app.log_parser import LogParser
from app.threat_detector import detector
from pydantic import BaseModel
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
import socketio

templates = Jinja2Templates(directory="templates")

router = APIRouter()
# Initialize an async Socket.IO server (used to replace Flask-SocketIO)
sio = socketio.AsyncServer(
    async_mode="asgi",
    cors_allowed_origins="*"
)

import socketio

# Ensure cors_allowed_origins is explicitly defined
sio = socketio.AsyncServer(
    async_mode="asgi",
    cors_allowed_origins="*"
)

# Pydantic schemas for request body validation
class LogIngestRequest(BaseModel):
    log: str
    format: Optional[str] = "auto"

class PfsenseIngestRequest(BaseModel):
    log: str

class BlacklistRequest(BaseModel):
    ip_address: str
    reason: Optional[str] = "Manual addition"


async def process_and_store_log(db: Session, raw_log: str, log_format: str):
    blacklisted_ips = [ip[0] for ip in db.query(BlacklistedIP.ip_address).all()]
    detector.set_blacklisted_ips(blacklisted_ips)

    parsed = LogParser.parse(raw_log, log_format)
    
    log_entry = Log(
        timestamp=parsed["timestamp"],
        source_ip=parsed["source_ip"],
        destination_ip=parsed["destination_ip"],
        event_type=parsed["event_type"],
        severity=parsed["severity"],
        raw_message=parsed["raw_message"],
        parsed_data=parsed["parsed_data"]
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)

    log_payload = {
        "id": log_entry.id,
        "timestamp": log_entry.timestamp.isoformat(),
        "source_ip": str(log_entry.source_ip) if log_entry.source_ip else None,
        "destination_ip": str(log_entry.destination_ip) if log_entry.destination_ip else None,
        "event_type": log_entry.event_type,
        "severity": log_entry.severity,
        "raw_message": log_entry.raw_message
    }
    await sio.emit("new_log", log_payload, namespace="/ws/logs")

    threat = detector.analyze_log(parsed)
    if threat:
        alert = ThreatAlert(
            log_id=log_entry.id,
            threat_type=threat["threat_type"],
            threat_score=threat["threat_score"],
            severity=threat["severity"],
            description=threat["description"]
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)

        alert_payload = {
            "id": alert.id,
            "log_id": alert.log_id,
            "threat_type": alert.threat_type,
            "threat_score": float(alert.threat_score),
            "severity": alert.severity,
            "description": alert.description,
            "source_ip": str(log_entry.source_ip) if log_entry.source_ip else None,
            "created_at": alert.created_at.isoformat()
        }
        await sio.emit("threat_alert", alert_payload, namespace="/ws/logs")

    return log_entry


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "page.html", {"request": request})

@router.get("/api/dashboard/stats")
async def get_dashboard_stats(db: Session = Depends(get_db)):
    total_logs = db.query(Log).count()
    active_threats = db.query(ThreatAlert).filter(ThreatAlert.is_resolved == False).count()
    critical_alerts = db.query(ThreatAlert).filter(ThreatAlert.severity == "Critical").count()
    blacklisted_ips = db.query(BlacklistedIP).count()

    return f"Total Logs: {total_logs} | Active Threats: {active_threats} | Critical Alerts: {critical_alerts} | Blacklisted IPs: {blacklisted_ips}"

@router.post("/api/ingest/log", status_code=status.HTTP_201_CREATED)
async def ingest_log(payload: LogIngestRequest, db: Session = Depends(get_db)):
    log_entry = await process_and_store_log(db, payload.log, payload.format or "auto")
    return {"status": "success", "log_id": log_entry.id}


@router.post("/api/ingest/pfsense", status_code=status.HTTP_201_CREATED)
async def ingest_pfsense(payload: PfsenseIngestRequest, db: Session = Depends(get_db)):
    log_entry = await process_and_store_log(db, payload.log, "pfsense")
    return {"status": "success", "log_id": log_entry.id}


@router.get("/api/logs/recent")
async def get_recent_logs(limit: int = Query(50, ge=1), db: Session = Depends(get_db)):
    logs = db.query(Log).order_by(desc(Log.timestamp)).limit(limit).all()
    return [{
        "id": l.id,
        "timestamp": l.timestamp.isoformat(),
        "source_ip": str(l.source_ip) if l.source_ip else None,
        "destination_ip": str(l.destination_ip) if l.destination_ip else None,
        "event_type": l.event_type,
        "severity": l.severity,
        "raw_message": l.raw_message
    } for l in logs]


@router.get("/api/threats")
async def get_threats(
    severity: Optional[str] = None,
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    db: Session = Depends(get_db)
):
    query = db.query(ThreatAlert)
    if severity:
        query = query.filter(ThreatAlert.severity == severity)
    if from_date:
        query = query.filter(ThreatAlert.created_at >= datetime.fromisoformat(from_date))
    if to_date:
        query = query.filter(ThreatAlert.created_at <= datetime.fromisoformat(to_date))

    threats = query.order_by(desc(ThreatAlert.created_at)).all()
    return [{
        "id": t.id,
        "log_id": t.log_id,
        "threat_type": t.threat_type,
        "threat_score": float(t.threat_score) if t.threat_score else 0,
        "severity": t.severity,
        "description": t.description,
        "is_resolved": t.is_resolved,
        "created_at": t.created_at.isoformat()
    } for t in threats]


@router.get("/api/threats/stats")
async def get_threat_stats(db: Session = Depends(get_db)):
    sev_res = db.query(ThreatAlert.severity, func.count(ThreatAlert.id)).group_by(ThreatAlert.severity).all()
    type_res = db.query(ThreatAlert.threat_type, func.count(ThreatAlert.id)).group_by(ThreatAlert.threat_type).all()
    
    return {
        "by_severity": dict(sev_res),
        "by_type": dict(type_res)
    }


@router.get("/api/threats/{threat_id}")
async def get_threat_detail(threat_id: int, db: Session = Depends(get_db)):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat alert not found")
    return {
        "id": alert.id,
        "log_id": alert.log_id,
        "threat_type": alert.threat_type,
        "threat_score": float(alert.threat_score) if alert.threat_score else 0,
        "severity": alert.severity,
        "description": alert.description,
        "is_resolved": alert.is_resolved,
        "created_at": alert.created_at.isoformat()
    }


@router.post("/api/threats/{threat_id}/resolve")
async def resolve_threat(threat_id: int, db: Session = Depends(get_db)):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat alert not found")
    alert.is_resolved = True
    db.commit()
    return {"status": "resolved", "threat_id": threat_id}


@router.get("/api/analytics/timeline")
async def get_timeline(range_hours: int = Query(24, alias="range", ge=1), db: Session = Depends(get_db)):
    since = datetime.utcnow() - timedelta(hours=range_hours)

    logs = db.query(Log).filter(Log.timestamp >= since).all()
    threats = db.query(ThreatAlert).filter(ThreatAlert.created_at >= since).all()

    timeline = defaultdict(lambda: {"events": 0, "threats": 0})
    for l in logs:
        key = l.timestamp.strftime("%Y-%m-%d %H:00")
        timeline[key]["events"] += 1

    for t in threats:
        key = t.created_at.strftime("%Y-%m-%d %H:00")
        timeline[key]["threats"] += 1

    return [{"timestamp": k, "events": v["events"], "threats": v["threats"]} for k, v in sorted(timeline.items())]


@router.get("/api/analytics/top-sources")
async def get_top_sources(db: Session = Depends(get_db)):
    top = db.query(Log.source_ip, func.count(Log.id).label('count'))\
        .filter(Log.source_ip.isnot(None))\
        .group_by(Log.source_ip)\
        .order_by(desc('count'))\
        .limit(10).all()
    return [{"ip": str(r[0]), "count": r[1]} for r in top]


@router.get("/api/ip/{ip_address}/info")
async def get_ip_info(ip_address: str, db: Session = Depends(get_db)):
    log_count = db.query(Log).filter(Log.source_ip == ip_address).count()
    is_blacklisted = db.query(BlacklistedIP).filter(BlacklistedIP.ip_address == ip_address).first() is not None

    return {
        "ip_address": ip_address,
        "total_events": log_count,
        "is_blacklisted": is_blacklisted
    }


@router.post("/api/ip/blacklist", status_code=status.HTTP_201_CREATED)
async def blacklist_ip(payload: BlacklistRequest, db: Session = Depends(get_db)):
    bl = BlacklistedIP(ip_address=payload.ip_address, reason=payload.reason)
    db.add(bl)
    db.commit()
    return {"status": "blacklisted", "ip": payload.ip_address}


@router.get("/api/pfsense/firewall-rules")
async def get_firewall_rules(db: Session = Depends(get_db)):
    logs = db.query(Log).filter(Log.event_type.in_(["firewall_block", "firewall_pass"])).all()
    rule_counts = defaultdict(int)
    for log in logs:
        rule = log.parsed_data.get("rule_number", "default") if log.parsed_data else "default"
        rule_counts[rule] += 1
        
    return [{"rule_number": k, "count": v} for k, v in rule_counts.items()]