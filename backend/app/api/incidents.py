"""Role-protected incident cases over recorded detection alerts."""
from datetime import timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import get_db, require_roles, UserView
from app.models import Incident, IncidentAlert, IncidentActivity, DetectionAlert, User, Role
from app.models.incident import now_utc
from app.api.alerts import render, eligible
from app.alert_origin import with_origins

router = APIRouter(prefix="/api/v1/incidents",tags=["Incidents"])
reader = require_roles("admin","analyst","viewer")
writer = require_roles("admin","analyst")
Severity = Literal["low","medium","high","critical"]
Status = Literal["open","investigating","resolved","closed"]
Key = Annotated[int, Field(strict=True, gt=0, le=9223372036854775807)]
Transitions = {"open":{"investigating"}, "investigating":{"resolved"}, "resolved":{"closed","investigating"}, "closed":{"investigating"}}

class NewIncident(BaseModel):
    model_config = ConfigDict(extra="forbid",str_strip_whitespace=True)
    title: str = Field(min_length=1,max_length=160)
    description: str = Field(min_length=1,max_length=2000)
    severity: Severity
    alert_ids: list[Key] = Field(min_length=1,max_length=50)

class IncidentAction(BaseModel):
    model_config = ConfigDict(extra="forbid",str_strip_whitespace=True)
    version: int = Field(strict=True,ge=0,le=2147483646)
    action: Literal["note","assign","status","severity","link"]
    note: str = Field(min_length=1,max_length=2000)
    owner_id: Key | None = None
    status: Status | None = None
    severity: Severity | None = None
    alert_ids: list[Key] | None = Field(default=None,min_length=1,max_length=50)

    @model_validator(mode="after")
    def fields(self):
        for action, field in (("assign","owner_id"),("status","status"),("severity","severity"),("link","alert_ids")):
            if (self.action == action) != (getattr(self,field) is not None):
                raise ValueError("Supply only the fields for the selected action")
        return self

def lookup(db, case_id):
    item = db.get(Incident,case_id)
    if item is None: raise HTTPException(404,"Incident not found.")
    return item

def state(case):
    return dict(status=case.status,severity=case.severity,owner_id=case.owner_id,version=case.version)

def view(case, count, owner):
    return dict(id=case.id,title=case.title,description=case.description,
        creator_id=case.creator_id,owner_name=owner,alert_count=count,
        created_at=case.created_at.replace(tzinfo=timezone.utc),
        updated_at=case.updated_at.replace(tzinfo=timezone.utc),**state(case))

def linked(db, case_id):
    return list(db.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id==case_id).order_by(IncidentAlert.alert_id)))

def validate_links(db, ids, existing=0):
    if len(set(ids)) != len(ids):
        raise HTTPException(422,"Duplicate alert IDs.")
    if existing+len(ids)>50: raise HTTPException(422,"At most 50 alerts per incident.")
    if len(list(db.scalars(select(DetectionAlert.id).where(DetectionAlert.id.in_(ids))))) != len(ids):
        raise HTTPException(422,"One or more alerts do not exist.")
    if db.scalar(select(IncidentAlert.alert_id).where(IncidentAlert.alert_id.in_(ids)).limit(1)) is not None:
        raise HTTPException(409,"One or more alerts are already linked to an incident.")

def audit(db,case_id,actor,version,action,before,after,note=None):
    db.add(IncidentActivity(incident_id=case_id,actor_id=actor,version=version,action=action,
        before_state=before,after_state=after,note=note))

def commit(db):
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"Incident or alert link changed. Refresh before retrying.")

@router.get("")
def list_cases(status: Status|None=None,severity:Severity|None=None,
    offset:int=Query(0,ge=0),limit:int=Query(50,ge=1,le=100),
    user:UserView=Depends(reader),db:Session=Depends(get_db)):
    count=select(func.count(IncidentAlert.alert_id)).where(IncidentAlert.incident_id==Incident.id).correlate(Incident).scalar_subquery()
    q=select(Incident,count,User.full_name).join(User,User.id==Incident.owner_id)
    if status: q=q.where(Incident.status==status)
    if severity: q=q.where(Incident.severity==severity)
    return [view(c,n,name) for c,n,name in db.execute(q.order_by(Incident.updated_at.desc(),Incident.id.desc()).offset(offset).limit(limit))]

@router.post("",status_code=201)
def create_case(data:NewIncident,user:UserView=Depends(writer),db:Session=Depends(get_db)):
    validate_links(db,data.alert_ids)
    case=Incident(title=data.title,description=data.description,severity=data.severity,status="open",
        owner_id=user.id,creator_id=user.id,version=0)
    db.add(case);db.flush()
    for alert in data.alert_ids: db.add(IncidentAlert(incident_id=case.id,alert_id=alert))
    audit(db,case.id,user.id,0,"create",None,state(case)|{"alert_ids":sorted(data.alert_ids)})
    result=view(case,len(data.alert_ids),user.full_name)
    commit(db)
    return result

@router.get("/{case_id}")
def case_detail(case_id:int,user:UserView=Depends(reader),db:Session=Depends(get_db)):
    case=lookup(db,case_id); ids=linked(db,case_id)
    records=db.scalars(select(DetectionAlert).where(DetectionAlert.id.in_(ids)).order_by(DetectionAlert.id))
    owner=db.get(User,case.owner_id)
    return view(case,len(ids),owner.full_name)|{"alerts":with_origins(db,records,render)}

@router.get("/{case_id}/history")
def history(case_id:int,offset:int=Query(0,ge=0),limit:int=Query(50,ge=1,le=100),
    user:UserView=Depends(reader),db:Session=Depends(get_db)):
    lookup(db,case_id)
    q=select(IncidentActivity,User.full_name).join(User,User.id==IncidentActivity.actor_id).where(
      IncidentActivity.incident_id==case_id).order_by(IncidentActivity.version.desc()).offset(offset).limit(limit)
    return [dict(version=a.version,actor_id=a.actor_id,actor_name=name,action=a.action,note=a.note,
        before=a.before_state,after=a.after_state,occurred_at=a.occurred_at.replace(tzinfo=timezone.utc))
        for a,name in db.execute(q)]

@router.post("/{case_id}/actions")
def act(case_id:int,data:IncidentAction,user:UserView=Depends(writer),db:Session=Depends(get_db)):
    case=lookup(db,case_id)
    if user.role!="admin" and case.owner_id!=user.id: raise HTTPException(403,"Only the owner or an administrator can manage this case.")
    if data.action=="assign" and user.role!="admin": raise HTTPException(403,"Only administrators can reassign cases.")
    if case.version!=data.version: raise HTTPException(409,"Incident changed. Refresh first.")
    ids=linked(db,case_id);before=state(case)|{"alert_ids":ids};after=before.copy()
    if case.status=="closed" and data.action not in ("note","status"):
        raise HTTPException(409,"Reopen the incident before changing access or links.")
    if data.action=="status":
        if data.status not in Transitions[case.status]: raise HTTPException(409,"Invalid incident transition.")
        after["status"]=data.status
    elif data.action=="severity": after["severity"]=data.severity
    elif data.action=="assign":
        if db.execute(eligible().where(User.id==data.owner_id)).first() is None:
            raise HTTPException(422,"Select an active analyst or administrator.")
        after["owner_id"]=data.owner_id
    elif data.action=="link":
        validate_links(db,data.alert_ids,len(ids))
        after["alert_ids"]=sorted(ids+data.alert_ids)
    if after==before and data.action!="note": raise HTTPException(409,"No change requested.")
    after["version"]+=1
    fields={key:val for key,val in after.items() if key!="alert_ids"}
    ts=now_utc()
    change=db.execute(update(Incident).where(Incident.id==case_id,Incident.version==data.version)
        .values(**fields,updated_at=ts).execution_options(synchronize_session=False))
    if change.rowcount!=1:
        db.rollback();raise HTTPException(409,"Incident changed. Refresh first.")
    if data.action=="link":
        for alert in data.alert_ids: db.add(IncidentAlert(incident_id=case_id,alert_id=alert))
    audit(db,case_id,user.id,after["version"],data.action,before,after,data.note)
    commit(db)
    return {"id":case_id,"version":after["version"]}
