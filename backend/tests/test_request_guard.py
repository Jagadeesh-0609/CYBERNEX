"""Focused defensive tests in the isolated API fixture; no live database writes."""
import asyncio
import json

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.request_guard import (
    BODY_LIMITS, DEFAULT_BODY_LIMIT, RequestGuard, SECURITY_HEADERS,
    body_limit, validation_summary
)
from app.models import SecurityEvent


def exercise(headers=(), data=(), path="/api/v1/auth/login", method="POST",
             timeout=1, disconnect=False, delay=0):
    calls, sent = [], []
    queue = iter(data)
    async def receive():
        if delay:
            await asyncio.sleep(delay)
        if disconnect:
            return {"type": "http.disconnect"}
        part, more = next(queue)
        return {"type": "http.request", "body": part, "more_body": more}
    async def send(msg):
        sent.append(msg)
    async def endpoint(scope, receive, send):
        calls.append(await receive())
        await send({"type":"http.response.start","status":200,"headers":[(b"cache-control",b"public")]})
        await send({"type":"http.response.body","body":b"ok"})
    scope = {"type":"http","path":path,"method":method,"headers":list(headers)}
    asyncio.run(RequestGuard(endpoint, body_timeout=timeout)(scope, receive, send))
    return calls, sent


JSON = (b"content-type", b"application/json")


@pytest.mark.parametrize("headers,status", [
    ([(b"content-length", b"8193")],413),
    ([(b"content-length", b"-1")],400),
    ([(b"content-length", b"2"),(b"content-length", b"2")],400),
    ([(b"content-length", b"2"),(b"transfer-encoding", b"chunked")],400),
    ([(b"content-encoding", b"gzip")],415),
    ([(b"authorization", b"Bearer a"),(b"authorization", b"Bearer b")],400),
    ([(b"x-cybernex-collector-key", b"a"),(b"x-cybernex-collector-key", b"b")],400),
])
def test_early_rejection(headers, status):
    calls, sent = exercise(headers)
    assert not calls and sent[0]["status"] == status
    assert dict(sent[0]["headers"])[b"cache-control"] == b"no-store"


def test_unknown_length_stream_is_bounded():
    calls, sent = exercise([JSON],[(b"x"*4096,True),(b"x"*4097,False)])
    assert not calls and sent[0]["status"] == 413


def test_exact_limit_and_replay():
    payload = b"x"*8192
    calls, sent = exercise([JSON,(b"content-length",b"8192")],[(payload[:4000],True),(payload[4000:],False)])
    assert calls[0]["body"] == payload
    assert sent[0]["status"] == 200
    assert dict(sent[0]["headers"])[b"cache-control"] == b"no-store"


@pytest.mark.parametrize("headers,data,method,status", [
    ([JSON,(b"content-length",b"3")],[(b"{}",False)],"POST",400),
    ([],[(b"{}",False)],"POST",415),
    ([(b"content-type",b"text/plain")],[(b"{}",False)],"POST",415),
    ([JSON],[(b"{}",False)],"GET",400),
    ([(b"content-type",b"application/json; charset=utf-8")],[(b"{}",False)],"POST",200),
    ([(b"content-type",b"application/problem+json")],[(b"{}",False)],"POST",200),
    ([],[(b"",False)],"POST",200)
])
def test_framing_and_media(headers,data,method,status):
    calls,sent=exercise(headers,data,method=method)
    assert sent[0]["status"] == status
    assert bool(calls) == (status == 200)


def test_timeout_and_disconnect():
    calls,sent=exercise([JSON],[(b"{}",False)],timeout=0.01,delay=0.05)
    assert not calls and sent[0]["status"]==408
    assert exercise(disconnect=True)==([],[])


def test_route_budgets():
    assert body_limit("/api/v1/auth/login")==8192
    assert body_limit("/api/v1/events/batch/")==8*1024*1024
    assert body_limit("/api/v1/network/ids/import")==1024*1024
    assert body_limit("/api/v1/threat-intelligence/import")==4*1024*1024
    assert body_limit("/api/v1/assets")==DEFAULT_BODY_LIMIT


def test_validation_summary_does_not_reflect_input():
    secret="CONFIDENTIAL_CALLER_FIELD"
    errors=[{"loc":("body","events",i,secret),"type":"string_type",
             "input":"secret value","ctx":{"danger":"secret context"}} for i in range(30)]
    result=validation_summary(errors)
    encoded=json.dumps(result)
    assert result["errors_truncated"] and len(result["errors"])==20
    assert "CONFIDENTIAL" not in encoded and "secret" not in encoded
    assert result["errors"][0]["location"]==["body"]


@pytest.mark.parametrize("path",["/","/api/v1/health/live","/api/v1/assets","/does-not-exist","/docs"])
def test_response_protections(path,soc_api):
    client,_=soc_api
    result=client.get(path)
    for key,value in SECURITY_HEADERS.items():
        assert result.headers[key]==value


def test_oversized_login_never_reaches_database(soc_api):
    client,_=soc_api
    response=client.post("/api/v1/auth/login",content=b"x"*8193,headers={"Content-Type":"application/json"})
    assert response.status_code==413
    assert response.json()=={"detail":"Request body exceeds the endpoint limit."}
    assert response.headers["cache-control"]=="no-store"


def test_collector_ingestion_and_wrong_role(soc_api, collector_factory, event_factory, headers_for):
    client,engine=soc_api
    registration,headers=collector_factory()
    data={"events":[event_factory(record_id=50)]}
    response=client.post("/api/v1/events/batch",json=data,headers=headers)
    assert response.status_code==200 and response.json()["accepted"]==1
    assert response.headers["cache-control"]=="no-store"
    response=client.post("/api/v1/events/batch",json=data,headers=headers_for("viewer"))
    assert response.status_code==401
    with Session(engine) as db:
        assert len(db.scalars(select(SecurityEvent)).all())==1


def test_controlled_validation_is_generic(soc_api,headers_for):
    client,_=soc_api
    confidential="SENSITIVE_TEST_DYNAMIC_FIELD"
    r=client.post("/api/v1/threat-intelligence/import",
                  json={"indicators":[] , confidential: "DO_NOT_ECHO"},headers=headers_for())
    assert r.status_code==422
    assert confidential not in r.text and "DO_NOT_ECHO" not in r.text
    assert r.json()["detail"]=="Invalid request data."
