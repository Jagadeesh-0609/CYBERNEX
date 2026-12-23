"""Explicit local file hash observations, not process execution or malware verdicts."""
import re

from sqlalchemy import and_
from app.models import SecurityEvent

CHANNEL = "CYBERNEX/File"
PROVIDER = "CYBERNEX-FileHash"
EVENT_ID = 65002
MAX_BYTES = 100 * 1024 * 1024
HASH = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
SIZE = re.compile(r"(?:0|[1-9][0-9]{0,8})", re.ASCII)
METHOD = "explicit-local-file"


def normalize_sha256(value):
    if isinstance(value, str) and HASH.fullmatch(value.strip()):
        return value.strip().lower()
    return None


def file_filter():
    e = SecurityEvent
    return and_(e.channel == CHANNEL, e.provider == PROVIDER, e.event_id == EVENT_ID)


def is_file_event(event):
    return (event.channel, event.provider, event.event_id) == (CHANNEL, PROVIDER, EVENT_ID)


def validate_fields(data):
    if not isinstance(data, dict) or set(data) != {"Sha256","FileName","SizeBytes","CollectionMethod"}:
        raise ValueError("Unexpected file observation fields")
    digest = normalize_sha256(data["Sha256"])
    name = data["FileName"]
    size = data["SizeBytes"]
    if not digest or not isinstance(name, str) or not 1 <= len(name) <= 255 or name in (".","..") or any(
            c in '<>:"/\\|?*' or ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("Invalid hash or file basename")
    if not isinstance(size, str) or not SIZE.fullmatch(size) or int(size) > MAX_BYTES:
        raise ValueError("Invalid file size")
    if data["CollectionMethod"] != METHOD:
        raise ValueError("Invalid collection method")
    return dict(Sha256=digest, FileName=name, SizeBytes=size, CollectionMethod=METHOD)
