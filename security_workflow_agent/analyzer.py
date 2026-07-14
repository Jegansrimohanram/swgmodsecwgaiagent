import re
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

import paramiko

from .config import Settings


def _capture(pattern: str, line: str) -> str:
    match = re.search(pattern, line)
    return match.group(1) if match else ""


def collect_events(settings: Settings) -> tuple[datetime, datetime, list[dict[str, Any]]]:
    if not settings.ssh_password:
        raise RuntimeError("SSH_PASSWORD is not configured")
    if not re.fullmatch(r"[A-Za-z0-9_]+", settings.mongodb_database) or not re.fullmatch(r"[A-Za-z0-9_]+", settings.mongodb_collection):
        raise ValueError("Database and collection names must be simple MongoDB identifiers")
    collections = [x.strip() for x in settings.mongodb_collections.split(",") if x.strip()]
    if not all(re.fullmatch(r"[A-Za-z0-9_]+", x) for x in collections):
        raise ValueError("Collection names must be simple MongoDB identifiers")
    names = json.dumps(collections)
    js = ("const names=" + names + "; let end=null; for(const name of names){const x=db[name].find({TimeStamps:{$exists:true}}).sort({TimeStamps:-1}).limit(1).next(); if(x&&x.TimeStamps&&(!end||x.TimeStamps>end))end=x.TimeStamps;} "
          "if(!end){print(JSON.stringify({events:[]}));}else{const s=new Date(end-" + str(settings.analysis_hours * 3600000) + "); let events=[]; for(const name of names){const a=db[name].find({TimeStamps:{$gte:s,$lte:end}}).sort({TimeStamps:1}).limit(" + str(settings.max_documents) + ").toArray(); events.push(...a.map(x=>({timestamp:x.TimeStamps.toISOString(),log_line:x.log_line||JSON.stringify(x),collection:name})));} events.sort((a,b)=>a.timestamp.localeCompare(b.timestamp)); print(JSON.stringify({start:s.toISOString(),end:end.toISOString(),events}));}")
    # The remote command is interpreted by a shell; escape MongoDB's $gte/$lte
    # operators so the shell cannot expand them before mongosh receives them.
    command = "mongosh --quiet " + settings.mongodb_database + " --eval " + json.dumps(js).replace("$", "\\$")
    client = paramiko.SSHClient(); client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(settings.ssh_host, port=settings.ssh_port, username=settings.ssh_user, password=settings.ssh_password, timeout=15, look_for_keys=False, allow_agent=False)
        _, stdout, stderr = client.exec_command(command, timeout=120)
        raw = stdout.read().decode().strip(); error = stderr.read().decode().strip()
        if not raw:
            raise RuntimeError(error or "Remote mongosh returned no output")
        payload = json.loads(raw.splitlines()[-1])
        end = datetime.fromisoformat(payload.get("end", datetime.now(timezone.utc).isoformat()).replace("Z", "+00:00"))
        start = datetime.fromisoformat(payload.get("start", (end - timedelta(hours=settings.analysis_hours)).isoformat()).replace("Z", "+00:00"))
        return start, end, [{"timestamp": datetime.fromisoformat(x["timestamp"].replace("Z", "+00:00")), "log_line": x.get("log_line", ""), "collection": x.get("collection", "")} for x in payload.get("events", [])]
    finally:
        client.close()


def analyze_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    rules, messages, hosts, paths, sources, actions, statuses, collections = Counter(), Counter(), Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    parsed = []
    for event in events:
        line = event["log_line"]
        collections[event.get("collection", "unknown")] += 1
        rule = _capture(r'\[id "(\d+)"\]', line)
        message = _capture(r'\[msg "([^"]+)"\]', line)
        host = _capture(r'\[hostname "([^"]+)"\]', line) or _capture(r'host: "([^"]+)"', line)
        path = _capture(r'\[uri "([^"]+)"\]', line) or _capture(r'request: "[A-Z]+ ([^ ]+)', line)
        source = _capture(r'client: ([0-9a-fA-F:.]+)', line)
        status = _capture(r'Access denied with code (\d+)', line) or _capture(r'\s(\d{3})\s', line)
        phase = _capture(r'\(phase (\d+)\)', line)
        rules[rule] += bool(rule); messages[message] += bool(message); hosts[host] += bool(host); paths[path] += bool(path); sources[source] += bool(source); statuses[status] += bool(status)
        parsed.append({"timestamp": event["timestamp"].isoformat() if hasattr(event["timestamp"], "isoformat") else str(event["timestamp"]), "rule": rule, "message": message, "host": host, "path": path, "source": source, "status": status, "phase": phase})
    denied = sum("Access denied" in e["log_line"] for e in events)
    anomaly = sum(e["rule"] == "949110" for e in parsed)
    multipart = sum(e["rule"] == "200003" for e in parsed)
    bot_blocks = sum(e["rule"] == "999994" for e in parsed)
    risk = "high" if anomaly or multipart else ("moderate" if bot_blocks else "low")
    return {"event_count": len(events), "denied_count": denied, "bot_blocks": bot_blocks, "anomaly_events": anomaly, "multipart_events": multipart, "risk": risk, "rules": rules, "messages": messages, "hosts": hosts, "paths": paths, "sources": sources, "statuses": statuses, "collections": collections, "events": parsed}
