"""Decide whether the morning Pages refresh needs its one scheduled fallback."""

import argparse
import datetime as dt
import json
import os
from urllib.request import Request, urlopen

KST = dt.timezone(dt.timedelta(hours=9))
FRESH_AFTER = dt.time(6, 17)
FALLBACK_START = dt.time(7, 35)
BRIEFING_START = dt.time(8)
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024


def read_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Missing snapshot timestamp")
    stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Snapshot timestamp has no timezone")
    return stamp.astimezone(KST)


def qualifies(snapshot, now):
    local_now = now.astimezone(KST)
    if not isinstance(snapshot, dict):
        raise ValueError("Invalid snapshot")
    collection = snapshot.get("collection")
    if not isinstance(collection, dict):
        raise ValueError("Missing collection metadata")
    state = collection.get("state")
    blocked = collection.get("blockedSources")
    if state not in {"complete", "degraded"} or not isinstance(blocked, list):
        raise ValueError("Invalid collection status")
    if (state == "complete") != (not blocked):
        raise ValueError("Inconsistent collection status")
    updated = read_timestamp(snapshot.get("updatedAt"))
    if updated > local_now:
        raise ValueError("Snapshot timestamp is in the future")
    if state != "complete":
        return False
    return updated >= dt.datetime.combine(local_now.date(), FRESH_AFTER, KST)


def load_published(url):
    request = Request(url, headers={"Cache-Control": "no-cache", "Accept": "application/json"})
    with urlopen(request, timeout=15) as response:
        content = response.read(MAX_SNAPSHOT_BYTES + 1)
    if len(content) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Snapshot exceeds size limit")
    return json.loads(content)


def preflight(loader, now, *, attempt):
    local_time = now.astimezone(KST).time()
    if attempt != 1 or not FALLBACK_START <= local_time < BRIEFING_START:
        return False, "outside fallback window or a rerun"
    try:
        current = qualifies(loader(), now)
    except (OSError, ValueError):
        return False, "published snapshot could not be verified; leaving regular refresh in charge"
    if current:
        return False, "qualifying morning snapshot already available"
    return True, "published snapshot is stale or degraded"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("preflight", "verify"))
    parser.add_argument("source")
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    if args.mode == "preflight":
        refresh, reason = preflight(
            lambda: load_published(args.source), now, attempt=int(os.environ["GITHUB_RUN_ATTEMPT"])
        )
        print(reason)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"refresh={str(refresh).lower()}\n")
        return
    with open(args.source, encoding="utf-8") as file:
        snapshot = json.load(file)
    if not qualifies(snapshot, now):
        raise SystemExit("Fallback did not produce a qualifying snapshot; not publishing")


if __name__ == "__main__":
    main()
