#!/usr/bin/env python3
"""Send deduplicated Microsoft Teams alerts after each collection run.

Inputs: data.json and kev-catalog.json written by collect.py.
State:  .feed-cache/alerts-state.json (KEV baseline + hashed keys of alerts already accepted).
Env:    TEAMS_WEBHOOK_URL  Teams Workflows "webhook request received" URL (no URL: dry run, nothing marked sent)
        WATCH_PRODUCTS     private watch terms, one per line or comma separated (never logged or stored)
        DASHBOARD_URL      public dashboard base URL for CVE links

The repository and its Actions logs are public, so this script never prints watch terms
or which CVEs matched them, and stores only hashes of sent alert keys.
"""
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import urllib.request as http

ROOT = pathlib.Path(__file__).resolve().parent
STATE = ROOT / '.feed-cache' / 'alerts-state.json'
DUE_SOON_DAYS = (3, 0)  # remind once at D-3 and once on the CISA due date
KEEP_SENT_DAYS = 90
MAX_ITEMS = 15
KST = dt.timezone(dt.timedelta(hours=9))


def load(path, default):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()[:24]


def watch_terms(raw):
    return [term.strip().lower() for term in re.split(r'[\n,]', raw or '') if len(term.strip()) >= 3]


def kev_events(catalog, baseline, today):
    """New listings, ransomware-use transitions, due-date changes and due-date reminders."""
    events = []
    for cve_id, row in catalog.items():
        name = f"{row.get('vendorProject') or ''} {row.get('product') or ''}".strip()
        title = row.get('vulnerabilityName') or name
        due = row.get('dueDate') or ''
        ransomware = row.get('knownRansomwareCampaignUse') == 'Known'
        before = baseline.get(cve_id)
        base = dict(id=cve_id, title=title, due=due, ransomware=ransomware)
        if before is None:
            events.append({**base, 'kind': 'kev-new', 'key': f'kev-new:{cve_id}'})
        else:
            if ransomware and before.get('knownRansomwareCampaignUse') != 'Known':
                events.append({**base, 'kind': 'kev-ransomware', 'key': f'kev-ransomware:{cve_id}'})
            if due and before.get('dueDate') and due != before.get('dueDate'):
                events.append({**base, 'kind': 'kev-due-changed', 'key': f'kev-due-changed:{cve_id}:{due}',
                               'previousDue': before.get('dueDate')})
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', due):
            days = (dt.date.fromisoformat(due) - today).days
            for threshold in DUE_SOON_DAYS:
                if days == threshold:
                    events.append({**base, 'kind': 'kev-due', 'days': days, 'key': f'kev-due:{cve_id}:{due}:{threshold}'})
    return events


def watched_events(snapshot, terms):
    if not terms:
        return []
    by_id = {item['id']: item for item in snapshot.get('cves', [])}
    events = []
    for event in snapshot.get('history', []):
        item = by_id.get(event.get('id'))
        if not item:
            continue
        text = f"{item.get('product') or ''} {item.get('title') or ''}".lower()
        if any(term in text for term in terms):
            events.append(dict(kind='watch', type=event.get('type'), id=item['id'], title=item.get('title') or item['id'],
                               due=item.get('kevDue') or '', ransomware=bool(item.get('kevRansomware')),
                               key=f"watch:{event.get('type')}:{item['id']}:{event.get('at')}"))
    return events


def health_events(snapshot, previous):
    """Alert once when collection degrades and once when it recovers."""
    blocked = sorted((snapshot.get('collection') or {}).get('blockedSources') or [])
    if blocked and blocked != previous:
        return [dict(kind='health-degraded', sources=blocked, key=f"health:{','.join(blocked)}:{snapshot.get('updatedAt')}")]
    if not blocked and previous:
        return [dict(kind='health-recovered', sources=previous, key=f"health-ok:{snapshot.get('updatedAt')}")]
    return []


LABELS = {
    'kev-new': 'KEV 신규 등재', 'kev-ransomware': '랜섬웨어 악용 확인', 'kev-due-changed': 'CISA 조치 기한 변경',
    'kev-due': 'CISA 조치 기한 임박', 'watch': '관심 제품',
}
WATCH_TYPES = {'published': '신규 공개', 'kev': 'KEV 등재', 'remediation': '패치·완화 정보 변경'}


def line(event):
    label = LABELS[event['kind']]
    if event['kind'] == 'watch':
        label += f" · {WATCH_TYPES.get(event['type'], event['type'])}"
    if event['kind'] == 'kev-due':
        label += ' · 오늘' if event['days'] == 0 else f" · D-{event['days']}"
    extra = []
    if event['kind'] == 'kev-due-changed':
        extra.append(f"{event['previousDue']} → {event['due']}")
    elif event.get('due'):
        extra.append(f"CISA 기한 {event['due']}")
    if event.get('ransomware') and event['kind'] != 'kev-ransomware':
        extra.append('랜섬웨어 악용')
    return label, ' · '.join(extra)


def card(events, dashboard):
    body = [{'type': 'TextBlock', 'size': 'Medium', 'weight': 'Bolder', 'wrap': True,
             'text': f'Security Insight 알림 {len(events)}건'}]
    for event in events[:MAX_ITEMS]:
        if event['kind'].startswith('health'):
            text = ('**수집 일부 실패** · ' if event['kind'] == 'health-degraded' else '**수집 복구** · ') + ', '.join(event['sources'])
            body.append({'type': 'TextBlock', 'wrap': True, 'separator': True, 'text': text})
            continue
        label, extra = line(event)
        link = f"{dashboard.rstrip('/')}/?cve={event['id']}" if dashboard else f"https://nvd.nist.gov/vuln/detail/{event['id']}"
        body.append({'type': 'TextBlock', 'wrap': True, 'separator': True,
                     'text': f"**{label}** · [{event['id']}]({link})" + (f' · {extra}' if extra else '')})
        body.append({'type': 'TextBlock', 'wrap': True, 'isSubtle': True, 'spacing': 'None', 'text': event['title'][:200]})
    if len(events) > MAX_ITEMS:
        body.append({'type': 'TextBlock', 'wrap': True, 'isSubtle': True, 'text': f'외 {len(events) - MAX_ITEMS}건은 대시보드에서 확인하세요.'})
    body.append({'type': 'TextBlock', 'wrap': True, 'isSubtle': True, 'size': 'Small',
                 'text': '조치 기한은 CISA KEV 기준이며 사내 기한과 다를 수 있습니다.'})
    return {'type': 'message', 'attachments': [{
        'contentType': 'application/vnd.microsoft.card.adaptive',
        'content': {'$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard',
                    'version': '1.4', 'msteams': {'width': 'Full'}, 'body': body}}]}


def post(url, payload):
    request = http.Request(url, data=json.dumps(payload, ensure_ascii=False).encode(),
                           headers={'Content-Type': 'application/json'}, method='POST')
    with http.urlopen(request, timeout=20) as response:
        return 200 <= response.status < 300


def run(env=os.environ, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    today = now.astimezone(KST).date()
    snapshot = load(ROOT / 'data.json', {})
    catalog = load(ROOT / 'kev-catalog.json', None)
    state = load(STATE, {})
    sent = state.get('sent', {})
    kev_ok = ((snapshot.get('sources') or {}).get('CISA KEV') or {}).get('state') == 'ok' and catalog is not None
    events = health_events(snapshot, state.get('blockedSources', []))
    next_state = {'blockedSources': sorted((snapshot.get('collection') or {}).get('blockedSources') or [])}
    if kev_ok:
        if state.get('kevBaseline'):
            events += kev_events(catalog, state['kevBaseline'], today)
        else:
            print('alerts: first run, KEV baseline initialised without alerts')
        next_state['kevBaseline'] = {key: {'dueDate': row.get('dueDate'), 'knownRansomwareCampaignUse': row.get('knownRansomwareCampaignUse')}
                                     for key, row in catalog.items()}
    else:
        print('alerts: KEV catalog not refreshed this run, KEV change detection skipped')
    events += watched_events(snapshot, watch_terms(env.get('WATCH_PRODUCTS')))
    pending = [event for event in events if digest(event['key']) not in sent]
    # health first, then the most actionable KEV items
    order = ['health-degraded', 'health-recovered', 'kev-ransomware', 'kev-due', 'kev-new', 'kev-due-changed', 'watch']
    pending.sort(key=lambda event: (order.index(event['kind']), event.get('id', '')))
    counts = {kind: sum(event['kind'] == kind for event in pending) for kind in order}
    print('alerts: pending', {kind: count for kind, count in counts.items() if count})
    url = env.get('TEAMS_WEBHOOK_URL', '').strip()
    delivered = False
    if pending and url:
        try:
            delivered = post(url, card(pending, env.get('DASHBOARD_URL', '')))
        except Exception as error:  # noqa: BLE001 - keep the run green; unsent alerts retry next run
            print(f'alerts: Teams webhook failed ({type(error).__name__}); will retry next run')
    elif pending:
        print('alerts: TEAMS_WEBHOOK_URL not set, dry run only')
    # Advance baselines only when nothing is waiting on a failed send, so a failed webhook retries next run.
    # A dry run (no URL) also advances, so setting the URL later does not replay old changes.
    if delivered or not pending or not url:
        state.update(next_state)
    if delivered:
        stamp = now.isoformat()
        sent.update({digest(event['key']): stamp for event in pending})
        print(f'alerts: accepted by Teams webhook ({len(pending)})')
    cutoff = (now - dt.timedelta(days=KEEP_SENT_DAYS)).isoformat()
    state['sent'] = {key: stamp for key, stamp in sent.items() if stamp >= cutoff}
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, separators=(',', ':')) + '\n', encoding='utf-8')
    return pending, delivered


if __name__ == '__main__':
    run()
