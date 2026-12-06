// Pure date helpers shared by app.js (loaded first as a classic script) and the Node tests.
const kstToday = () => new Intl.DateTimeFormat('en-CA', {timeZone:'Asia/Seoul', year:'numeric', month:'2-digit', day:'2-digit'}).format(new Date());
// Days until the CISA remediation deadline (negative when overdue); null when CISA gave none.
const kevDueDays = (item, today = kstToday()) => item.kev === true && /^\d{4}-\d{2}-\d{2}$/.test(item.kevDue || '')
  ? Math.round((Date.parse(item.kevDue) - Date.parse(today)) / 86400000) : null;
const kevDueLabel = (days) => days < 0 ? `기한 ${-days}일 지남` : days === 0 ? '오늘 기한' : `기한 D-${days}`;

// Vendor scheduled security releases, from each vendor's published cadence rule (dates in the vendor's local time).
const patchSchedules = [
  {vendor:'Microsoft', name:'패치 화요일', months:null, week:2, weekday:2, note:'미국 태평양 시간 오전 10시 · 한국 시간 수요일 새벽',
    url:'https://msrc.microsoft.com/update-guide/releaseNote'},
  {vendor:'SAP', name:'Security Patch Day', months:null, week:2, weekday:2, note:'매월 둘째 화요일',
    url:'https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html'},
  {vendor:'Oracle', name:'Critical Patch Update', months:[0, 3, 6, 9], week:3, weekday:2, note:'1·4·7·10월 셋째 화요일',
    url:'https://www.oracle.com/security-alerts/'},
];

function nthWeekday(year, month, week, weekday) {
  const first = new Date(Date.UTC(year, month, 1)).getUTCDay();
  return new Date(Date.UTC(year, month, 1 + (weekday - first + 7) % 7 + (week - 1) * 7));
}

function upcomingPatchDays(today = kstToday(), horizon = 45) {
  const start = Date.parse(today);
  const [year, month] = today.split('-').map(Number);
  const days = [];
  for (const schedule of patchSchedules) {
    for (let offset = 0; offset < 4; offset++) {
      const target = new Date(Date.UTC(year, month - 1 + offset, 1));
      if (schedule.months && !schedule.months.includes(target.getUTCMonth())) continue;
      const day = nthWeekday(target.getUTCFullYear(), target.getUTCMonth(), schedule.week, schedule.weekday);
      const diff = Math.round((day - start) / 86400000);
      if (diff >= 0 && diff <= horizon) { days.push({...schedule, date:day.toISOString().slice(0, 10), diff}); break; }
    }
  }
  return days.sort((a, b) => a.diff - b.diff || a.vendor.localeCompare(b.vendor));
}

if (typeof module === 'object') module.exports = {kstToday, kevDueDays, kevDueLabel, nthWeekday, upcomingPatchDays};
