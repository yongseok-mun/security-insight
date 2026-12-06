const assert = require('node:assert/strict');
const test = require('node:test');
const {kevDueDays, kevDueLabel, nthWeekday, upcomingPatchDays} = require('../lib.js');

test('CISA due days and labels', () => {
  const kev = (kevDue) => ({kev: true, kevDue});
  assert.equal(kevDueDays(kev('2026-12-10'), '2026-12-07'), 3);
  assert.equal(kevDueDays(kev('2026-12-07'), '2026-12-07'), 0);
  assert.equal(kevDueDays(kev('2026-12-01'), '2026-12-07'), -6);
  assert.equal(kevDueDays({kev: false, kevDue: '2026-12-10'}, '2026-12-07'), null);
  assert.equal(kevDueDays(kev('soon'), '2026-12-07'), null);
  assert.deepEqual([3, 0, -6].map(kevDueLabel), ['기한 D-3', '오늘 기한', '기한 6일 지남']);
});

test('nth weekday of a month', () => {
  assert.equal(nthWeekday(2026, 11, 2, 2).toISOString().slice(0, 10), '2026-12-08'); // 2nd Tuesday, Dec 2026
  assert.equal(nthWeekday(2027, 0, 3, 2).toISOString().slice(0, 10), '2027-01-19'); // 3rd Tuesday, Jan 2027
  assert.equal(nthWeekday(2027, 3, 2, 2).toISOString().slice(0, 10), '2027-04-13'); // month starting Thursday
});

test('upcoming patch days', () => {
  const days = (today, horizon) => upcomingPatchDays(today, horizon).map(({vendor, date, diff}) => `${vendor} ${date} ${diff}`);
  assert.deepEqual(days('2026-12-07', 45), ['Microsoft 2026-12-08 1', 'SAP 2026-12-08 1', 'Oracle 2027-01-19 43']);
  assert.deepEqual(days('2026-12-08', 0), ['Microsoft 2026-12-08 0', 'SAP 2026-12-08 0']); // the day itself counts
  assert.deepEqual(days('2026-12-09', 20), []); // next Patch Tuesday is 2027-01-12
});
