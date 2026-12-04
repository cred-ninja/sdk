import { describe, expect, it, vi } from 'vitest';
import { TimeWindowPolicy } from '../policies/time-window.js';
import type { GuardContext } from '../types.js';

function context(timestamp: string): GuardContext {
  return {
    provider: 'google',
    agentTokenHash: 'time-window-test',
    requestedScopes: ['read'],
    consentedScopes: ['read'],
    timestamp,
  };
}

describe('TimeWindowPolicy against a clock model', () => {
  it('matches every valid start, end, and hour on the UTC clock', () => {
    const hours = Array.from({ length: 24 }, (_, hour) => hour);
    const timestamps = hours.map((hour) =>
      context(new Date(Date.UTC(2024, 0, 15, hour)).toISOString()),
    );

    for (const start of hours) {
      for (let end = 0; end <= 24; end++) {
        const length = (end < start ? end + 24 : end) - start;
        const policy = new TimeWindowPolicy({ allowedHours: { start, end }, timezone: 'UTC' });
        const mismatchedHours = timestamps.flatMap((sample, hour) => {
          const distance = (hour - start + 24) % 24;
          const actual = policy.evaluate(sample).decision;
          return actual === (distance < length ? 'ALLOW' : 'DENY') ? [] : [hour];
        });
        expect(mismatchedHours, `window ${start}–${end}`).toEqual([]);
      }
    }
  }, 20_000);

  it('treats the real h24 midnight display as midnight on the reported local day', () => {
    const DateTimeFormat = Intl.DateTimeFormat;
    const format = vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function (locales, options) {
      return new DateTimeFormat(locales, { ...options, hour12: undefined, hourCycle: 'h24' });
    });
    try {
      // Monday 00:00 in Tokyo is Sunday 15:00 UTC.
      const timestamp = '2024-01-14T15:00:00.000Z';
      const options = { timezone: 'Asia/Tokyo', allowedHours: { start: 0, end: 1 } };
      const localHour = Intl.DateTimeFormat('en-US', {
        timeZone: options.timezone,
        hour: 'numeric',
      }).formatToParts(new Date(timestamp)).find(({ type }) => type === 'hour');
      expect(localHour?.value).toBe('24');
      expect(new TimeWindowPolicy({ ...options, allowedDays: [1] }).evaluate(context(timestamp)).decision)
        .toBe('ALLOW');
      expect(new TimeWindowPolicy({ ...options, allowedDays: [0] }).evaluate(context(timestamp)).decision)
        .toBe('DENY');
    } finally {
      format.mockRestore();
    }
  });
});
