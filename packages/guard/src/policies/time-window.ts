/**
 * @credninja/guard — Time Window Policy
 *
 * Restrict when delegations can occur based on time of day and day of week.
 */

import type { CredPolicy, GuardContext, PolicyResult, TimeWindowPolicyConfig } from '../types.js';

export class TimeWindowPolicy implements CredPolicy {
  readonly name = 'time-window';
  private readonly config: TimeWindowPolicyConfig;

  constructor(config: TimeWindowPolicyConfig) {
    this.config = config;
  }

  evaluate(ctx: GuardContext): PolicyResult {
    const { timestamp } = ctx;
    const { allowedHours, timezone = 'UTC', allowedDays } = this.config;

    const date = new Date(timestamp);
    if (isNaN(date.getTime())) {
      return {
        decision: 'DENY',
        policy: this.name,
        reason: 'Invalid timestamp',
      };
    }

    const { hour, dayOfWeek } = this.getTimeInTimezone(date, timezone);

    if (allowedDays && allowedDays.length > 0) {
      if (!allowedDays.includes(dayOfWeek)) {
        return {
          decision: 'DENY',
          policy: this.name,
          reason: `Day ${dayOfWeek} not in allowed days: ${allowedDays.join(', ')}`,
        };
      }
    }

    const inWindow = this.isHourInWindow(hour, allowedHours.start, allowedHours.end);
    if (!inWindow) {
      return {
        decision: 'DENY',
        policy: this.name,
        reason: `Hour ${hour} not in allowed window: ${allowedHours.start}-${allowedHours.end} (${timezone})`,
      };
    }

    return {
      decision: 'ALLOW',
      policy: this.name,
      reason: `Within allowed time window: ${allowedHours.start}-${allowedHours.end} (${timezone})`,
    };
  }

  private getTimeInTimezone(date: Date, timezone: string): { hour: number; dayOfWeek: number } {
    try {
      const formatter = new Intl.DateTimeFormat('en-US', {
        timeZone: timezone,
        hour: 'numeric',
        hour12: false,
        weekday: 'short',
      });

      const parts = formatter.formatToParts(date);
      const hourPart = parts.find((p) => p.type === 'hour');
      const weekdayPart = parts.find((p) => p.type === 'weekday');

      const rawHour = hourPart ? parseInt(hourPart.value, 10) : date.getUTCHours();
      const hour = rawHour % 24;

      const weekdayMap: Record<string, number> = {
        Sun: 0,
        Mon: 1,
        Tue: 2,
        Wed: 3,
        Thu: 4,
        Fri: 5,
        Sat: 6,
      };
      const dayOfWeek = weekdayPart ? weekdayMap[weekdayPart.value] ?? 0 : date.getUTCDay();

      return { hour, dayOfWeek };
    } catch {
      return {
        hour: date.getUTCHours(),
        dayOfWeek: date.getUTCDay(),
      };
    }
  }

  private isHourInWindow(hour: number, start: number, end: number): boolean {
    if (start === 0 && end === 24) return true;
    if (start <= end) {
      return hour >= start && hour < end;
    } else {
      return hour >= start || hour < end;
    }
  }
}

/**
 * Factory function to create a time window policy.
 */
export function timeWindowPolicy(config: TimeWindowPolicyConfig): TimeWindowPolicy {
  return new TimeWindowPolicy(config);
}
