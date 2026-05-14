import { describe, expect, test } from 'vitest';
import { buildChecklist, generateSecurePassword } from '../src/security';

describe('buildChecklist', () => {
  test('marks strong password rules as passing', () => {
    const rules = buildChecklist('Abcdef12345!');
    expect(rules.every((rule) => rule.pass)).toBe(true);
  });

  test('marks weak password rules as failing', () => {
    const rules = buildChecklist('aaaa');
    expect(rules.some((rule) => !rule.pass)).toBe(true);
  });
});

describe('generateSecurePassword', () => {
  test('returns expected length', () => {
    const pwd = generateSecurePassword(20, true);
    expect(pwd).toHaveLength(20);
  });

  test('can generate without symbols', () => {
    const pwd = generateSecurePassword(18, false);
    expect(/^[A-Za-z0-9]+$/.test(pwd)).toBe(true);
  });
});
