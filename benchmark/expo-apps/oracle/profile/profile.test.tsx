// Oracle tests for the Profile benchmark app. "[PROF-..]" tags name the case a test detects.
import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react-native';
import App from '@appRoot/App';

const press = (id: string) => fireEvent.press(screen.getByTestId(id));
const present = (id: string) => screen.queryByTestId(id) !== null;
const txt = (id: string) => String([screen.getByTestId(id).props.children].flat(5).join(''));
const flatStyle = (id: string) => Object.assign({}, ...[screen.getByTestId(id).props.style].flat(5).filter(Boolean));

function fill(v: Partial<Record<'name' | 'email' | 'phone' | 'age' | 'bio', string>>) {
  const base = { name: 'Alice Example', email: 'alice@example.test', phone: '', age: '30', bio: '' };
  for (const [k, val] of Object.entries({ ...base, ...v })) fireEvent.changeText(screen.getByTestId(`profile-${k}`), val);
}

describe('profile', () => {
  it('[PROF-F04] saves a valid profile and shows it on the summary screen', () => {
    render(<App />);
    fill({ phone: '+61 400-123-456', bio: 'Hello there' });
    press('profile-save');
    expect(present('summary-title')).toBe(true);
    expect(txt('summary-name')).toBe('Alice Example');
    expect(txt('summary-email')).toBe('alice@example.test');
    expect(txt('summary-phone')).toBe('+61 400-123-456');
    expect(txt('summary-age')).toBe('30');
  });

  it('shows required-field errors for an empty form', () => {
    render(<App />);
    press('profile-save');
    for (const k of ['name', 'email', 'age']) expect(present(`profile-${k}-error`)).toBe(true);
    expect(present('summary-title')).toBe(false);
  });

  it('[PROF-F05] rejects a whitespace-only name', () => {
    render(<App />);
    fill({ name: '   ' });
    press('profile-save');
    expect(present('profile-name-error')).toBe(true);
    expect(present('summary-title')).toBe(false);
  });

  it('[PROF-F01] rejects ages outside 13-120 and non-integers', () => {
    for (const bad of ['-5', '0', '12', '121', '200', '3.5', 'abc']) {
      const view = render(<App />);
      fill({ age: bad });
      press('profile-save');
      expect(present('profile-age-error')).toBe(true);
      view.unmount();
    }
  });

  it('accepts the age boundaries 13 and 120', () => {
    for (const ok of ['13', '120']) {
      const view = render(<App />);
      fill({ age: ok });
      press('profile-save');
      expect(present('summary-title')).toBe(true);
      view.unmount();
    }
  });

  it('[PROF-F02] rejects a phone number containing letters or too few digits', () => {
    for (const bad of ['abc1234567', '12ab34567', '123']) {
      const view = render(<App />);
      fill({ phone: bad });
      press('profile-save');
      expect(present('profile-phone-error')).toBe(true);
      view.unmount();
    }
  });

  it('[PROF-F03] rejects a bio over 160 characters and the counter shows the length', () => {
    render(<App />);
    fill({ bio: 'x'.repeat(161) });
    expect(txt('profile-bio-counter')).toBe('161/160');
    press('profile-save');
    expect(present('profile-bio-error')).toBe(true);
    expect(present('summary-title')).toBe(false);
  });

  it('accepts a bio of exactly 160 characters', () => {
    render(<App />);
    fill({ bio: 'x'.repeat(160) });
    press('profile-save');
    expect(present('summary-title')).toBe(true);
  });

  it('[PROF-F04] the summary shows the values that were just saved, also after a second save', () => {
    render(<App />);
    fill({ name: 'Alice Example' });
    press('profile-save');
    press('summary-edit');
    fill({ name: 'Bob Changed' });
    press('profile-save');
    expect(txt('summary-name')).toBe('Bob Changed');
  });

  it('[PROF-H01] all single-line fields have the same 48dp height', () => {
    render(<App />);
    const heights = ['name', 'email', 'phone', 'age'].map((k) => flatStyle(`profile-${k}`).height);
    expect(new Set(heights).size).toBe(1);
    expect(heights[0]).toBeGreaterThanOrEqual(48);
  });
});
