// Oracle tests for the Login benchmark app. Test names carry the case id they detect: "[LOGIN-F01] ...".
// A correct version passes ALL of them; each faulty version must fail exactly the test(s) of its own case id.
import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react-native';
import App from '@appRoot/App';
import { validateEmail } from '@app/validators';
import { BUTTON_HEIGHT, ERROR_COLOR } from '@app/theme';

const OK_EMAIL = 'demo@autofix.test';
const OK_PASSWORD = 'Correct#123';

function fill(email: string, password: string) {
  fireEvent.changeText(screen.getByTestId('login-email'), email);
  fireEvent.changeText(screen.getByTestId('login-password'), password);
}
const submit = () => fireEvent.press(screen.getByTestId('login-submit'));

function luminance(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function contrastOnWhite(hex: string): number {
  return 1.05 / (luminance(hex) + 0.05);
}

describe('login', () => {
  it('[LOGIN-F01] rejects malformed emails', () => {
    for (const bad of ['user@', 'user@host', '@host.com', 'a b@host.com', 'user@.c']) {
      expect(validateEmail(bad)).not.toBeNull();
    }
    expect(validateEmail('demo@autofix.test')).toBeNull();
  });

  it('[LOGIN-F01] shows the email error in the UI for a malformed address', () => {
    render(<App />);
    fill('user@', OK_PASSWORD);
    submit();
    expect(screen.queryByTestId('login-email-error')).not.toBeNull();
  });

  it('[LOGIN-F02] rejects a wrong password that only shares a prefix with the real one', () => {
    render(<App />);
    fill(OK_EMAIL, 'Correct#124');
    submit();
    expect(screen.queryByTestId('login-error')).not.toBeNull();
    expect(screen.queryByTestId('home-title')).toBeNull();
  });

  it('[LOGIN-N01] accepts the demo credentials and shows Home with the email', () => {
    render(<App />);
    fill(OK_EMAIL, OK_PASSWORD);
    submit();
    expect(screen.queryByTestId('home-title')).not.toBeNull();
    expect(screen.getByTestId('home-welcome').props.children.join('')).toContain(OK_EMAIL);
  });

  it('[LOGIN-N01] navigates to Home after a successful sign-in', () => {
    render(<App />);
    fill(OK_EMAIL, OK_PASSWORD);
    submit();
    expect(screen.queryByTestId('home-title')).not.toBeNull();
    expect(screen.queryByTestId('login-title')).toBeNull();
  });

  it('shows required-field errors for empty input', () => {
    render(<App />);
    submit();
    expect(screen.queryByTestId('login-email-error')).not.toBeNull();
    expect(screen.queryByTestId('login-password-error')).not.toBeNull();
  });

  it('shows a generic error for wrong credentials', () => {
    render(<App />);
    fill(OK_EMAIL, 'Wrong#12345');
    submit();
    expect(screen.getByTestId('login-error').props.children).toBe('Invalid email or password');
  });

  it('[LOGIN-F03] locks sign-in after three failed attempts, even for the correct password', () => {
    render(<App />);
    for (let i = 0; i < 3; i++) {
      fill(OK_EMAIL, 'Wrong#12345');
      submit();
    }
    expect(screen.getByTestId('login-error').props.children).toMatch(/locked/i);
    expect(screen.getByTestId('login-submit').props.accessibilityState?.disabled).toBe(true);
    fill(OK_EMAIL, OK_PASSWORD);
    submit();
    expect(screen.queryByTestId('home-title')).toBeNull();
  });

  it('navigates to the forgot-password screen and validates the email there', () => {
    render(<App />);
    fireEvent.press(screen.getByTestId('login-forgot-link'));
    expect(screen.queryByTestId('forgot-title')).not.toBeNull();
    fireEvent.changeText(screen.getByTestId('forgot-email'), 'nope');
    fireEvent.press(screen.getByTestId('forgot-submit'));
    expect(screen.queryByTestId('forgot-error')).not.toBeNull();
  });

  it('[LOGIN-H01] primary action meets the 48dp minimum touch-target height', () => {
    expect(BUTTON_HEIGHT).toBeGreaterThanOrEqual(48);
    render(<App />);
    const style = Object.assign({}, ...[screen.getByTestId('login-submit').props.style].flat(5).filter(Boolean));
    expect(style.height).toBeGreaterThanOrEqual(48);
  });

  it('[LOGIN-H02] error text has at least 4.5:1 contrast on the white background', () => {
    expect(contrastOnWhite(ERROR_COLOR)).toBeGreaterThanOrEqual(4.5);
  });
});
