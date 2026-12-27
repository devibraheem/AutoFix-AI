import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { checkCredentials } from '../credentials';
import { isLocked } from '../lockout';
import { FORGOT_ROUTE, HOME_ROUTE, type RootParams } from '../routes';
import { BACKGROUND, BUTTON_HEIGHT, ERROR_COLOR, PRIMARY, TEXT_COLOR } from '../theme';
import { validateEmail, validatePassword } from '../validators';

type Props = NativeStackScreenProps<RootParams, 'Login'>;

export default function LoginScreen({ navigation }: Props) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [emailError, setEmailError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [failed, setFailed] = useState(0);

  const locked = isLocked(failed);

  function submit() {
    if (locked) return;
    const e = validateEmail(email);
    const p = validatePassword(password);
    setEmailError(e);
    setPasswordError(p);
    setFormError(null);
    if (e || p) return;
    if (checkCredentials(email, password)) {
      setFailed(0);
      navigation.navigate(HOME_ROUTE as 'Home', { email: email.trim().toLowerCase() });
      return;
    }
    const next = failed + 1;
    setFailed(next);
    setFormError(isLocked(next) ? 'Too many failed attempts. Sign-in is locked.' : 'Invalid email or password');
  }

  return (
    <View style={styles.container}>
      <Text style={styles.title} accessibilityRole="header" testID="login-title">Sign in</Text>

      <Text style={styles.label}>Email</Text>
      <TextInput
        testID="login-email"
        accessibilityLabel="Email"
        style={styles.input}
        autoCapitalize="none"
        keyboardType="email-address"
        value={email}
        onChangeText={setEmail}
      />
      {emailError ? <Text testID="login-email-error" style={styles.error}>{emailError}</Text> : null}

      <Text style={styles.label}>Password</Text>
      <TextInput
        testID="login-password"
        accessibilityLabel="Password"
        style={styles.input}
        secureTextEntry={!showPassword}
        value={password}
        onChangeText={setPassword}
      />
      {passwordError ? <Text testID="login-password-error" style={styles.error}>{passwordError}</Text> : null}

      <Pressable testID="login-toggle-password" accessibilityRole="button" onPress={() => setShowPassword((s) => !s)}>
        <Text style={styles.link}>{showPassword ? 'Hide password' : 'Show password'}</Text>
      </Pressable>

      {formError ? <Text testID="login-error" style={styles.error}>{formError}</Text> : null}

      <Pressable
        testID="login-submit"
        accessibilityRole="button"
        accessibilityState={{ disabled: locked }}
        disabled={locked}
        style={[styles.button, locked && styles.buttonDisabled]}
        onPress={submit}
      >
        <Text style={styles.buttonText}>Sign in</Text>
      </Pressable>

      <Pressable testID="login-forgot-link" accessibilityRole="link" onPress={() => navigation.navigate(FORGOT_ROUTE)}>
        <Text style={styles.link}>Forgot password?</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BACKGROUND },
  title: { fontSize: 28, fontWeight: '700', color: TEXT_COLOR, marginBottom: 16 },
  label: { fontSize: 16, color: TEXT_COLOR, marginTop: 12, marginBottom: 4 },
  input: { borderWidth: 1, borderColor: '#767676', borderRadius: 6, height: 48, paddingHorizontal: 12, fontSize: 16, color: TEXT_COLOR },
  error: { color: ERROR_COLOR, fontSize: 14, marginTop: 4 },
  link: { color: PRIMARY, fontSize: 16, marginTop: 16, paddingVertical: 8 },
  button: { backgroundColor: PRIMARY, height: BUTTON_HEIGHT, borderRadius: 6, alignItems: 'center', justifyContent: 'center', marginTop: 20 },
  buttonDisabled: { backgroundColor: '#9CA3AF' },
  buttonText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
});
