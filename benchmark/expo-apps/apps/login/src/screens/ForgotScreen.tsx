import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { BACKGROUND, BUTTON_HEIGHT, ERROR_COLOR, PRIMARY, TEXT_COLOR } from '../theme';
import { validateEmail } from '../validators';

export default function ForgotScreen() {
  const [email, setEmail] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);

  function submit() {
    const e = validateEmail(email);
    setError(e);
    setSent(!e); // demo only: nothing is sent anywhere
  }

  return (
    <View style={styles.container}>
      <Text testID="forgot-title" accessibilityRole="header" style={styles.title}>Reset password</Text>
      <Text style={styles.label}>Email</Text>
      <TextInput testID="forgot-email" accessibilityLabel="Email" style={styles.input} autoCapitalize="none" value={email} onChangeText={setEmail} />
      {error ? <Text testID="forgot-error" style={styles.error}>{error}</Text> : null}
      <Pressable testID="forgot-submit" accessibilityRole="button" style={styles.button} onPress={submit}>
        <Text style={styles.buttonText}>Send reset link</Text>
      </Pressable>
      {sent ? <Text testID="forgot-confirmation" style={styles.text}>If an account exists, a reset link would be sent (demo: nothing is sent).</Text> : null}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BACKGROUND },
  title: { fontSize: 24, fontWeight: '700', color: TEXT_COLOR, marginBottom: 16 },
  label: { fontSize: 16, color: TEXT_COLOR, marginBottom: 4 },
  input: { borderWidth: 1, borderColor: '#767676', borderRadius: 6, height: 48, paddingHorizontal: 12, fontSize: 16, color: TEXT_COLOR },
  error: { color: ERROR_COLOR, fontSize: 14, marginTop: 4 },
  text: { color: TEXT_COLOR, fontSize: 16, marginTop: 16 },
  button: { backgroundColor: PRIMARY, height: BUTTON_HEIGHT, borderRadius: 6, alignItems: 'center', justifyContent: 'center', marginTop: 20 },
  buttonText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
});
