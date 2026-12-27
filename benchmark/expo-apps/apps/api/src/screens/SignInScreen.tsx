import React from 'react';
import { StyleSheet, Text, View } from 'react-native';

export default function SignInScreen() {
  return (
    <View style={styles.container}>
      <Text testID="signin-title" accessibilityRole="header" style={styles.title}>Sign in</Text>
      <Text style={styles.text}>Placeholder screen: the benchmark has no real authentication.</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: '#FFFFFF' },
  title: { fontSize: 24, fontWeight: '700', color: '#1A1A1A' },
  text: { fontSize: 16, color: '#4B5563', marginTop: 12 },
});
