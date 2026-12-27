import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { LOGIN_ROUTE, type RootParams } from '../routes';
import { BACKGROUND, PRIMARY, TEXT_COLOR } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Home'>;

export default function HomeScreen({ route, navigation }: Props) {
  return (
    <View style={styles.container}>
      <Text testID="home-title" accessibilityRole="header" style={styles.title}>Home</Text>
      <Text testID="home-welcome" style={styles.text}>Welcome, {route.params.email}</Text>
      <Pressable testID="home-logout" accessibilityRole="button" style={styles.button} onPress={() => navigation.popTo(LOGIN_ROUTE)}>
        <Text style={styles.buttonText}>Sign out</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BACKGROUND },
  title: { fontSize: 28, fontWeight: '700', color: TEXT_COLOR },
  text: { fontSize: 18, color: TEXT_COLOR, marginTop: 12 },
  button: { backgroundColor: PRIMARY, height: 48, borderRadius: 6, alignItems: 'center', justifyContent: 'center', marginTop: 24 },
  buttonText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
});
