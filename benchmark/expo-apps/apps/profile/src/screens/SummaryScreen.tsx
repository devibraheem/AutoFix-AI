import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { useProfile } from '../ProfileContext';
import type { RootParams } from '../routes';
import { BG, PRIMARY, TEXT } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Summary'>;

export default function SummaryScreen({ navigation }: Props) {
  const { saved } = useProfile();
  return (
    <View style={styles.container}>
      <Text testID="summary-title" accessibilityRole="header" style={styles.title}>Saved profile</Text>
      <Text testID="summary-name" style={styles.text}>{saved.name}</Text>
      <Text testID="summary-email" style={styles.text}>{saved.email}</Text>
      <Text testID="summary-phone" style={styles.text}>{saved.phone || '(no phone)'}</Text>
      <Text testID="summary-age" style={styles.text}>{saved.age}</Text>
      <Text testID="summary-bio" style={styles.text}>{saved.bio || '(no bio)'}</Text>
      <Pressable testID="summary-edit" accessibilityRole="button" style={styles.button} onPress={() => navigation.goBack()}>
        <Text style={styles.buttonText}>Edit again</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BG },
  title: { fontSize: 24, fontWeight: '700', color: TEXT, marginBottom: 8 },
  text: { fontSize: 16, color: TEXT, marginTop: 8 },
  button: { height: 48, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', marginTop: 24 },
  buttonText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
});
