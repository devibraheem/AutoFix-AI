import React, { useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { useProfile } from '../ProfileContext';
import type { RootParams } from '../routes';
import { EMPTY_PROFILE, type Profile } from '../saveProfile';
import { BG, ERROR, PRIMARY, TEXT, fieldHeight, type FieldName } from '../theme';
import { BIO_MAX, validateAge, validateBio, validateEmail, validateName, validatePhone } from '../validators';

type Props = NativeStackScreenProps<RootParams, 'Form'>;
type Errors = Partial<Record<FieldName, string>>;

export default function FormScreen({ navigation }: Props) {
  const { save } = useProfile();
  const [draft, setDraft] = useState<Profile>(EMPTY_PROFILE);
  const [errors, setErrors] = useState<Errors>({});
  const set = (k: FieldName) => (v: string) => setDraft((d) => ({ ...d, [k]: v }));

  function submit() {
    const e: Errors = {};
    const checks: [FieldName, string | null][] = [
      ['name', validateName(draft.name)],
      ['email', validateEmail(draft.email)],
      ['phone', validatePhone(draft.phone)],
      ['age', validateAge(draft.age)],
      ['bio', validateBio(draft.bio)],
    ];
    for (const [k, msg] of checks) if (msg) e[k] = msg;
    setErrors(e);
    if (Object.keys(e).length) return;
    save(draft);
    navigation.navigate('Summary');
  }

  const field = (k: FieldName, label: string, extra: object = {}) => (
    <View>
      <Text style={styles.label}>{label}</Text>
      <TextInput testID={`profile-${k}`} accessibilityLabel={label} style={[styles.input, { height: fieldHeight(k) }]} value={draft[k]} onChangeText={set(k)} {...extra} />
      {errors[k] ? <Text testID={`profile-${k}-error`} style={styles.error}>{errors[k]}</Text> : null}
    </View>
  );

  return (
    <ScrollView style={styles.container} contentContainerStyle={{ padding: 24 }}>
      {field('name', 'Full name')}
      {field('email', 'Email', { autoCapitalize: 'none', keyboardType: 'email-address' })}
      {field('phone', 'Phone (optional)', { keyboardType: 'phone-pad' })}
      {field('age', 'Age', { keyboardType: 'number-pad' })}
      <Text style={styles.label}>Bio</Text>
      <TextInput testID="profile-bio" accessibilityLabel="Bio" multiline style={[styles.input, { height: 96, textAlignVertical: 'top', paddingTop: 8 }]} value={draft.bio} onChangeText={set('bio')} />
      <Text testID="profile-bio-counter" style={styles.counter}>{`${draft.bio.length}/${BIO_MAX}`}</Text>
      {errors.bio ? <Text testID="profile-bio-error" style={styles.error}>{errors.bio}</Text> : null}
      <Pressable testID="profile-save" accessibilityRole="button" style={styles.button} onPress={submit}>
        <Text style={styles.buttonText}>Save profile</Text>
      </Pressable>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: BG },
  label: { fontSize: 16, color: TEXT, marginTop: 12, marginBottom: 4 },
  input: { borderWidth: 1, borderColor: '#767676', borderRadius: 6, paddingHorizontal: 12, fontSize: 16, color: TEXT },
  error: { color: ERROR, fontSize: 14, marginTop: 4 },
  counter: { color: '#4B5563', fontSize: 14, textAlign: 'right', marginTop: 4 },
  button: { height: 48, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', marginTop: 20 },
  buttonText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
});
