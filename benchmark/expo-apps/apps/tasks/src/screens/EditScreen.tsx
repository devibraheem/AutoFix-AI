import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import type { RootParams } from '../routes';
import { useTasks } from '../TasksContext';
import { validateTitle } from '../validation';

type Props = NativeStackScreenProps<RootParams, 'Edit'>;

export default function EditScreen({ route, navigation }: Props) {
  const { state, dispatch } = useTasks();
  const task = state.tasks.find((t) => t.id === route.params.id);
  const [title, setTitle] = useState(task?.title ?? '');
  const [error, setError] = useState<string | null>(null);

  function save() {
    const e = validateTitle(title);
    setError(e);
    if (e) return;
    dispatch({ type: 'edit', id: route.params.id, title });
    navigation.goBack();
  }

  return (
    <View style={styles.container}>
      <Text style={styles.label}>Title</Text>
      <TextInput testID="edit-input" accessibilityLabel="Task title" style={styles.input} value={title} onChangeText={setTitle} />
      {error ? <Text testID="edit-error" style={styles.error}>{error}</Text> : null}
      <Pressable testID="edit-save" accessibilityRole="button" style={styles.btn} onPress={save}><Text style={styles.btnText}>Save</Text></Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: '#FFFFFF' },
  label: { fontSize: 16, color: '#1A1A1A', marginBottom: 4 },
  input: { borderWidth: 1, borderColor: '#767676', borderRadius: 6, height: 48, paddingHorizontal: 12, fontSize: 16, color: '#1A1A1A' },
  error: { color: '#B00020', marginTop: 4 },
  btn: { height: 48, borderRadius: 6, backgroundColor: '#7C3AED', alignItems: 'center', justifyContent: 'center', marginTop: 20 },
  btnText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
});
