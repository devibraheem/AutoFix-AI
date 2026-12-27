import React, { useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import type { RootParams } from '../routes';
import { visibleTasks } from '../selectors';
import { useTasks } from '../TasksContext';
import type { Filter } from '../types';
import { validateTitle } from '../validation';

type Props = NativeStackScreenProps<RootParams, 'List'>;
const FILTERS: Filter[] = ['all', 'active', 'done'];

export default function ListScreen({ navigation }: Props) {
  const { state, dispatch } = useTasks();
  const [title, setTitle] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>('all');
  const shown = visibleTasks(state.tasks, filter);

  function add() {
    const e = validateTitle(title);
    setError(e);
    if (e) return;
    dispatch({ type: 'add', title });
    setTitle('');
  }

  return (
    <View style={styles.container}>
      <View style={styles.row}>
        <TextInput testID="task-input" accessibilityLabel="New task title" style={styles.input} placeholder="New task" value={title} onChangeText={setTitle} />
        <Pressable testID="task-add" accessibilityRole="button" style={styles.btn} onPress={add}><Text style={styles.btnText}>Add</Text></Pressable>
      </View>
      {error ? <Text testID="task-error" style={styles.error}>{error}</Text> : null}

      <View style={styles.row}>
        {FILTERS.map((f) => (
          <Pressable key={f} testID={`filter-${f}`} accessibilityRole="button" accessibilityState={{ selected: filter === f }} style={[styles.chip, filter === f && styles.chipOn]} onPress={() => setFilter(f)}>
            <Text style={filter === f ? styles.chipTextOn : styles.chipText}>{f}</Text>
          </Pressable>
        ))}
      </View>
      <Text testID="task-count" style={styles.count}>{`${shown.length} shown / ${state.tasks.length} total`}</Text>

      <ScrollView testID="task-list">
        {shown.map((t) => (
          <View key={t.id} testID={`task-item-${t.id}`} style={styles.item}>
            <Pressable testID={`task-toggle-${t.id}`} accessibilityRole="checkbox" accessibilityState={{ checked: t.done }} style={styles.toggle} onPress={() => dispatch({ type: 'toggle', id: t.id })}>
              <Text style={[styles.itemText, t.done && styles.done]}>{t.done ? '[x] ' : '[ ] '}{t.title}</Text>
            </Pressable>
            <Pressable testID={`task-edit-${t.id}`} accessibilityLabel={`Edit ${t.title}`} style={styles.small} onPress={() => navigation.navigate('Edit', { id: t.id })}><Text>Edit</Text></Pressable>
            <Pressable testID={`task-delete-${t.id}`} accessibilityLabel={`Delete ${t.title}`} style={styles.small} onPress={() => dispatch({ type: 'remove', id: t.id })}><Text>Delete</Text></Pressable>
          </View>
        ))}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 16, backgroundColor: '#FFFFFF' },
  row: { flexDirection: 'row', alignItems: 'center', marginTop: 8 },
  input: { flex: 1, borderWidth: 1, borderColor: '#767676', borderRadius: 6, height: 48, paddingHorizontal: 12, fontSize: 16, color: '#1A1A1A' },
  btn: { height: 48, paddingHorizontal: 16, marginLeft: 8, borderRadius: 6, backgroundColor: '#7C3AED', alignItems: 'center', justifyContent: 'center' },
  btnText: { color: '#FFFFFF', fontWeight: '600' },
  error: { color: '#B00020', marginTop: 4 },
  chip: { minHeight: 48, paddingHorizontal: 16, justifyContent: 'center', borderRadius: 24, borderWidth: 1, borderColor: '#7C3AED', marginRight: 8 },
  chipOn: { backgroundColor: '#7C3AED' },
  chipText: { color: '#5B21B6' },
  chipTextOn: { color: '#FFFFFF' },
  count: { marginVertical: 8, color: '#4B5563' },
  item: { flexDirection: 'row', alignItems: 'center', borderBottomWidth: 1, borderBottomColor: '#E5E7EB' },
  toggle: { flex: 1, minHeight: 48, justifyContent: 'center' },
  itemText: { fontSize: 16, color: '#1A1A1A' },
  done: { textDecorationLine: 'line-through', color: '#4B5563' },
  small: { minWidth: 56, minHeight: 48, alignItems: 'center', justifyContent: 'center' },
});
