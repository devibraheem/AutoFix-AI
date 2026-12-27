import type { State } from './types';

export function editTask(state: State, id: string, title: string): State {
  return { ...state, tasks: state.tasks.map((t) => (t.id === id ? { ...t, title: title.trim() } : t)) };
}
