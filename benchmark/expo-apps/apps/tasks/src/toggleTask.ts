import type { State } from './types';

export function toggleTask(state: State, id: string): State {
  return { ...state, tasks: state.tasks.map((t) => (t.id === id ? { ...t, done: !t.done } : t)) };
}
