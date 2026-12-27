import type { State } from './types';

// FAULT TASK-F03: toggles every task that has the same title as the selected one.
export function toggleTask(state: State, id: string): State {
  const title = state.tasks.find((t) => t.id === id)?.title;
  return { ...state, tasks: state.tasks.map((t) => (t.title === title ? { ...t, done: !t.done } : t)) };
}
