import type { State } from './types';

// FAULT TASK-F01: deletes every task that has the same title as the selected one (identity confused with title).
export function removeTask(state: State, id: string): State {
  const title = state.tasks.find((t) => t.id === id)?.title;
  return { ...state, tasks: state.tasks.filter((t) => t.title !== title) };
}
