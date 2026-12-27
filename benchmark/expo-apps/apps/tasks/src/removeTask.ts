import type { State } from './types';

export function removeTask(state: State, id: string): State {
  return { ...state, tasks: state.tasks.filter((t) => t.id !== id) };
}
