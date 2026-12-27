import type { State } from './types';

// FAULT TASK-F05: the edited title is discarded (the state is returned unchanged).
export function editTask(state: State, _id: string, _title: string): State {
  return state;
}
