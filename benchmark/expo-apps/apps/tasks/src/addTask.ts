import type { State } from './types';

export function addTask(state: State, title: string): State {
  return { tasks: [...state.tasks, { id: `t${state.seq}`, title: title.trim(), done: false }], seq: state.seq + 1 };
}
