export type Task = { id: string; title: string; done: boolean };
export type Filter = 'all' | 'active' | 'done';
export type State = { tasks: Task[]; seq: number };

export const SEED_TASKS: Task[] = [
  { id: 't1', title: 'Buy milk', done: false },
  { id: 't2', title: 'Write report', done: false },
  { id: 't3', title: 'Buy milk', done: false }, // same title as t1 on purpose (identity vs title scenarios)
];

export const initialState = (): State => ({ tasks: SEED_TASKS.map((t) => ({ ...t })), seq: 4 });
