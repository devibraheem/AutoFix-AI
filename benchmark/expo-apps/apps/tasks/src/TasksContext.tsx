import React, { createContext, useContext, useMemo, useReducer } from 'react';
import { addTask } from './addTask';
import { editTask } from './editTask';
import { removeTask } from './removeTask';
import { toggleTask } from './toggleTask';
import { initialState, type State } from './types';

export type Action =
  | { type: 'add'; title: string }
  | { type: 'toggle'; id: string }
  | { type: 'remove'; id: string }
  | { type: 'edit'; id: string; title: string };

export function reducer(state: State, a: Action): State {
  switch (a.type) {
    case 'add':
      return addTask(state, a.title);
    case 'toggle':
      return toggleTask(state, a.id);
    case 'remove':
      return removeTask(state, a.id);
    case 'edit':
      return editTask(state, a.id, a.title);
  }
}

const Ctx = createContext<{ state: State; dispatch: (a: Action) => void } | null>(null);

export function TasksProvider({ children }: { children: React.ReactNode }) {
  const [state, dispatch] = useReducer(reducer, undefined, initialState);
  const value = useMemo(() => ({ state, dispatch }), [state]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useTasks() {
  const c = useContext(Ctx);
  if (!c) throw new Error('useTasks outside TasksProvider');
  return c;
}
