// Oracle tests for the Task Management benchmark app. "[TASK-..]" tags name the case a test detects.
import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react-native';
import App from '@appRoot/App';
import { visibleTasks } from '@app/selectors';
import type { Task } from '@app/types';

const press = (id: string) => fireEvent.press(screen.getByTestId(id));
const present = (id: string) => screen.queryByTestId(id) !== null;
const count = () => String(screen.getByTestId('task-count').props.children);

function add(title: string) {
  fireEvent.changeText(screen.getByTestId('task-input'), title);
  press('task-add');
}

describe('tasks', () => {
  it('starts with three seeded tasks', () => {
    render(<App />);
    expect(count()).toBe('3 shown / 3 total');
    for (const id of ['t1', 't2', 't3']) expect(present(`task-item-${id}`)).toBe(true);
  });

  it('adds a valid task with the next deterministic id and trims the title', () => {
    render(<App />);
    add('  Call dentist  ');
    expect(present('task-item-t4')).toBe(true);
    expect(screen.queryByText('[ ] Call dentist')).not.toBeNull();
    expect(count()).toBe('4 shown / 4 total');
  });

  it('[TASK-F02] rejects an empty or whitespace-only title and does not add a task', () => {
    render(<App />);
    add('   ');
    expect(present('task-error')).toBe(true);
    expect(count()).toBe('3 shown / 3 total');
  });

  it('[TASK-F03] toggling a task changes only that task, even if another task has the same title', () => {
    render(<App />);
    press('task-toggle-t1');
    expect(screen.getByTestId('task-toggle-t1').props.accessibilityState.checked).toBe(true);
    expect(screen.getByTestId('task-toggle-t3').props.accessibilityState.checked).toBe(false);
  });

  it('toggling twice restores the task', () => {
    render(<App />);
    press('task-toggle-t2');
    press('task-toggle-t2');
    expect(screen.getByTestId('task-toggle-t2').props.accessibilityState.checked).toBe(false);
  });

  it('[TASK-F01] deleting a task removes only that task, even if another task has the same title', () => {
    render(<App />);
    press('task-delete-t1');
    expect(present('task-item-t1')).toBe(false);
    expect(present('task-item-t3')).toBe(true);
    expect(count()).toBe('2 shown / 2 total');
  });

  it('[TASK-F04] the Active filter hides completed tasks and Done shows only completed ones', () => {
    render(<App />);
    press('task-toggle-t2');
    press('filter-active');
    expect(present('task-item-t2')).toBe(false);
    expect(present('task-item-t1')).toBe(true);
    press('filter-done');
    expect(present('task-item-t2')).toBe(true);
    expect(present('task-item-t1')).toBe(false);
    press('filter-all');
    expect(count()).toBe('3 shown / 3 total');
  });

  it('[TASK-F05] editing a task saves the new title and returns to the list', () => {
    render(<App />);
    press('task-edit-t2');
    fireEvent.changeText(screen.getByTestId('edit-input'), 'Write final report');
    press('edit-save');
    expect(present('task-list')).toBe(true);
    expect(screen.queryByText('[ ] Write final report')).not.toBeNull();
  });

  it('editing rejects an empty title', () => {
    render(<App />);
    press('task-edit-t2');
    fireEvent.changeText(screen.getByTestId('edit-input'), '');
    press('edit-save');
    expect(present('edit-error')).toBe(true);
    expect(present('task-list')).toBe(false);
  });

  it('[TASK-P01] computing the visible list for 2000 tasks takes under 100 ms', () => {
    const many: Task[] = Array.from({ length: 2000 }, (_, i) => ({ id: `m${i}`, title: `Task ${i}`, done: i % 3 === 0 }));
    visibleTasks(many, 'all'); // warm-up
    const t0 = performance.now();
    for (const f of ['all', 'active', 'done'] as const) visibleTasks(many, f);
    expect(performance.now() - t0).toBeLessThan(100);
  });
});
