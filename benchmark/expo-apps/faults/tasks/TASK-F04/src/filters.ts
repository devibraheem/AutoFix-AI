import type { Filter, Task } from './types';

// FAULT TASK-F04: the "active" filter is inverted for completed tasks (it keeps all tasks).
export function filterTasks(tasks: Task[], filter: Filter): Task[] {
  if (filter === 'active') return tasks;
  if (filter === 'done') return tasks.filter((t) => t.done);
  return tasks;
}
