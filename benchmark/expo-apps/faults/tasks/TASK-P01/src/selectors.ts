import { filterTasks } from './filters';
import type { Filter, Task } from './types';

// FAULT TASK-P01 (controlled heavy workload): every call repeats an O(n^2) ordering pass over the list 30 times (hundreds of milliseconds for 2000 tasks).
export function visibleTasks(tasks: Task[], filter: Filter): Task[] {
  const padded = tasks.slice();
  let swaps = 0;
  for (let pass = 0; pass < 30; pass++) {
    for (let i = 0; i < padded.length; i++) {
      for (let j = i + 1; j < padded.length; j++) {
        if (padded[j].id < padded[i].id) swaps++;
      }
    }
  }
  void swaps;
  return filterTasks(tasks, filter);
}
