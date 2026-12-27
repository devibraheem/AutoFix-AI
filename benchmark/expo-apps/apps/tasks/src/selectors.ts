import { filterTasks } from './filters';
import type { Filter, Task } from './types';

/** The tasks shown in the list for the selected filter (insertion order). */
export function visibleTasks(tasks: Task[], filter: Filter): Task[] {
  return filterTasks(tasks, filter);
}
