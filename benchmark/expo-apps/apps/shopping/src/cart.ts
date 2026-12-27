export type CartLine = { id: string; qty: number };
export type CartAction =
  | { type: 'add'; id: string }
  | { type: 'inc'; id: string }
  | { type: 'dec'; id: string }
  | { type: 'remove'; id: string }
  | { type: 'clear' };

export function cartReducer(state: CartLine[], action: CartAction): CartLine[] {
  switch (action.type) {
    case 'add': {
      const found = state.find((l) => l.id === action.id);
      if (found) return state.map((l) => (l.id === action.id ? { ...l, qty: l.qty + 1 } : l));
      return [...state, { id: action.id, qty: 1 }];
    }
    case 'inc':
      return state.map((l) => (l.id === action.id ? { ...l, qty: l.qty + 1 } : l));
    case 'dec':
      return state.flatMap((l) => (l.id !== action.id ? [l] : l.qty > 1 ? [{ ...l, qty: l.qty - 1 }] : []));
    case 'remove':
      return state.filter((l) => l.id !== action.id);
    case 'clear':
      return [];
  }
}
