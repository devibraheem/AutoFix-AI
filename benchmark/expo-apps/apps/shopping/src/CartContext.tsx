import React, { createContext, useContext, useMemo, useReducer, useState } from 'react';
import { cartReducer, type CartAction, type CartLine } from './cart';
import { applyCode } from './discount';

type Ctx = {
  lines: CartLine[];
  dispatch: (a: CartAction) => void;
  codes: string[];
  addCode: (code: string) => void;
  reset: () => void;
};

const CartContext = createContext<Ctx | null>(null);

export function CartProvider({ children }: { children: React.ReactNode }) {
  const [lines, dispatch] = useReducer(cartReducer, []);
  const [codes, setCodes] = useState<string[]>([]);
  const value = useMemo<Ctx>(
    () => ({
      lines,
      dispatch,
      codes,
      addCode: (code) => setCodes((c) => applyCode(c, code)),
      reset: () => {
        dispatch({ type: 'clear' });
        setCodes([]);
      },
    }),
    [lines, codes],
  );
  return <CartContext.Provider value={value}>{children}</CartContext.Provider>;
}

export function useCart(): Ctx {
  const c = useContext(CartContext);
  if (!c) throw new Error('useCart outside CartProvider');
  return c;
}
