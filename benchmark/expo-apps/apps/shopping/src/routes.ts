export const CATALOG_ROUTE = 'Catalog' as const;
export const PRODUCT_ROUTE = 'Product' as const;
export const CART_ROUTE = 'Cart' as const;
// Route used by the 'Go to cart' action of the product screen.
export const PRODUCT_CART_ROUTE = 'Cart' as const;
export const CHECKOUT_ROUTE = 'Checkout' as const;
export const CONFIRMATION_ROUTE = 'Confirmation' as const;

export type RootParams = {
  Catalog: undefined;
  Product: { id: string };
  Cart: undefined;
  Checkout: undefined;
  Confirmation: { orderId: string; totalCents: number };
};
