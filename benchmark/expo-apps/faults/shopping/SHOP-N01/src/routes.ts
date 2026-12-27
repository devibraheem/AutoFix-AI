// FAULT SHOP-N01: the product screen's 'Go to cart' action points at the catalogue route instead of the cart.
export const CATALOG_ROUTE = 'Catalog' as const;
export const PRODUCT_ROUTE = 'Product' as const;
export const CART_ROUTE = 'Cart' as const;
export const PRODUCT_CART_ROUTE = 'Catalog' as const;
export const CHECKOUT_ROUTE = 'Checkout' as const;
export const CONFIRMATION_ROUTE = 'Confirmation' as const;

export type RootParams = {
  Catalog: undefined;
  Product: { id: string };
  Cart: undefined;
  Checkout: undefined;
  Confirmation: { orderId: string; totalCents: number };
};
