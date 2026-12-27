// Oracle tests for the Shopping benchmark app. "[SHOP-..]" tags name the case a test detects.
import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react-native';
import App from '@appRoot/App';
import { resetOrderCounter } from '@app/orders';

const press = (id: string) => fireEvent.press(screen.getByTestId(id));
const text = (id: string) => String([screen.getByTestId(id).props.children].flat(5).join(''));

beforeEach(() => resetOrderCounter());

function openCart() {
  press('open-cart');
}

describe('shopping', () => {
  it('lists the six catalogue products', () => {
    render(<App />);
    for (const id of ['p1', 'p2', 'p3', 'p4', 'p5', 'p6']) expect(screen.queryByTestId(`product-card-${id}`)).not.toBeNull();
  });

  it('[SHOP-F01] a line total is price x quantity and the cart total follows', () => {
    render(<App />);
    press('product-add-p1'); // 45.00
    press('product-add-p1'); // qty 2
    press('product-add-p3'); // 12.00
    openCart();
    expect(text('cart-qty-p1')).toBe('2');
    expect(text('cart-line-total-p1')).toBe('$90.00');
    expect(text('cart-subtotal')).toBe('Subtotal: $102.00');
    expect(text('cart-total')).toBe('Total: $102.00');
  });

  it('increments and decrements quantity; decrementing 1 removes the line', () => {
    render(<App />);
    press('product-add-p2');
    openCart();
    press('cart-inc-p2');
    expect(text('cart-qty-p2')).toBe('2');
    press('cart-dec-p2');
    press('cart-dec-p2');
    expect(screen.queryByTestId('cart-item-p2')).toBeNull();
    expect(screen.queryByTestId('cart-empty')).not.toBeNull();
  });

  it('[SHOP-F02] removing an item removes exactly that item', () => {
    render(<App />);
    press('product-add-p1');
    press('product-add-p2');
    press('product-add-p3');
    openCart();
    press('cart-remove-p3');
    expect(screen.queryByTestId('cart-item-p3')).toBeNull();
    expect(screen.queryByTestId('cart-item-p1')).not.toBeNull();
    expect(screen.queryByTestId('cart-item-p2')).not.toBeNull();
  });

  it('[SHOP-F03] checkout is disabled and unreachable with an empty cart', () => {
    render(<App />);
    openCart();
    expect(screen.getByTestId('cart-checkout').props.accessibilityState.disabled).toBe(true);
    press('cart-checkout');
    expect(screen.queryByTestId('checkout-place-order')).toBeNull();
  });

  it('applies SAVE10 as 10% off', () => {
    render(<App />);
    press('product-add-p1'); // 45.00
    openCart();
    fireEvent.changeText(screen.getByTestId('discount-input'), 'save10');
    press('discount-apply');
    expect(text('cart-discount')).toBe('Discount: -$4.50');
    expect(text('cart-total')).toBe('Total: $40.50');
  });

  it('rejects an unknown discount code', () => {
    render(<App />);
    press('product-add-p1');
    openCart();
    fireEvent.changeText(screen.getByTestId('discount-input'), 'FREE100');
    press('discount-apply');
    expect(text('discount-message')).toBe('Unknown discount code');
    expect(text('cart-total')).toBe('Total: $45.00');
  });

  it('[SHOP-F04] the same discount code cannot be stacked', () => {
    render(<App />);
    press('product-add-p1'); // 45.00
    openCart();
    for (let i = 0; i < 3; i++) {
      fireEvent.changeText(screen.getByTestId('discount-input'), 'SAVE10');
      press('discount-apply');
    }
    expect(text('cart-total')).toBe('Total: $40.50');
  });

  it('[SHOP-N01] "Go to cart" on the product screen opens the cart', () => {
    render(<App />);
    press('product-open-p1');
    expect(screen.queryByTestId('product-name')).not.toBeNull();
    press('product-go-cart');
    expect(screen.queryByTestId('cart-checkout')).not.toBeNull();
  });

  it('the catalogue cart bar opens the cart', () => {
    render(<App />);
    press('product-add-p1');
    openCart();
    expect(screen.queryByTestId('cart-checkout')).not.toBeNull();
  });

  it('checkout requires name and address, then confirms with a deterministic order id', () => {
    render(<App />);
    press('product-add-p1');
    openCart();
    press('cart-checkout');
    press('checkout-place-order');
    expect(text('checkout-error')).toBe('Name and address are required');
    fireEvent.changeText(screen.getByTestId('checkout-name'), 'Test User');
    fireEvent.changeText(screen.getByTestId('checkout-address'), '1 Example Street');
    press('checkout-place-order');
    expect(screen.queryByTestId('order-confirmation')).not.toBeNull();
    expect(text('order-id')).toBe('ORD-1001');
    expect(text('order-total')).toBe('Total: $45.00');
  });

  it('[SHOP-F05] the cart is empty after an order has been placed', () => {
    render(<App />);
    press('product-add-p1');
    openCart();
    press('cart-checkout');
    fireEvent.changeText(screen.getByTestId('checkout-name'), 'Test User');
    fireEvent.changeText(screen.getByTestId('checkout-address'), '1 Example Street');
    press('checkout-place-order');
    press('order-back');
    expect(screen.queryByText('Cart (0)')).not.toBeNull();
  });

  it('[SHOP-P01] the catalogue screen mounts quickly (< 400 ms after a warm-up render)', () => {
    render(<App />).unmount(); // warm-up: loads modules, not measured
    const t0 = performance.now();
    render(<App />);
    const ms = performance.now() - t0;
    expect(ms).toBeLessThan(400);
  });
});
