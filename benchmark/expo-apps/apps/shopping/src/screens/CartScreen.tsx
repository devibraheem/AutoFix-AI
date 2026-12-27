import React, { useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { useCart } from '../CartContext';
import { canCheckout } from '../checkoutGuard';
import { isKnownCode, normalizeCode } from '../discount';
import { discountCents, lineTotal, subtotal, total } from '../pricing';
import { byId, formatMoney } from '../products';
import { CHECKOUT_ROUTE, type RootParams } from '../routes';
import { BG, BORDER, ERROR, MIN_TOUCH, MUTED, PRIMARY, TEXT } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Cart'>;

export default function CartScreen({ navigation }: Props) {
  const { lines, dispatch, codes, addCode } = useCart();
  const [code, setCode] = useState('');
  const [codeMessage, setCodeMessage] = useState<string | null>(null);

  function apply() {
    const c = normalizeCode(code);
    if (!isKnownCode(c)) {
      setCodeMessage('Unknown discount code');
      return;
    }
    addCode(c);
    setCodeMessage(`Code ${c} applied`);
    setCode('');
  }

  const checkoutOk = canCheckout(lines);

  return (
    <ScrollView style={styles.container} contentContainerStyle={{ padding: 16 }}>
      {lines.length === 0 ? <Text testID="cart-empty" style={styles.muted}>Your cart is empty</Text> : null}
      {lines.map((l) => (
        <View key={l.id} style={styles.line} testID={`cart-item-${l.id}`}>
          <View style={{ flex: 1 }}>
            <Text style={styles.name}>{byId(l.id)?.name}</Text>
            <Text testID={`cart-line-total-${l.id}`} style={styles.muted}>{formatMoney(lineTotal(l))}</Text>
          </View>
          <Pressable testID={`cart-dec-${l.id}`} accessibilityLabel="Decrease quantity" style={styles.qtyBtn} onPress={() => dispatch({ type: 'dec', id: l.id })}><Text>-</Text></Pressable>
          <Text testID={`cart-qty-${l.id}`} style={styles.qty}>{l.qty}</Text>
          <Pressable testID={`cart-inc-${l.id}`} accessibilityLabel="Increase quantity" style={styles.qtyBtn} onPress={() => dispatch({ type: 'inc', id: l.id })}><Text>+</Text></Pressable>
          <Pressable testID={`cart-remove-${l.id}`} accessibilityLabel={`Remove ${byId(l.id)?.name}`} style={styles.qtyBtn} onPress={() => dispatch({ type: 'remove', id: l.id })}><Text>x</Text></Pressable>
        </View>
      ))}

      <View style={styles.codeRow}>
        <TextInput testID="discount-input" accessibilityLabel="Discount code" style={styles.input} autoCapitalize="characters" value={code} onChangeText={setCode} placeholder="Discount code" />
        <Pressable testID="discount-apply" accessibilityRole="button" style={styles.apply} onPress={apply}><Text style={styles.applyText}>Apply</Text></Pressable>
      </View>
      {codeMessage ? <Text testID="discount-message" style={codeMessage.startsWith('Unknown') ? styles.error : styles.muted}>{codeMessage}</Text> : null}

      <Text testID="cart-subtotal" style={styles.sum}>Subtotal: {formatMoney(subtotal(lines))}</Text>
      <Text testID="cart-discount" style={styles.sum}>Discount: -{formatMoney(discountCents(lines, codes))}</Text>
      <Text testID="cart-total" style={[styles.sum, { fontWeight: '700' }]}>Total: {formatMoney(total(lines, codes))}</Text>

      <Pressable
        testID="cart-checkout"
        accessibilityRole="button"
        accessibilityState={{ disabled: !checkoutOk }}
        disabled={!checkoutOk}
        style={[styles.checkout, !checkoutOk && { backgroundColor: '#9CA3AF' }]}
        onPress={() => navigation.navigate(CHECKOUT_ROUTE)}
      >
        <Text style={styles.applyText}>Checkout</Text>
      </Pressable>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: BG },
  line: { flexDirection: 'row', alignItems: 'center', borderBottomWidth: 1, borderBottomColor: BORDER, paddingVertical: 8 },
  name: { fontSize: 16, color: TEXT, fontWeight: '600' },
  muted: { color: MUTED, fontSize: 14 },
  qtyBtn: { width: MIN_TOUCH, height: MIN_TOUCH, alignItems: 'center', justifyContent: 'center' },
  qty: { minWidth: 24, textAlign: 'center', color: TEXT, fontSize: 16 },
  codeRow: { flexDirection: 'row', marginTop: 16, alignItems: 'center' },
  input: { flex: 1, borderWidth: 1, borderColor: '#767676', borderRadius: 6, height: MIN_TOUCH, paddingHorizontal: 12, fontSize: 16, color: TEXT },
  apply: { height: MIN_TOUCH, paddingHorizontal: 16, marginLeft: 8, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center' },
  applyText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
  error: { color: ERROR, fontSize: 14, marginTop: 4 },
  sum: { fontSize: 16, color: TEXT, marginTop: 8 },
  checkout: { height: MIN_TOUCH, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', marginTop: 20 },
});
