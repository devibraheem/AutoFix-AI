import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { useCart } from '../CartContext';
import { placeOrder } from '../orders';
import { total } from '../pricing';
import { formatMoney } from '../products';
import { CONFIRMATION_ROUTE, type RootParams } from '../routes';
import { BG, ERROR, MIN_TOUCH, PRIMARY, TEXT } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Checkout'>;

export default function CheckoutScreen({ navigation }: Props) {
  const { lines, codes, reset } = useCart();
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [error, setError] = useState<string | null>(null);
  const due = total(lines, codes);

  function submit() {
    if (!name.trim() || !address.trim()) {
      setError('Name and address are required');
      return;
    }
    setError(null);
    const orderId = placeOrder(reset);
    navigation.navigate(CONFIRMATION_ROUTE, { orderId, totalCents: due });
  }

  return (
    <View style={styles.container}>
      <Text style={styles.title} accessibilityRole="header">Checkout (demo, no payment)</Text>
      <Text testID="checkout-total" style={styles.text}>Amount: {formatMoney(due)}</Text>
      <TextInput testID="checkout-name" accessibilityLabel="Full name" style={styles.input} placeholder="Full name" value={name} onChangeText={setName} />
      <TextInput testID="checkout-address" accessibilityLabel="Address" style={styles.input} placeholder="Address" value={address} onChangeText={setAddress} />
      {error ? <Text testID="checkout-error" style={styles.error}>{error}</Text> : null}
      <Pressable testID="checkout-place-order" accessibilityRole="button" style={styles.button} onPress={submit}>
        <Text style={styles.buttonText}>Place demo order</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BG },
  title: { fontSize: 22, fontWeight: '700', color: TEXT },
  text: { fontSize: 16, color: TEXT, marginVertical: 12 },
  input: { borderWidth: 1, borderColor: '#767676', borderRadius: 6, height: MIN_TOUCH, paddingHorizontal: 12, fontSize: 16, color: TEXT, marginTop: 8 },
  error: { color: ERROR, marginTop: 8 },
  button: { height: MIN_TOUCH, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', marginTop: 20 },
  buttonText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
});
