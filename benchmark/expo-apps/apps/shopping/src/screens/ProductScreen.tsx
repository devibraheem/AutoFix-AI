import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { useCart } from '../CartContext';
import { byId, formatMoney } from '../products';
import { PRODUCT_CART_ROUTE, type RootParams } from '../routes';
import { BG, MIN_TOUCH, MUTED, PRIMARY, TEXT } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Product'>;

export default function ProductScreen({ route, navigation }: Props) {
  const { dispatch } = useCart();
  const p = byId(route.params.id);
  if (!p) return <Text testID="product-missing">Product not found</Text>;
  return (
    <View style={styles.container}>
      <Text testID="product-name" accessibilityRole="header" style={styles.title}>{p.name}</Text>
      <Text testID="product-price" style={styles.price}>{formatMoney(p.priceCents)}</Text>
      <Text style={styles.desc}>{p.description}</Text>
      <Pressable testID="product-detail-add" accessibilityRole="button" style={styles.button} onPress={() => dispatch({ type: 'add', id: p.id })}>
        <Text style={styles.buttonText}>Add to cart</Text>
      </Pressable>
      <Pressable testID="product-go-cart" accessibilityRole="button" style={styles.secondary} onPress={() => navigation.navigate(PRODUCT_CART_ROUTE)}>
        <Text style={styles.secondaryText}>Go to cart</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BG },
  title: { fontSize: 26, fontWeight: '700', color: TEXT },
  price: { fontSize: 20, color: PRIMARY, marginTop: 8 },
  desc: { fontSize: 16, color: MUTED, marginTop: 12 },
  button: { height: MIN_TOUCH, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', marginTop: 24 },
  buttonText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
  secondary: { height: MIN_TOUCH, alignItems: 'center', justifyContent: 'center', marginTop: 8 },
  secondaryText: { color: PRIMARY, fontSize: 16 },
});
