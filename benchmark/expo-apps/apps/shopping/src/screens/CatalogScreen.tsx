import React, { useMemo } from 'react';
import { FlatList, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { useCart } from '../CartContext';
import { BLOCK_MS, EXTRA_ROWS, VIRTUALISED, blockJsThread } from '../catalogConfig';
import { PRODUCTS, formatMoney, type Product } from '../products';
import { CART_ROUTE, PRODUCT_ROUTE, type RootParams } from '../routes';
import { BG, BORDER, MIN_TOUCH, MUTED, PRIMARY, TEXT } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Catalog'>;

function rows(): Product[] {
  const extra: Product[] = Array.from({ length: EXTRA_ROWS }, (_, i) => ({
    id: `x${i}`,
    name: `Sample item ${i}`,
    priceCents: 100 + (i % 50),
    description: 'Synthetic filler row used by the performance experiment.',
  }));
  return [...PRODUCTS, ...extra];
}

export default function CatalogScreen({ navigation }: Props) {
  const { dispatch, lines } = useCart();
  const data = useMemo(() => {
    blockJsThread(BLOCK_MS);
    return rows();
  }, []);
  const count = lines.reduce((n, l) => n + l.qty, 0);

  const renderRow = (item: Product) => (
    <View key={item.id} style={styles.card} testID={`product-card-${item.id}`}>
      <Pressable testID={`product-open-${item.id}`} style={styles.info} onPress={() => navigation.navigate(PRODUCT_ROUTE, { id: item.id })} accessibilityRole="button" accessibilityLabel={`Open ${item.name}`}>
        <Text style={styles.name}>{item.name}</Text>
        <Text style={styles.price}>{formatMoney(item.priceCents)}</Text>
      </Pressable>
      {/* every row has a button labelled exactly "Add": only the testID tells them apart (agent-ambiguity scenario) */}
      <Pressable testID={`product-add-${item.id}`} style={styles.add} onPress={() => dispatch({ type: 'add', id: item.id })} accessibilityRole="button">
        <Text style={styles.addText}>Add</Text>
      </Pressable>
    </View>
  );

  return (
    <View style={styles.container}>
      {VIRTUALISED ? (
        <FlatList testID="catalog-list" data={data} keyExtractor={(p) => p.id} renderItem={({ item }) => renderRow(item)} />
      ) : (
        <ScrollView testID="catalog-list">{data.map(renderRow)}</ScrollView>
      )}
      <Pressable testID="open-cart" style={styles.cartBar} accessibilityRole="button" onPress={() => navigation.navigate(CART_ROUTE)}>
        <Text style={styles.cartText}>Cart ({count})</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: BG },
  card: { flexDirection: 'row', alignItems: 'center', borderBottomWidth: 1, borderBottomColor: BORDER, paddingHorizontal: 16 },
  info: { flex: 1, minHeight: MIN_TOUCH, justifyContent: 'center', paddingVertical: 12 },
  name: { fontSize: 16, color: TEXT, fontWeight: '600' },
  price: { fontSize: 14, color: MUTED, marginTop: 2 },
  add: { minWidth: MIN_TOUCH, height: MIN_TOUCH, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 12 },
  addText: { color: '#FFFFFF', fontWeight: '600' },
  cartBar: { height: 56, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center' },
  cartText: { color: '#FFFFFF', fontSize: 16, fontWeight: '700' },
});
