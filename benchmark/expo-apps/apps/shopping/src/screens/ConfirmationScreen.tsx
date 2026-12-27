import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { formatMoney } from '../products';
import { CATALOG_ROUTE, type RootParams } from '../routes';
import { BG, MIN_TOUCH, PRIMARY, TEXT } from '../theme';

type Props = NativeStackScreenProps<RootParams, 'Confirmation'>;

export default function ConfirmationScreen({ route, navigation }: Props) {
  return (
    <View style={styles.container}>
      <Text testID="order-confirmation" accessibilityRole="header" style={styles.title}>Order placed (demo)</Text>
      <Text testID="order-id" style={styles.text}>{route.params.orderId}</Text>
      <Text testID="order-total" style={styles.text}>Total: {formatMoney(route.params.totalCents)}</Text>
      <Pressable testID="order-back" accessibilityRole="button" style={styles.button} onPress={() => navigation.popTo(CATALOG_ROUTE)}>
        <Text style={styles.buttonText}>Back to catalogue</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, backgroundColor: BG },
  title: { fontSize: 24, fontWeight: '700', color: TEXT },
  text: { fontSize: 18, color: TEXT, marginTop: 12 },
  button: { height: MIN_TOUCH, borderRadius: 6, backgroundColor: PRIMARY, alignItems: 'center', justifyContent: 'center', marginTop: 24 },
  buttonText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
});
