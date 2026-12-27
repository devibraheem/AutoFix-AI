import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { StatusBar } from 'expo-status-bar';
import { CartProvider } from './src/CartContext';
import CartScreen from './src/screens/CartScreen';
import CatalogScreen from './src/screens/CatalogScreen';
import CheckoutScreen from './src/screens/CheckoutScreen';
import ConfirmationScreen from './src/screens/ConfirmationScreen';
import ProductScreen from './src/screens/ProductScreen';
import type { RootParams } from './src/routes';

const Stack = createNativeStackNavigator<RootParams>();

export default function App() {
  return (
    <CartProvider>
      <NavigationContainer>
        <StatusBar style="auto" />
        <Stack.Navigator initialRouteName="Catalog">
          <Stack.Screen name="Catalog" component={CatalogScreen} options={{ title: 'Bench Shop' }} />
          <Stack.Screen name="Product" component={ProductScreen} />
          <Stack.Screen name="Cart" component={CartScreen} />
          <Stack.Screen name="Checkout" component={CheckoutScreen} />
          <Stack.Screen name="Confirmation" component={ConfirmationScreen} options={{ headerBackVisible: false }} />
        </Stack.Navigator>
      </NavigationContainer>
    </CartProvider>
  );
}
