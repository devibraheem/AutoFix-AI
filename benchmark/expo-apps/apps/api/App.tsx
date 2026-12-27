import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { StatusBar } from 'expo-status-bar';
import PostsScreen from './src/screens/PostsScreen';
import SignInScreen from './src/screens/SignInScreen';
import type { RootParams } from './src/routes';

const Stack = createNativeStackNavigator<RootParams>();

export default function App() {
  return (
    <NavigationContainer>
      <StatusBar style="auto" />
      <Stack.Navigator initialRouteName="Posts">
        <Stack.Screen name="Posts" component={PostsScreen} options={{ title: 'Bench API' }} />
        <Stack.Screen name="SignIn" component={SignInScreen} />
      </Stack.Navigator>
    </NavigationContainer>
  );
}
