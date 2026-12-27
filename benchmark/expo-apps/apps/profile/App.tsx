import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { StatusBar } from 'expo-status-bar';
import { ProfileProvider } from './src/ProfileContext';
import FormScreen from './src/screens/FormScreen';
import SummaryScreen from './src/screens/SummaryScreen';
import type { RootParams } from './src/routes';

const Stack = createNativeStackNavigator<RootParams>();

export default function App() {
  return (
    <ProfileProvider>
      <NavigationContainer>
        <StatusBar style="auto" />
        <Stack.Navigator initialRouteName="Form">
          <Stack.Screen name="Form" component={FormScreen} options={{ title: 'Bench Profile' }} />
          <Stack.Screen name="Summary" component={SummaryScreen} />
        </Stack.Navigator>
      </NavigationContainer>
    </ProfileProvider>
  );
}
