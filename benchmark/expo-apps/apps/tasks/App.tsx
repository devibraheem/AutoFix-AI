import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { StatusBar } from 'expo-status-bar';
import EditScreen from './src/screens/EditScreen';
import ListScreen from './src/screens/ListScreen';
import type { RootParams } from './src/routes';
import { TasksProvider } from './src/TasksContext';

const Stack = createNativeStackNavigator<RootParams>();

export default function App() {
  return (
    <TasksProvider>
      <NavigationContainer>
        <StatusBar style="auto" />
        <Stack.Navigator initialRouteName="List">
          <Stack.Screen name="List" component={ListScreen} options={{ title: 'Bench Tasks' }} />
          <Stack.Screen name="Edit" component={EditScreen} options={{ title: 'Edit task' }} />
        </Stack.Navigator>
      </NavigationContainer>
    </TasksProvider>
  );
}
