import React, { useState, useEffect } from 'react';
import { View, Text, StyleSheet, StatusBar } from 'react-native';
import { NavigationContainer } from '@react-navigation/native';
import { createBottomTabNavigator } from '@react-navigation/bottom-tabs';
import { createStackNavigator } from '@react-navigation/stack';
import { Provider as PaperProvider, DefaultTheme, DarkTheme } from 'react-native-paper';
import Icon from 'react-native-vector-icons/MaterialCommunityIcons';

import HomeScreen from './src/screens/HomeScreen';
import ScanScreen from './src/screens/ScanScreen';
import ResultScreen from './src/screens/ResultScreen';
import HistoryScreen from './src/screens/HistoryScreen';
import DashboardScreen from './src/screens/DashboardScreen';
import SettingsScreen from './src/screens/SettingsScreen';
import NativeScanScreen from './src/screens/NativeScanScreen';

import { ApiProvider } from './src/services/ApiContext';
import { nativeScanner } from './src/services/NativeScanner';
import { offlineRuleEngine } from './src/services/OfflineRuleEngine';

const Tab = createBottomTabNavigator();
const Stack = createStackNavigator();

const App = () => {
  const [darkMode, setDarkMode] = useState(false);
  const [nativeAvailable, setNativeAvailable] = useState(false);

  useEffect(() => {
    // 检查原生扫描可用性
    const availability = nativeScanner.checkAvailability();
    setNativeAvailable(availability.available);

    // 初始化离线规则引擎
    offlineRuleEngine.initialize();
  }, []);

  const theme = darkMode ? DarkTheme : DefaultTheme;

  const ScanStack = () => (
    <Stack.Navigator>
      <Stack.Screen
        name="ScanMain"
        component={ScanScreen}
        options={{ title: '扫描', headerShown: false }}
      />
      <Stack.Screen
        name="NativeScan"
        component={NativeScanScreen}
        options={{ title: '原生离线扫描' }}
      />
      <Stack.Screen
        name="Result"
        component={ResultScreen}
        options={{ title: '扫描结果' }}
      />
    </Stack.Navigator>
  );

  return (
    <PaperProvider theme={theme}>
      <ApiProvider>
        <NavigationContainer>
          <StatusBar barStyle={darkMode ? 'light-content' : 'dark-content'} />
          <Tab.Navigator
            screenOptions={({ route }) => ({
              tabBarIcon: ({ focused, color, size }) => {
                let iconName;
                switch (route.name) {
                  case 'Home':
                    iconName = focused ? 'home' : 'home-outline';
                    break;
                  case 'Scan':
                    iconName = focused ? 'shield-search' : 'shield-search-outline';
                    break;
                  case 'History':
                    iconName = focused ? 'history' : 'history';
                    break;
                  case 'Dashboard':
                    iconName = focused ? 'chart-box' : 'chart-box-outline';
                    break;
                  case 'Settings':
                    iconName = focused ? 'cog' : 'cog-outline';
                    break;
                  default:
                    iconName = 'circle';
                }
                return <Icon name={iconName} size={size} color={color} />;
              },
              tabBarActiveTintColor: '#6200ee',
              tabBarInactiveTintColor: 'gray',
            })}
          >
            <Tab.Screen
              name="Home"
              component={HomeScreen}
              options={{ title: '首页' }}
            />
            <Tab.Screen
              name="Scan"
              component={ScanStack}
              options={{ title: '扫描', headerShown: false }}
            />
            <Tab.Screen
              name="History"
              component={HistoryScreen}
              options={{ title: '历史' }}
            />
            <Tab.Screen
              name="Dashboard"
              component={DashboardScreen}
              options={{ title: '看板' }}
            />
            <Tab.Screen
              name="Settings"
              component={SettingsScreen}
              options={{ title: '设置' }}
              initialParams={{ darkMode, setDarkMode, nativeAvailable }}
            />
          </Tab.Navigator>
        </NavigationContainer>
      </ApiProvider>
    </PaperProvider>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
  },
});

export default App;
