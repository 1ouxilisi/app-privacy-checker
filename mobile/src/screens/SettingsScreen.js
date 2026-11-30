/**
 * 设置屏幕
 */
import React, { useState } from 'react';
import { View, StyleSheet, ScrollView, Alert } from 'react-native';
import { Card, Title, List, Switch, TextInput, Button, Divider, Chip } from 'react-native-paper';
import AsyncStorage from '@react-native-async-storage/async-storage';

export default function SettingsScreen() {
  const [apiUrl, setApiUrl] = useState('http://192.168.1.100:5000');
  const [apiKey, setApiKey] = useState('');
  const [autoSave, setAutoSave] = useState(true);
  const [darkMode, setDarkMode] = useState(true);
  const [notifications, setNotifications] = useState(true);
  const [defaultFormat, setDefaultFormat] = useState('html');

  const saveSettings = async () => {
    try {
      await AsyncStorage.setItem('settings', JSON.stringify({
        apiUrl, apiKey, autoSave, darkMode, notifications, defaultFormat,
      }));
      Alert.alert('成功', '设置已保存');
    } catch (e) {
      Alert.alert('错误', '保存失败');
    }
  };

  const clearHistory = () => {
    Alert.alert('确认', '确定要清除所有扫描历史吗？', [
      { text: '取消', style: 'cancel' },
      { text: '清除', style: 'destructive', onPress: async () => {
        await AsyncStorage.removeItem('scan_history');
        Alert.alert('成功', '历史记录已清除');
      }},
    ]);
  };

  return (
    <ScrollView style={styles.container}>
      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>服务器配置</Title>
          <TextInput
            label="API 地址"
            value={apiUrl}
            onChangeText={setApiUrl}
            style={styles.input}
            theme={{ colors: { text: '#fff', placeholder: '#8892b0' } }}
          />
          <TextInput
            label="API Key（可选）"
            value={apiKey}
            onChangeText={setApiKey}
            style={styles.input}
            secureTextEntry
            theme={{ colors: { text: '#fff', placeholder: '#8892b0' } }}
          />
        </Card.Content>
      </Card>

      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>扫描设置</Title>
          <List.Item
            title="自动保存结果"
            description="扫描完成后自动保存到本地"
            left={props => <List.Icon {...props} icon="content-save" color="#4dabf7" />}
            right={() => <Switch value={autoSave} onValueChange={setAutoSave} />}
          />
          <Divider style={{ backgroundColor: '#2a2a4a' }} />
          <List.Item
            title="默认报告格式"
            description="选择默认导出的报告格式"
            left={props => <List.Icon {...props} icon="file-document" color="#4dabf7" />}
            right={() => (
              <View style={{ flexDirection: 'row' }}>
                {['html', 'pdf', 'json'].map(f => (
                  <Chip key={f} selected={defaultFormat === f} onPress={() => setDefaultFormat(f)}
                    style={[styles.formatChip, defaultFormat === f && styles.formatActive]}
                    textStyle={{ color: defaultFormat === f ? '#fff' : '#8892b0', fontSize: 10 }}>
                    {f.toUpperCase()}
                  </Chip>
                ))}
              </View>
            )}
          />
        </Card.Content>
      </Card>

      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>应用设置</Title>
          <List.Item
            title="深色模式"
            description="使用深色主题"
            left={props => <List.Icon {...props} icon="theme-light-dark" color="#4dabf7" />}
            right={() => <Switch value={darkMode} onValueChange={setDarkMode} />}
          />
          <Divider style={{ backgroundColor: '#2a2a4a' }} />
          <List.Item
            title="推送通知"
            description="扫描完成时发送通知"
            left={props => <List.Icon {...props} icon="bell" color="#4dabf7" />}
            right={() => <Switch value={notifications} onValueChange={setNotifications} />}
          />
        </Card.Content>
      </Card>

      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>数据管理</Title>
          <Button mode="outlined" icon="delete-sweep" onPress={clearHistory}
            style={styles.dangerButton} labelStyle={{ color: '#ff6b6b' }}>
            清除扫描历史
          </Button>
        </Card.Content>
      </Card>

      <Card style={styles.card}>
        <Card.Content style={{ alignItems: 'center' }}>
          <Title style={{ color: '#fff', fontSize: 14 }}>App 隐私合规检测工具</Title>
          <Text style={{ color: '#8892b0', fontSize: 12 }}>版本 v13.0.0</Text>
          <Text style={{ color: '#555', fontSize: 10, marginTop: 4 }}>企业级移动安全检测平台</Text>
        </Card.Content>
      </Card>

      <Button mode="contained" onPress={saveSettings} icon="content-save"
        style={styles.saveButton}>
        保存设置
      </Button>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1a1a2e', padding: 16 },
  card: { backgroundColor: '#16213e', borderRadius: 16, marginBottom: 16 },
  input: { backgroundColor: '#1a1a2e', marginBottom: 12 },
  formatChip: { backgroundColor: '#2a2a4a', marginLeft: 4 },
  formatActive: { backgroundColor: '#4dabf7' },
  dangerButton: { borderColor: '#ff6b6b', marginTop: 8 },
  saveButton: { backgroundColor: '#4dabf7', marginBottom: 32, paddingVertical: 4 },
});
