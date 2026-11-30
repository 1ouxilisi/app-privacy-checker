/**
 * 扫描屏幕
 */
import React, { useState } from 'react';
import { View, StyleSheet, ScrollView, Alert } from 'react-native';
import { Card, Title, Paragraph, Button, TextInput, Chip, ProgressBar, List } from 'react-native-paper';
import DocumentPicker from 'react-native-document-picker';
import RNFS from 'react-native-fs';
import { useApi } from '../services/ApiContext';

export default function ScanScreen({ navigation }) {
  const { api } = useApi();
  const [file, setFile] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [scanOptions, setScanOptions] = useState({
    deepScan: true,
    codeAudit: true,
    threatIntel: false,
    mlDetection: true,
  });

  const pickFile = async () => {
    try {
      const result = await DocumentPicker.pick({
        type: [DocumentPicker.types.allFiles],
      });
      const picked = result[0];
      if (picked.name.endsWith('.apk') || picked.name.endsWith('.ipa')) {
        setFile(picked);
      } else {
        Alert.alert('格式错误', '请选择 APK 或 IPA 文件');
      }
    } catch (err) {
      if (!DocumentPicker.isCancel(err)) {
        Alert.alert('错误', '文件选择失败');
      }
    }
  };

  const startScan = async () => {
    if (!file) {
      Alert.alert('提示', '请先选择文件');
      return;
    }
    setScanning(true);
    setProgress(0);

    try {
      // 模拟进度
      const progressInterval = setInterval(() => {
        setProgress(p => Math.min(p + 0.1, 0.9));
      }, 500);

      // 上传并扫描
      const formData = new FormData();
      formData.append('file', {
        uri: file.uri,
        name: file.name,
        type: 'application/octet-stream',
      });
      formData.append('options', JSON.stringify(scanOptions));

      const result = await api.uploadScan(formData);
      clearInterval(progressInterval);
      setProgress(1);

      setTimeout(() => {
        setScanning(false);
        navigation.navigate('Result', { scanId: result.scan_id, result });
      }, 500);
    } catch (error) {
      setScanning(false);
      Alert.alert('扫描失败', error.message || '请检查网络连接');
    }
  };

  const toggleOption = (key) => {
    setScanOptions(prev => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <ScrollView style={styles.container}>
      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff' }}>选择文件</Title>
          <Paragraph style={{ color: '#8892b0', marginBottom: 16 }}>
            支持 Android APK 和 iOS IPA 格式
          </Paragraph>
          <Button
            mode="outlined"
            onPress={pickFile}
            icon="file-upload"
            style={styles.uploadButton}
            disabled={scanning}
          >
            {file ? file.name : '选择 APK/IPA 文件'}
          </Button>
          {file && (
            <Paragraph style={{ color: '#6bcb77', marginTop: 8 }}>
              已选择: {file.name} ({(file.size / 1024 / 1024).toFixed(2)} MB)
            </Paragraph>
          )}
        </Card.Content>
      </Card>

      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>扫描选项</Title>
          <List.Item
            title="深度扫描"
            description="完整的静态分析和代码审计"
            left={props => <List.Icon {...props} icon="magnify" color="#4dabf7" />}
            right={() => (
              <Chip
                selected={scanOptions.deepScan}
                onPress={() => toggleOption('deepScan')}
                style={{ backgroundColor: scanOptions.deepScan ? '#4dabf7' : '#2a2a4a' }}
                textStyle={{ color: '#fff' }}
              >
                {scanOptions.deepScan ? '开启' : '关闭'}
              </Chip>
            )}
          />
          <List.Item
            title="代码安全审计"
            description="8大类代码漏洞检测"
            left={props => <List.Icon {...props} icon="bug" color="#ff6b6b" />}
            right={() => (
              <Chip
                selected={scanOptions.codeAudit}
                onPress={() => toggleOption('codeAudit')}
                style={{ backgroundColor: scanOptions.codeAudit ? '#4dabf7' : '#2a2a4a' }}
                textStyle={{ color: '#fff' }}
              >
                {scanOptions.codeAudit ? '开启' : '关闭'}
              </Chip>
            )}
          />
          <List.Item
            title="AI 异常检测"
            description="深度学习恶意应用识别"
            left={props => <List.Icon {...props} icon="robot" color="#ffd93d" />}
            right={() => (
              <Chip
                selected={scanOptions.mlDetection}
                onPress={() => toggleOption('mlDetection')}
                style={{ backgroundColor: scanOptions.mlDetection ? '#4dabf7' : '#2a2a4a' }}
                textStyle={{ color: '#fff' }}
              >
                {scanOptions.mlDetection ? '开启' : '关闭'}
              </Chip>
            )}
          />
          <List.Item
            title="威胁情报查询"
            description="VirusTotal 实时查询"
            left={props => <List.Icon {...props} icon="cloud-sync" color="#a78bfa" />}
            right={() => (
              <Chip
                selected={scanOptions.threatIntel}
                onPress={() => toggleOption('threatIntel')}
                style={{ backgroundColor: scanOptions.threatIntel ? '#4dabf7' : '#2a2a4a' }}
                textStyle={{ color: '#fff' }}
              >
                {scanOptions.threatIntel ? '开启' : '关闭'}
              </Chip>
            )}
          />
        </Card.Content>
      </Card>

      {scanning && (
        <Card style={styles.card}>
          <Card.Content>
            <Title style={{ color: '#fff', fontSize: 16 }}>正在扫描...</Title>
            <ProgressBar progress={progress} color="#4dabf7" style={{ height: 8, borderRadius: 4 }} />
            <Paragraph style={{ color: '#8892b0', marginTop: 8 }}>
              {Math.round(progress * 100)}% - 分析应用结构和权限...
            </Paragraph>
          </Card.Content>
        </Card>
      )}

      <Button
        mode="contained"
        onPress={startScan}
        icon="magnify-scan"
        style={styles.scanButton}
        disabled={scanning || !file}
        loading={scanning}
      >
        {scanning ? '扫描中...' : '开始扫描'}
      </Button>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1a1a2e', padding: 16 },
  card: { backgroundColor: '#16213e', borderRadius: 16, marginBottom: 16 },
  uploadButton: { borderColor: '#4dabf7', borderWidth: 1 },
  scanButton: { backgroundColor: '#4dabf7', marginTop: 8, marginBottom: 32, paddingVertical: 4 },
});
