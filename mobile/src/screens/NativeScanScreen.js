import React, { useState, useCallback } from 'react';
import {
  View, Text, StyleSheet, ScrollView, TouchableOpacity,
  ProgressBarAndroid, ActivityIndicator, Alert, Platform
} from 'react-native';
import { Card, Button, IconButton, Divider, Chip } from 'react-native-paper';
import { nativeScanner } from '../services/NativeScanner';
import { offlineRuleEngine } from '../services/OfflineRuleEngine';

const NativeScanScreen = ({ navigation }) => {
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [progressText, setProgressText] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [ruleResult, setRuleResult] = useState(null);
  const [error, setError] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);

  const handlePickFile = useCallback(async () => {
    try {
      // 使用文件选择器（实际项目中需要集成react-native-document-picker）
      // 这里简化处理，实际使用时需要替换
      Alert.alert(
        '选择APK文件',
        '请选择要扫描的APK文件',
        [
          { text: '取消', style: 'cancel' },
          {
            text: '模拟扫描',
            onPress: () => {
              setSelectedFile({ uri: 'simulated_apk', name: 'test_app.apk', size: 12582912 });
              setScanResult(null);
              setRuleResult(null);
              setError(null);
            }
          }
        ]
      );
    } catch (err) {
      setError('文件选择失败: ' + err.message);
    }
  }, []);

  const handleStartScan = useCallback(async () => {
    if (!selectedFile) {
      Alert.alert('提示', '请先选择APK文件');
      return;
    }

    setScanning(true);
    setProgress(0);
    setProgressText('准备扫描...');
    setError(null);
    setScanResult(null);
    setRuleResult(null);

    try {
      // 检查原生扫描可用性
      const availability = nativeScanner.checkAvailability();
      if (!availability.available) {
        setError('原生扫描不可用: ' + availability.reason);
        setScanning(false);
        return;
      }

      // 执行完整离线扫描
      const result = await nativeScanner.fullScan(
        selectedFile.uri,
        {},
        (prog, text) => {
          setProgress(prog / 100);
          setProgressText(text);
        }
      );

      setScanResult(result);

      // 执行离线规则检测
      if (result && result.manifest) {
        const ruleRes = offlineRuleEngine.scan(result);
        setRuleResult(ruleRes);
      }

      setProgress(1);
      setProgressText('扫描完成');
    } catch (err) {
      setError('扫描失败: ' + err.message);
    } finally {
      setScanning(false);
    }
  }, [selectedFile]);

  const getSeverityColor = (severity) => {
    const colors = {
      critical: '#dc3545',
      high: '#fd7e14',
      medium: '#ffc107',
      low: '#20c997',
      info: '#17a2b8',
    };
    return colors[severity] || '#6c757d';
  };

  const getSeverityLabel = (severity) => {
    const labels = {
      critical: '严重',
      high: '高危',
      medium: '中危',
      low: '低危',
      info: '信息',
    };
    return labels[severity] || severity;
  };

  return (
    <ScrollView style={styles.container}>
      <Card style={styles.card}>
        <Card.Content>
          <Text style={styles.title}>原生离线扫描</Text>
          <Text style={styles.subtitle}>
            在手机本地直接扫描APK，无需联网，保护隐私
          </Text>

          <View style={styles.section}>
            <Text style={styles.sectionTitle}>扫描文件</Text>
            {selectedFile ? (
              <View style={styles.fileInfo}>
                <Text style={styles.fileName}>{selectedFile.name}</Text>
                <Text style={styles.fileSize}>
                  {(selectedFile.size / 1024 / 1024).toFixed(2)} MB
                </Text>
              </View>
            ) : (
              <Text style={styles.placeholder}>未选择文件</Text>
            )}
            <Button
              mode="outlined"
              onPress={handlePickFile}
              disabled={scanning}
              style={styles.button}
              icon="file-document"
            >
              选择APK文件
            </Button>
          </View>

          <Button
            mode="contained"
            onPress={handleStartScan}
            disabled={scanning || !selectedFile}
            style={styles.scanButton}
            icon="shield-search"
          >
            {scanning ? '扫描中...' : '开始扫描'}
          </Button>

          {scanning && (
            <View style={styles.progressContainer}>
              <ProgressBarAndroid
                styleAttr="Horizontal"
                indeterminate={false}
                progress={progress}
                color="#6200ee"
              />
              <Text style={styles.progressText}>
                {Math.round(progress * 100)}% - {progressText}
              </Text>
            </View>
          )}

          {error && (
            <View style={styles.errorContainer}>
              <Text style={styles.errorText}>{error}</Text>
            </View>
          )}
        </Card.Content>
      </Card>

      {scanResult && (
        <Card style={styles.card}>
          <Card.Content>
            <Text style={styles.title}>扫描结果</Text>

            <View style={styles.resultGrid}>
              <View style={styles.resultItem}>
                <Text style={styles.resultValue}>{scanResult.permissions?.length || 0}</Text>
                <Text style={styles.resultLabel}>权限</Text>
              </View>
              <View style={styles.resultItem}>
                <Text style={styles.resultValue}>{scanResult.sdks?.length || 0}</Text>
                <Text style={styles.resultLabel}>SDK</Text>
              </View>
              <View style={styles.resultItem}>
                <Text style={styles.resultValue}>{scanResult.components?.activities?.length || 0}</Text>
                <Text style={styles.resultLabel}>Activity</Text>
              </View>
              <View style={styles.resultItem}>
                <Text style={styles.resultValue}>{scanResult.components?.services?.length || 0}</Text>
                <Text style={styles.resultLabel}>Service</Text>
              </View>
            </View>

            {scanResult.certificate && (
              <View style={styles.section}>
                <Text style={styles.sectionTitle}>签名证书</Text>
                <Text style={styles.detailText}>
                  签名算法: {scanResult.certificate.signatureAlgorithm || '未知'}
                </Text>
                <Text style={styles.detailText}>
                  颁发者: {scanResult.certificate.issuer || '未知'}
                </Text>
                <Text style={styles.detailText}>
                  有效期至: {scanResult.certificate.validUntil || '未知'}
                </Text>
              </View>
            )}
          </Card.Content>
        </Card>
      )}

      {ruleResult && (
        <Card style={styles.card}>
          <Card.Content>
            <Text style={styles.title}>离线规则检测</Text>

            <View style={styles.scoreContainer}>
              <Text style={styles.scoreValue}>{ruleResult.compliance_score}</Text>
              <Text style={styles.scoreLabel}>合规评分</Text>
            </View>

            <View style={styles.summaryRow}>
              <Chip style={[styles.chip, { backgroundColor: getSeverityColor('critical') }]}>
                <Text style={styles.chipText}>
                  严重 {ruleResult.by_severity?.critical || 0}
                </Text>
              </Chip>
              <Chip style={[styles.chip, { backgroundColor: getSeverityColor('high') }]}>
                <Text style={styles.chipText}>
                  高危 {ruleResult.by_severity?.high || 0}
                </Text>
              </Chip>
              <Chip style={[styles.chip, { backgroundColor: getSeverityColor('medium') }]}>
                <Text style={styles.chipText}>
                  中危 {ruleResult.by_severity?.medium || 0}
                </Text>
              </Chip>
            </View>

            <Divider style={styles.divider} />

            <Text style={styles.sectionTitle}>检测到的问题 ({ruleResult.matched_count || 0})</Text>
            {ruleResult.matched_rules?.map((rule, index) => (
              <View key={index} style={styles.ruleItem}>
                <View style={[styles.severityBadge, { backgroundColor: getSeverityColor(rule.severity) }]}>
                  <Text style={styles.severityText}>{getSeverityLabel(rule.severity)}</Text>
                </View>
                <View style={styles.ruleContent}>
                  <Text style={styles.ruleName}>{rule.name}</Text>
                  <Text style={styles.ruleDesc}>{rule.description}</Text>
                </View>
              </View>
            ))}

            {ruleResult.recommendations?.length > 0 && (
              <View style={styles.section}>
                <Text style={styles.sectionTitle}>安全建议</Text>
                {ruleResult.recommendations.map((rec, index) => (
                  <Text key={index} style={styles.recommendation}>
                    • {rec}
                  </Text>
                ))}
              </View>
            )}
          </Card.Content>
        </Card>
      )}

      <View style={styles.footer}>
        <Button
          mode="text"
          onPress={() => navigation.goBack()}
          icon="arrow-left"
        >
          返回
        </Button>
      </View>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#f5f5f5',
    padding: 12,
  },
  card: {
    marginBottom: 12,
    elevation: 2,
  },
  title: {
    fontSize: 18,
    fontWeight: 'bold',
    marginBottom: 4,
    color: '#333',
  },
  subtitle: {
    fontSize: 13,
    color: '#666',
    marginBottom: 12,
  },
  section: {
    marginTop: 12,
  },
  sectionTitle: {
    fontSize: 15,
    fontWeight: '600',
    marginBottom: 8,
    color: '#444',
  },
  fileInfo: {
    backgroundColor: '#e3f2fd',
    padding: 10,
    borderRadius: 6,
    marginBottom: 8,
  },
  fileName: {
    fontSize: 14,
    fontWeight: '500',
    color: '#1565c0',
  },
  fileSize: {
    fontSize: 12,
    color: '#666',
    marginTop: 2,
  },
  placeholder: {
    fontSize: 14,
    color: '#999',
    marginBottom: 8,
    fontStyle: 'italic',
  },
  button: {
    marginTop: 4,
  },
  scanButton: {
    marginTop: 16,
    backgroundColor: '#6200ee',
  },
  progressContainer: {
    marginTop: 16,
  },
  progressText: {
    fontSize: 12,
    color: '#666',
    marginTop: 6,
    textAlign: 'center',
  },
  errorContainer: {
    marginTop: 12,
    backgroundColor: '#ffebee',
    padding: 10,
    borderRadius: 6,
  },
  errorText: {
    color: '#c62828',
    fontSize: 13,
  },
  resultGrid: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    marginTop: 8,
  },
  resultItem: {
    width: '25%',
    alignItems: 'center',
    padding: 8,
  },
  resultValue: {
    fontSize: 22,
    fontWeight: 'bold',
    color: '#6200ee',
  },
  resultLabel: {
    fontSize: 11,
    color: '#666',
    marginTop: 2,
  },
  detailText: {
    fontSize: 13,
    color: '#555',
    marginBottom: 4,
  },
  scoreContainer: {
    alignItems: 'center',
    padding: 16,
    backgroundColor: '#f3e5f5',
    borderRadius: 8,
    marginBottom: 12,
  },
  scoreValue: {
    fontSize: 36,
    fontWeight: 'bold',
    color: '#7b1fa2',
  },
  scoreLabel: {
    fontSize: 13,
    color: '#666',
    marginTop: 4,
  },
  summaryRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    marginBottom: 8,
  },
  chip: {
    margin: 3,
  },
  chipText: {
    color: '#fff',
    fontSize: 11,
    fontWeight: '500',
  },
  divider: {
    marginVertical: 12,
  },
  ruleItem: {
    flexDirection: 'row',
    marginBottom: 10,
    padding: 8,
    backgroundColor: '#fafafa',
    borderRadius: 6,
  },
  severityBadge: {
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 4,
    marginRight: 8,
    alignSelf: 'flex-start',
  },
  severityText: {
    color: '#fff',
    fontSize: 10,
    fontWeight: 'bold',
  },
  ruleContent: {
    flex: 1,
  },
  ruleName: {
    fontSize: 13,
    fontWeight: '600',
    color: '#333',
    marginBottom: 2,
  },
  ruleDesc: {
    fontSize: 12,
    color: '#666',
  },
  recommendation: {
    fontSize: 12,
    color: '#555',
    marginBottom: 4,
    lineHeight: 18,
  },
  footer: {
    padding: 16,
    alignItems: 'center',
  },
});

export default NativeScanScreen;
