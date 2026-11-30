/**
 * 检测结果屏幕
 */
import React, { useState, useEffect } from 'react';
import { View, Text, StyleSheet, ScrollView, Share } from 'react-native';
import { Card, Title, Paragraph, Button, Chip, DataTable, Divider } from 'react-native-paper';
import { useApi } from '../services/ApiContext';

export default function ResultScreen({ route, navigation }) {
  const { result, scanId } = route.params;
  const [activeTab, setActiveTab] = useState('summary');

  const summary = result?.summary || { high: 0, medium: 0, low: 0, total: 0 };
  const findings = result?.results || [];
  const appInfo = result?.scan_data || {};

  const getRiskColor = (level) => {
    const colors = { high: '#ff6b6b', medium: '#ffd93d', low: '#6bcb77' };
    return colors[level] || '#8892b0';
  };

  const exportReport = async (format) => {
    try {
      const url = await api.exportReport(scanId, format);
      Share.share({ url, message: `隐私合规检测报告 - ${format.toUpperCase()}` });
    } catch (error) {
      Alert.alert('导出失败', error.message);
    }
  };

  return (
    <ScrollView style={styles.container}>
      <Card style={styles.scoreCard}>
        <Card.Content style={{ alignItems: 'center' }}>
          <Text style={styles.scoreLabel}>合规评分</Text>
          <Text style={[styles.scoreValue, { color: summary.total > 20 ? '#ff6b6b' : summary.total > 10 ? '#ffd93d' : '#6bcb77' }]}>
            {Math.max(0, 100 - summary.high * 5 - summary.medium * 2 - summary.low * 0.5).toFixed(1)}
          </Text>
          <Text style={styles.scoreSub}>满分 100</Text>
        </Card.Content>
      </Card>

      <View style={styles.riskRow}>
        <View style={[styles.riskItem, { borderColor: '#ff6b6b' }]}>
          <Text style={[styles.riskNumber, { color: '#ff6b6b' }]}>{summary.high}</Text>
          <Text style={styles.riskLabel}>高风险</Text>
        </View>
        <View style={[styles.riskItem, { borderColor: '#ffd93d' }]}>
          <Text style={[styles.riskNumber, { color: '#ffd93d' }]}>{summary.medium}</Text>
          <Text style={styles.riskLabel}>中风险</Text>
        </View>
        <View style={[styles.riskItem, { borderColor: '#6bcb77' }]}>
          <Text style={[styles.riskNumber, { color: '#6bcb77' }]}>{summary.low}</Text>
          <Text style={styles.riskLabel}>低风险</Text>
        </View>
      </View>

      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>应用信息</Title>
          <DataTable>
            <DataTable.Row>
              <DataTable.Cell textStyle={{ color: '#8892b0' }}>应用名称</DataTable.Cell>
              <DataTable.Cell textStyle={{ color: '#fff' }}>{appInfo.app_name || '-'}</DataTable.Cell>
            </DataTable.Row>
            <DataTable.Row>
              <DataTable.Cell textStyle={{ color: '#8892b0' }}>包名</DataTable.Cell>
              <DataTable.Cell textStyle={{ color: '#fff' }}>{appInfo.package_name || '-'}</DataTable.Cell>
            </DataTable.Row>
            <DataTable.Row>
              <DataTable.Cell textStyle={{ color: '#8892b0' }}>版本</DataTable.Cell>
              <DataTable.Cell textStyle={{ color: '#fff' }}>{appInfo.version_name || '-'}</DataTable.Cell>
            </DataTable.Row>
            <DataTable.Row>
              <DataTable.Cell textStyle={{ color: '#8892b0' }}>权限数</DataTable.Cell>
              <DataTable.Cell textStyle={{ color: '#fff' }}>{(appInfo.permissions || []).length}</DataTable.Cell>
            </DataTable.Row>
          </DataTable>
        </Card.Content>
      </Card>

      <View style={styles.tabs}>
        {['summary', 'high', 'medium', 'low'].map(tab => (
          <Chip
            key={tab}
            selected={activeTab === tab}
            onPress={() => setActiveTab(tab)}
            style={[styles.tab, activeTab === tab && styles.tabActive]}
            textStyle={{ color: activeTab === tab ? '#fff' : '#8892b0' }}
          >
            {tab === 'summary' ? '全部' : tab === 'high' ? `高风险 ${summary.high}` : tab === 'medium' ? `中风险 ${summary.medium}` : `低风险 ${summary.low}`}
          </Chip>
        ))}
      </View>

      {findings.filter(f => activeTab === 'summary' || f.level === activeTab).slice(0, 20).map((finding, idx) => (
        <Card key={idx} style={[styles.findingCard, { borderLeftColor: getRiskColor(finding.level), borderLeftWidth: 4 }]}>
          <Card.Content>
            <View style={{ flexDirection: 'row', justifyContent: 'space-between' }}>
              <Text style={styles.findingTitle}>{finding.name || finding.id}</Text>
              <Chip style={{ backgroundColor: getRiskColor(finding.level) }} textStyle={{ color: '#000', fontSize: 10 }}>
                {finding.level}
              </Chip>
            </View>
            <Paragraph style={{ color: '#8892b0', marginTop: 4, fontSize: 12 }}>
              {finding.description || ''}
            </Paragraph>
          </Card.Content>
        </Card>
      ))}

      <Card style={styles.card}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>导出报告</Title>
          <View style={styles.exportRow}>
            {['html', 'pdf', 'word', 'excel', 'json', 'csv'].map(format => (
              <Button
                key={format}
                mode="outlined"
                compact
                onPress={() => exportReport(format)}
                style={styles.exportButton}
                labelStyle={{ fontSize: 11 }}
              >
                {format.toUpperCase()}
              </Button>
            ))}
          </View>
        </Card.Content>
      </Card>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1a1a2e', padding: 16 },
  scoreCard: { backgroundColor: '#16213e', borderRadius: 16, marginBottom: 16 },
  scoreLabel: { color: '#8892b0', fontSize: 14 },
  scoreValue: { fontSize: 56, fontWeight: 'bold', marginVertical: 8 },
  scoreSub: { color: '#8892b0', fontSize: 12 },
  riskRow: { flexDirection: 'row', justifyContent: 'space-between', marginBottom: 16 },
  riskItem: { flex: 1, alignItems: 'center', padding: 12, backgroundColor: '#16213e', borderRadius: 12, marginHorizontal: 4, borderWidth: 1 },
  riskNumber: { fontSize: 28, fontWeight: 'bold' },
  riskLabel: { color: '#8892b0', fontSize: 12, marginTop: 4 },
  card: { backgroundColor: '#16213e', borderRadius: 16, marginBottom: 16 },
  tabs: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 12 },
  tab: { backgroundColor: '#2a2a4a', marginRight: 8, marginBottom: 8 },
  tabActive: { backgroundColor: '#4dabf7' },
  findingCard: { backgroundColor: '#16213e', borderRadius: 8, marginBottom: 8 },
  findingTitle: { color: '#fff', fontSize: 14, fontWeight: '600', flex: 1 },
  exportRow: { flexDirection: 'row', flexWrap: 'wrap', marginTop: 8 },
  exportButton: { marginRight: 8, marginBottom: 8, borderColor: '#4dabf7' },
});
