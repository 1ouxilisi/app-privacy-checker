/**
 * 数据看板屏幕
 */
import React, { useState, useEffect } from 'react';
import { View, Text, StyleSheet, ScrollView, Dimensions } from 'react-native';
import { Card, Title, Paragraph } from 'react-native-paper';
import { LineChart, PieChart } from 'react-native-chart-kit';
import AsyncStorage from '@react-native-async-storage/async-storage';

export default function DashboardScreen() {
  const [stats, setStats] = useState({
    totalScans: 0, highRisk: 0, mediumRisk: 0, lowRisk: 0, avgScore: 0, trend: [],
  });

  useEffect(() => { loadStats(); }, []);

  const loadStats = async () => {
    try {
      const saved = await AsyncStorage.getItem('scan_history');
      const history = saved ? JSON.parse(saved) : [];
      const high = history.filter(h => h.risk_level === 'high' || h.risk_level === 'critical').length;
      const medium = history.filter(h => h.risk_level === 'medium').length;
      const low = history.filter(h => h.risk_level === 'low').length;
      const avgScore = history.length > 0
        ? history.reduce((sum, h) => sum + (h.score || 0), 0) / history.length : 0;
      setStats({
        totalScans: history.length, highRisk: high, mediumRisk: medium, lowRisk: low,
        avgScore, trend: history.slice(-7).map((h, i) => ({ label: `D${i+1}`, value: h.score || 0 })),
      });
    } catch (e) { console.error(e); }
  };

  const screenWidth = Dimensions.get('window').width - 32;
  const chartConfig = {
    backgroundGradientFrom: '#16213e', backgroundGradientTo: '#16213e',
    decimalPlaces: 0, color: (opacity = 1) => `rgba(77, 171, 247, ${opacity})`,
    labelColor: (opacity = 1) => `rgba(136, 146, 176, ${opacity})`, style: { borderRadius: 16 },
  };
  const pieData = [
    { name: '高风险', population: stats.highRisk, color: '#ff6b6b', legendFontColor: '#fff', legendFontSize: 12 },
    { name: '中风险', population: stats.mediumRisk, color: '#ffd93d', legendFontColor: '#fff', legendFontSize: 12 },
    { name: '低风险', population: stats.lowRisk, color: '#6bcb77', legendFontColor: '#fff', legendFontSize: 12 },
  ];

  return (
    <ScrollView style={styles.container}>
      <Text style={styles.title}>数据看板</Text>
      <View style={styles.statsGrid}>
        <Card style={styles.statCard}><Card.Content style={{ alignItems: 'center' }}>
          <Text style={styles.statNumber}>{stats.totalScans}</Text><Text style={styles.statLabel}>总扫描</Text>
        </Card.Content></Card>
        <Card style={styles.statCard}><Card.Content style={{ alignItems: 'center' }}>
          <Text style={[styles.statNumber, { color: '#6bcb77' }]}>{stats.avgScore.toFixed(0)}</Text><Text style={styles.statLabel}>平均分</Text>
        </Card.Content></Card>
      </View>
      <View style={styles.statsGrid}>
        <Card style={[styles.statCard, { borderTopColor: '#ff6b6b', borderTopWidth: 3 }]}><Card.Content style={{ alignItems: 'center' }}>
          <Text style={[styles.statNumber, { color: '#ff6b6b' }]}>{stats.highRisk}</Text><Text style={styles.statLabel}>高风险</Text>
        </Card.Content></Card>
        <Card style={[styles.statCard, { borderTopColor: '#ffd93d', borderTopWidth: 3 }]}><Card.Content style={{ alignItems: 'center' }}>
          <Text style={[styles.statNumber, { color: '#ffd93d' }]}>{stats.mediumRisk}</Text><Text style={styles.statLabel}>中风险</Text>
        </Card.Content></Card>
        <Card style={[styles.statCard, { borderTopColor: '#6bcb77', borderTopWidth: 3 }]}><Card.Content style={{ alignItems: 'center' }}>
          <Text style={[styles.statNumber, { color: '#6bcb77' }]}>{stats.lowRisk}</Text><Text style={styles.statLabel}>低风险</Text>
        </Card.Content></Card>
      </View>
      <Card style={styles.chartCard}><Card.Content>
        <Title style={{ color: '#fff', fontSize: 16 }}>风险分布</Title>
        {stats.totalScans > 0 ? <PieChart data={pieData} width={screenWidth} height={180} chartConfig={chartConfig} accessor="population" backgroundColor="transparent" paddingLeft="15" absolute /> : <Paragraph style={{ color: '#8892b0', textAlign: 'center', padding: 20 }}>暂无数据</Paragraph>}
      </Card.Content></Card>
      <Card style={styles.chartCard}><Card.Content>
        <Title style={{ color: '#fff', fontSize: 16 }}>评分趋势</Title>
        {stats.trend.length > 0 ? <LineChart data={{ labels: stats.trend.map(t => t.label), datasets: [{ data: stats.trend.map(t => t.value) }] }} width={screenWidth} height={200} chartConfig={chartConfig} bezier style={{ marginVertical: 8, borderRadius: 16 }} /> : <Paragraph style={{ color: '#8892b0', textAlign: 'center', padding: 20 }}>暂无数据</Paragraph>}
      </Card.Content></Card>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1a1a2e', padding: 16 },
  title: { fontSize: 24, fontWeight: 'bold', color: '#fff', marginBottom: 16 },
  statsGrid: { flexDirection: 'row', marginBottom: 12 },
  statCard: { flex: 1, backgroundColor: '#16213e', borderRadius: 12, marginHorizontal: 4 },
  statNumber: { fontSize: 28, fontWeight: 'bold', color: '#4dabf7' },
  statLabel: { color: '#8892b0', fontSize: 12, marginTop: 4 },
  chartCard: { backgroundColor: '#16213e', borderRadius: 16, marginBottom: 16 },
});
