/**
 * 首页屏幕
 */
import React from 'react';
import { View, Text, StyleSheet, ScrollView, TouchableOpacity } from 'react-native';
import { Card, Title, Paragraph, Button, Chip, Avatar } from 'react-native-paper';
import Icon from 'react-native-vector-icons/MaterialCommunityIcons';

export default function HomeScreen({ navigation }) {
  const features = [
    { icon: 'shield-check', title: '隐私合规检测', desc: 'APK/IPA 双平台静态检测', color: '#4dabf7' },
    { icon: 'bug', title: '代码安全审计', desc: '8大类代码安全漏洞检测', color: '#ff6b6b' },
    { icon: 'chart-line', title: '数据看板', desc: '可视化检测趋势和风险分布', color: '#6bcb77' },
    { icon: 'robot', title: 'AI 异常检测', desc: '深度学习恶意应用识别', color: '#ffd93d' },
    { icon: 'cloud-sync', title: '威胁情报', desc: 'VirusTotal 实时威胁查询', color: '#a78bfa' },
    { icon: 'file-document', title: '多格式报告', desc: 'HTML/PDF/Word/Excel 导出', color: '#f472b6' },
  ];

  return (
    <ScrollView style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.title}>App 隐私合规检测</Text>
        <Text style={styles.subtitle}>v13.0 企业级移动安全检测平台</Text>
      </View>

      <Card style={styles.scanCard}>
        <Card.Content>
          <View style={styles.scanHeader}>
            <Avatar.Icon size={48} icon="magnify-scan" style={{ backgroundColor: '#4dabf7' }} />
            <View style={{ marginLeft: 16, flex: 1 }}>
              <Title style={{ color: '#fff' }}>开始检测</Title>
              <Paragraph style={{ color: '#8892b0' }}>上传 APK 或 IPA 文件进行隐私合规检测</Paragraph>
            </View>
          </View>
          <Button
            mode="contained"
            style={styles.scanButton}
            onPress={() => navigation.navigate('Scan')}
            icon="upload"
          >
            选择文件扫描
          </Button>
        </Card.Content>
      </Card>

      <Text style={styles.sectionTitle}>核心功能</Text>
      <View style={styles.featuresGrid}>
        {features.map((feature, index) => (
          <TouchableOpacity key={index} style={styles.featureCard}>
            <Icon name={feature.icon} size={32} color={feature.color} />
            <Text style={styles.featureTitle}>{feature.title}</Text>
            <Text style={styles.featureDesc}>{feature.desc}</Text>
          </TouchableOpacity>
        ))}
      </View>

      <Card style={styles.statsCard}>
        <Card.Content>
          <Title style={{ color: '#fff', fontSize: 16 }}>检测能力</Title>
          <View style={styles.statsRow}>
            <View style={styles.statItem}>
              <Text style={styles.statNumber}>107</Text>
              <Text style={styles.statLabel}>检测规则</Text>
            </View>
            <View style={styles.statItem}>
              <Text style={styles.statNumber}>6</Text>
              <Text style={styles.statLabel}>报告格式</Text>
            </View>
            <View style={styles.statItem}>
              <Text style={styles.statNumber}>2</Text>
              <Text style={styles.statLabel}>支持平台</Text>
            </View>
            <View style={styles.statItem}>
              <Text style={styles.statNumber}>8</Text>
              <Text style={styles.statLabel}>审计类别</Text>
            </View>
          </View>
        </Card.Content>
      </Card>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1a1a2e' },
  header: { padding: 20, paddingTop: 40 },
  title: { fontSize: 28, fontWeight: 'bold', color: '#fff' },
  subtitle: { fontSize: 14, color: '#8892b0', marginTop: 4 },
  scanCard: { margin: 16, backgroundColor: '#16213e', borderRadius: 16 },
  scanHeader: { flexDirection: 'row', alignItems: 'center', marginBottom: 16 },
  scanButton: { marginTop: 8, backgroundColor: '#4dabf7' },
  sectionTitle: { fontSize: 18, fontWeight: 'bold', color: '#fff', marginHorizontal: 16, marginTop: 8, marginBottom: 12 },
  featuresGrid: { flexDirection: 'row', flexWrap: 'wrap', paddingHorizontal: 8 },
  featureCard: {
    width: '50%',
    padding: 12,
    backgroundColor: '#16213e',
    margin: 4,
    borderRadius: 12,
    alignItems: 'center',
  },
  featureTitle: { color: '#fff', fontSize: 14, fontWeight: '600', marginTop: 8, textAlign: 'center' },
  featureDesc: { color: '#8892b0', fontSize: 11, marginTop: 4, textAlign: 'center' },
  statsCard: { margin: 16, backgroundColor: '#16213e', borderRadius: 16, marginBottom: 32 },
  statsRow: { flexDirection: 'row', justifyContent: 'space-around', marginTop: 12 },
  statItem: { alignItems: 'center' },
  statNumber: { fontSize: 24, fontWeight: 'bold', color: '#4dabf7' },
  statLabel: { fontSize: 12, color: '#8892b0', marginTop: 4 },
});
