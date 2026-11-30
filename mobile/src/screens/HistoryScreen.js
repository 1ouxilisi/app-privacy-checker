/**
 * 历史记录屏幕
 */
import React, { useState, useEffect } from 'react';
import { View, Text, StyleSheet, FlatList, TouchableOpacity } from 'react-native';
import { Card, Title, Paragraph, Chip, Searchbar, FAB } from 'react-native-paper';
import AsyncStorage from '@react-native-async-storage/async-storage';

export default function HistoryScreen({ navigation }) {
  const [history, setHistory] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [filter, setFilter] = useState('all');

  useEffect(() => {
    loadHistory();
  }, []);

  const loadHistory = async () => {
    try {
      const saved = await AsyncStorage.getItem('scan_history');
      if (saved) setHistory(JSON.parse(saved));
    } catch (e) { console.error(e); }
  };

  const filtered = history.filter(item => {
    const matchSearch = item.app_name?.toLowerCase().includes(searchQuery.toLowerCase()) ||
                       item.package_name?.toLowerCase().includes(searchQuery.toLowerCase());
    const matchFilter = filter === 'all' || item.risk_level === filter;
    return matchSearch && matchFilter;
  });

  const getRiskColor = (level) => {
    const colors = { critical: '#ff6b6b', high: '#ff6b6b', medium: '#ffd93d', low: '#6bcb77', safe: '#6bcb77' };
    return colors[level] || '#8892b0';
  };

  const renderItem = ({ item }) => (
    <TouchableOpacity onPress={() => navigation.navigate('Result', { scanId: item.id, result: item })}>
      <Card style={[styles.card, { borderLeftColor: getRiskColor(item.risk_level), borderLeftWidth: 4 }]}>
        <Card.Content>
          <View style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <View style={{ flex: 1 }}>
              <Title style={{ color: '#fff', fontSize: 15 }}>{item.app_name || '未知应用'}</Title>
              <Paragraph style={{ color: '#8892b0', fontSize: 11 }}>{item.package_name}</Paragraph>
            </View>
            <Chip style={{ backgroundColor: getRiskColor(item.risk_level) }} textStyle={{ color: '#000', fontSize: 10 }}>
              {item.score?.toFixed(0) || '-'}分
            </Chip>
          </View>
          <View style={styles.metaRow}>
            <Text style={styles.metaText}>{item.scanned_at}</Text>
            <Text style={styles.metaText}>高{item.summary?.high || 0} 中{item.summary?.medium || 0} 低{item.summary?.low || 0}</Text>
          </View>
        </Card.Content>
      </Card>
    </TouchableOpacity>
  );

  return (
    <View style={styles.container}>
      <Searchbar
        placeholder="搜索历史记录"
        onChangeText={setSearchQuery}
        value={searchQuery}
        style={styles.searchbar}
        theme={{ colors: { text: '#fff', placeholder: '#8892b0' } }}
      />
      <View style={styles.filterRow}>
        {['all', 'high', 'medium', 'low'].map(f => (
          <Chip
            key={f}
            selected={filter === f}
            onPress={() => setFilter(f)}
            style={[styles.filterChip, filter === f && styles.filterActive]}
            textStyle={{ color: filter === f ? '#fff' : '#8892b0', fontSize: 11 }}
          >
            {f === 'all' ? '全部' : f === 'high' ? '高风险' : f === 'medium' ? '中风险' : '低风险'}
          </Chip>
        ))}
      </View>
      <FlatList
        data={filtered}
        renderItem={renderItem}
        keyExtractor={(item, idx) => item.id || idx.toString()}
        contentContainerStyle={{ paddingBottom: 80 }}
        ListEmptyComponent={
          <View style={styles.empty}>
            <Text style={styles.emptyText}>暂无扫描记录</Text>
            <Text style={styles.emptySub}>点击右下角按钮开始扫描</Text>
          </View>
        }
      />
      <FAB
        style={styles.fab}
        icon="magnify-scan"
        onPress={() => navigation.navigate('Scan')}
        color="#fff"
      />
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1a1a2e' },
  searchbar: { margin: 16, backgroundColor: '#16213e' },
  filterRow: { flexDirection: 'row', paddingHorizontal: 16, marginBottom: 8 },
  filterChip: { backgroundColor: '#2a2a4a', marginRight: 8 },
  filterActive: { backgroundColor: '#4dabf7' },
  card: { backgroundColor: '#16213e', borderRadius: 12, marginHorizontal: 16, marginVertical: 4 },
  metaRow: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 8 },
  metaText: { color: '#8892b0', fontSize: 11 },
  empty: { alignItems: 'center', justifyContent: 'center', padding: 60 },
  emptyText: { color: '#8892b0', fontSize: 16 },
  emptySub: { color: '#555', fontSize: 12, marginTop: 4 },
  fab: { position: 'absolute', right: 16, bottom: 16, backgroundColor: '#4dabf7' },
});
