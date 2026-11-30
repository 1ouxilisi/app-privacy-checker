/**
 * 移动端离线规则引擎 v14.0
 */
const OFFLINE_RULES = [
  { id: 'OFFLINE_001', name: '读取短信权限', category: 'permission', severity: 'high',
    description: '应用申请了读取短信权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('READ_SMS')),
    recommendation: '如非必要请移除READ_SMS权限' },
  { id: 'OFFLINE_002', name: '发送短信权限', category: 'permission', severity: 'high',
    description: '应用申请了发送短信权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('SEND_SMS')),
    recommendation: '如非必要请移除SEND_SMS权限' },
  { id: 'OFFLINE_003', name: '读取通讯录权限', category: 'permission', severity: 'high',
    description: '应用申请了读取通讯录权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('READ_CONTACTS')),
    recommendation: '如非必要请移除READ_CONTACTS权限' },
  { id: 'OFFLINE_004', name: '精确定位权限', category: 'permission', severity: 'medium',
    description: '应用申请了精确定位权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('ACCESS_FINE_LOCATION')),
    recommendation: '如非必要使用粗略定位替代' },
  { id: 'OFFLINE_005', name: '相机权限', category: 'permission', severity: 'medium',
    description: '应用申请了相机权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('CAMERA')),
    recommendation: '确保相机仅在用户主动使用时调用' },
  { id: 'OFFLINE_006', name: '录音权限', category: 'permission', severity: 'high',
    description: '应用申请了录音权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('RECORD_AUDIO')),
    recommendation: '如非必要请移除RECORD_AUDIO权限' },
  { id: 'OFFLINE_007', name: '读取通话记录', category: 'permission', severity: 'high',
    description: '应用申请了读取通话记录权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('READ_CALL_LOG')),
    recommendation: '如非必要请移除READ_CALL_LOG权限' },
  { id: 'OFFLINE_008', name: '读取手机状态', category: 'permission', severity: 'medium',
    description: '应用申请了读取手机状态权限', check: (d) => (d.permissions||[]).some(p=>p.toUpperCase().includes('READ_PHONE_STATE')),
    recommendation: 'Android 10+应使用SSAID替代IMEI' },
  { id: 'OFFLINE_009', name: '权限数量过多', category: 'permission', severity: 'medium',
    description: '应用申请了超过15个权限', check: (d) => (d.permissions||[]).length > 15,
    recommendation: '审查权限列表，遵循最小必要原则' },
  { id: 'OFFLINE_010', name: '广告SDK集成', category: 'sdk', severity: 'medium',
    description: '检测到广告SDK集成', check: (d) => (d.sdks||[]).some(s=>{const n=(s.name||s.package||'').toLowerCase();return ['admob','facebook','unity','applovin','chartboost','vungle','ironsource','mintegral','pangle'].some(k=>n.includes(k));}),
    recommendation: '审查广告SDK的数据收集行为' },
  { id: 'OFFLINE_011', name: '统计分析SDK', category: 'sdk', severity: 'low',
    description: '检测到统计分析SDK', check: (d) => (d.sdks||[]).some(s=>{const n=(s.name||s.package||'').toLowerCase();return ['umeng','talkingdata','sensorsdata','flurry','firebase'].some(k=>n.includes(k));}),
    recommendation: '在隐私政策中说明统计分析工具' },
  { id: 'OFFLINE_012', name: '推送SDK', category: 'sdk', severity: 'low',
    description: '检测到推送SDK', check: (d) => (d.sdks||[]).some(s=>{const n=(s.name||s.package||'').toLowerCase();return ['jpush','getui','xiaomi','huawei','hms','vivo','oppo','meizu'].some(k=>n.includes(k));}),
    recommendation: '在隐私政策中说明推送服务' },
  { id: 'OFFLINE_013', name: '自启动组件', category: 'component', severity: 'medium',
    description: '检测到开机自启动广播接收器', check: (d) => ((d.manifest||{}).receivers||[]).some(r=>(r.intent_filters||[]).some(a=>a.includes('BOOT_COMPLETED'))),
    recommendation: '如非必要移除开机自启动功能' },
  { id: 'OFFLINE_014', name: '调试签名', category: 'certificate', severity: 'high',
    description: '应用使用调试签名发布', check: (d) => {const c=d.certificate||{};return c.is_debug||(c.issuer||'').includes('Android Debug')||c.is_valid===false;},
    recommendation: '发布版本必须使用正式签名证书' },
  { id: 'OFFLINE_015', name: '敏感权限组合', category: 'permission', severity: 'high',
    description: '同时申请相机+麦克风+定位权限', check: (d) => {const p=(d.permissions||[]).map(x=>x.toUpperCase());return p.some(x=>x.includes('CAMERA'))&&p.some(x=>x.includes('RECORD_AUDIO'))&&p.some(x=>x.includes('LOCATION'));},
    recommendation: '同时申请敏感权限需特别谨慎' },
];

class OfflineRuleEngine {
  constructor() { this.rules = OFFLINE_RULES; }
  scan(scanData) {
    const results = [];
    const summary = { high: 0, medium: 0, low: 0, total: 0 };
    for (const rule of this.rules) {
      try {
        if (rule.check(scanData)) {
          results.push({ id: rule.id, name: rule.name, category: rule.category, severity: rule.severity, description: rule.description, recommendation: rule.recommendation, source: 'offline_rule_engine' });
          summary[rule.severity]++; summary.total++;
        }
      } catch (e) { console.warn(`规则执行失败 ${rule.id}: ${e.message}`); }
    }
    const score = Math.max(0, 100 - summary.high * 8 - summary.medium * 4 - summary.low * 1);
    return { results, summary, compliance_score: Math.round(score * 10) / 10, rule_count: this.rules.length, matched_count: summary.total, engine: 'offline_rule_engine_v14.0' };
  }
  getRules() { return this.rules.map(r => ({ id: r.id, name: r.name, category: r.category, severity: r.severity, description: r.description })); }
  getStats() {
    const stats = { total: this.rules.length, high: 0, medium: 0, low: 0, categories: {} };
    for (const rule of this.rules) { stats[rule.severity]++; stats.categories[rule.category] = (stats.categories[rule.category] || 0) + 1; }
    return stats;
  }
}

export const offlineRuleEngine = new OfflineRuleEngine();
export default offlineRuleEngine;
