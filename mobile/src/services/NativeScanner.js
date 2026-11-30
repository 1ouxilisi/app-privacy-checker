/**
 * 移动端原生扫描桥接模块 v14.0
 * 通过React Native NativeModules调用原生扫描能力
 * 支持Android APK静态分析和iOS IPA分析
 * 离线可用，不依赖服务器
 */
import { NativeModules, Platform } from 'react-native';

const { AppPrivacyScanner } = NativeModules;

class NativeScanner {
  constructor() {
    this.isAvailable = !!AppPrivacyScanner;
    this.platform = Platform.OS;
  }

  /**
   * 检查原生扫描模块是否可用
   */
  checkAvailability() {
    return {
      available: this.isAvailable,
      platform: this.platform,
      features: this.isAvailable ? [
        'apk_manifest_analysis',
        'permission_extraction',
        'sdk_detection',
        'certificate_analysis',
        'offline_rules',
      ] : [],
    };
  }

  /**
   * 扫描APK文件（Android）
   * @param {string} filePath - APK文件路径
   * @param {object} options - 扫描选项
   * @returns {Promise<object>} 扫描结果
   */
  async scanAPK(filePath, options = {}) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用，请使用服务器扫描模式');
    }
    if (this.platform !== 'android') {
      throw new Error('APK扫描仅支持Android平台');
    }
    try {
      const result = await AppPrivacyScanner.scanAPK(filePath, JSON.stringify(options));
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`APK扫描失败: ${error.message}`);
    }
  }

  /**
   * 扫描IPA文件（iOS）
   * @param {string} filePath - IPA文件路径
   * @param {object} options - 扫描选项
   * @returns {Promise<object>} 扫描结果
   */
  async scanIPA(filePath, options = {}) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }
    try {
      const result = await AppPrivacyScanner.scanIPA(filePath, JSON.stringify(options));
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`IPA扫描失败: ${error.message}`);
    }
  }

  /**
   * 提取APK Manifest
   * @param {string} filePath - APK文件路径
   * @returns {Promise<object>} Manifest信息
   */
  async extractManifest(filePath) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }
    try {
      const result = await AppPrivacyScanner.extractManifest(filePath);
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`Manifest提取失败: ${error.message}`);
    }
  }

  /**
   * 获取应用权限列表
   * @param {string} filePath - APK/IPA文件路径
   * @returns {Promise<array>} 权限列表
   */
  async getPermissions(filePath) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }
    try {
      const result = await AppPrivacyScanner.getPermissions(filePath);
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`权限提取失败: ${error.message}`);
    }
  }

  /**
   * 检测第三方SDK
   * @param {string} filePath - APK/IPA文件路径
   * @returns {Promise<array>} SDK列表
   */
  async detectSDKs(filePath) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }
    try {
      const result = await AppPrivacyScanner.detectSDKs(filePath);
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`SDK检测失败: ${error.message}`);
    }
  }

  /**
   * 分析签名证书
   * @param {string} filePath - APK文件路径
   * @returns {Promise<object>} 证书信息
   */
  async analyzeCertificate(filePath) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }
    try {
      const result = await AppPrivacyScanner.analyzeCertificate(filePath);
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`证书分析失败: ${error.message}`);
    }
  }

  /**
   * 获取应用基本信息
   * @param {string} filePath - APK/IPA文件路径
   * @returns {Promise<object>} 应用信息
   */
  async getAppInfo(filePath) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }
    try {
      const result = await AppPrivacyScanner.getAppInfo(filePath);
      return JSON.parse(result);
    } catch (error) {
      throw new Error(`应用信息获取失败: ${error.message}`);
    }
  }

  /**
   * 执行完整的离线扫描
   * @param {string} filePath - 文件路径
   * @param {object} options - 扫描选项
   * @param {function} onProgress - 进度回调
   * @returns {Promise<object>} 完整扫描结果
   */
  async fullScan(filePath, options = {}, onProgress = null) {
    if (!this.isAvailable) {
      throw new Error('原生扫描模块不可用');
    }

    const result = {
      scan_type: 'native_offline',
      platform: this.platform,
      file_path: filePath,
      started_at: new Date().toISOString(),
      progress: 0,
    };

    try {
      // 1. 获取应用信息
      if (onProgress) onProgress(10, '获取应用信息');
      result.app_info = await this.getAppInfo(filePath);

      // 2. 提取权限
      if (onProgress) onProgress(30, '提取权限列表');
      result.permissions = await this.getPermissions(filePath);

      // 3. 检测SDK
      if (onProgress) onProgress(50, '检测第三方SDK');
      result.sdks = await this.detectSDKs(filePath);

      // 4. 分析证书（Android）
      if (this.platform === 'android') {
        if (onProgress) onProgress(70, '分析签名证书');
        try {
          result.certificate = await this.analyzeCertificate(filePath);
        } catch (e) {
          result.certificate = { error: e.message };
        }
      }

      // 5. 提取Manifest（Android）
      if (this.platform === 'android') {
        if (onProgress) onProgress(85, '解析Manifest');
        try {
          result.manifest = await this.extractManifest(filePath);
        } catch (e) {
          result.manifest = { error: e.message };
        }
      }

      if (onProgress) onProgress(100, '扫描完成');
      result.completed_at = new Date().toISOString();
      result.status = 'completed';
      return result;
    } catch (error) {
      result.status = 'failed';
      result.error = error.message;
      result.completed_at = new Date().toISOString();
      throw result;
    }
  }

  /**
   * 获取原生模块版本信息
   */
  async getVersion() {
    if (!this.isAvailable) return { version: 'unknown', available: false };
    try {
      const version = await AppPrivacyScanner.getVersion();
      return { version, available: true };
    } catch (error) {
      return { version: 'unknown', available: true, error: error.message };
    }
  }
}

export const nativeScanner = new NativeScanner();
export default nativeScanner;
