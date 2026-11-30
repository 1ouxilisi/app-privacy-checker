/**
 * API 服务
 */
import axios from 'axios';
import AsyncStorage from '@react-native-async-storage/async-storage';

const DEFAULT_BASE_URL = 'http://192.168.1.100:5000';

class ApiService {
  constructor() {
    this.baseURL = DEFAULT_BASE_URL;
    this.apiKey = '';
    this.client = axios.create({ timeout: 300000 });
  }

  async init() {
    try {
      const settings = await AsyncStorage.getItem('settings');
      if (settings) {
        const parsed = JSON.parse(settings);
        this.baseURL = parsed.apiUrl || DEFAULT_BASE_URL;
        this.apiKey = parsed.apiKey || '';
      }
    } catch (e) { console.error('API init error:', e); }
  }

  getHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) headers['Authorization'] = `Bearer ${this.apiKey}`;
    return headers;
  }

  async uploadScan(formData) {
    await this.init();
    const response = await this.client.post(`${this.baseURL}/api/scan`, formData, {
      headers: { ...this.getHeaders(), 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  }

  async getScanStatus(scanId) {
    await this.init();
    const response = await this.client.get(`${this.baseURL}/api/scan/${scanId}`, {
      headers: this.getHeaders(),
    });
    return response.data;
  }

  async getHistory(page = 1, pageSize = 20) {
    await this.init();
    const response = await this.client.get(`${this.baseURL}/api/history`, {
      params: { page, page_size: pageSize },
      headers: this.getHeaders(),
    });
    return response.data;
  }

  async exportReport(scanId, format) {
    await this.init();
    const response = await this.client.get(`${this.baseURL}/api/scan/${scanId}/export`, {
      params: { format },
      headers: this.getHeaders(),
      responseType: 'blob',
    });
    return response.data;
  }

  async getDashboardStats(days = 30) {
    await this.init();
    const response = await this.client.get(`${this.baseURL}/api/dashboard/stats`, {
      params: { days },
      headers: this.getHeaders(),
    });
    return response.data;
  }

  async getRules() {
    await this.init();
    const response = await this.client.get(`${this.baseURL}/api/rules`, {
      headers: this.getHeaders(),
    });
    return response.data;
  }

  async login(username, password) {
    await this.init();
    const response = await this.client.post(`${this.baseURL}/api/auth/login`, {
      username, password,
    });
    if (response.data.token) {
      this.apiKey = response.data.token;
      await AsyncStorage.setItem('api_token', response.data.token);
    }
    return response.data;
  }

  async register(username, email, password) {
    await this.init();
    const response = await this.client.post(`${this.baseURL}/api/auth/register`, {
      username, email, password,
    });
    return response.data;
  }

  async checkHealth() {
    try {
      await this.init();
      const response = await this.client.get(`${this.baseURL}/health`, { timeout: 5000 });
      return response.data;
    } catch (e) {
      return { status: 'offline', error: e.message };
    }
  }
}

export const apiService = new ApiService();
export default apiService;
