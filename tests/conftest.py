"""
测试配置和共享fixtures
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def sample_code_java():
    """示例Java代码（含漏洞）"""
    return '''
package com.example.test;
import android.content.Context;
import android.database.sqlite.SQLiteDatabase;
import android.webkit.WebView;

public class TestActivity {
    private static final String API_KEY = "AKIAIOSFODNN7EXAMPLE";
    private static final String PASSWORD = "admin123";
    public void queryData(String userInput) {
        SQLiteDatabase db = getWritableDatabase();
        String query = "SELECT * FROM users WHERE name = '" + userInput + "'";
        db.rawQuery(query, null);
    }
    public void loadWebView(String url) {
        WebView webView = new WebView(this);
        webView.getSettings().setJavaScriptEnabled(true);
        webView.addJavascriptInterface(new JSInterface(), "Android");
        webView.loadUrl(url);
    }
}
'''


@pytest.fixture
def sample_packages():
    """示例包名列表"""
    return ["com.alibaba.fastjson", "com.squareup.okhttp", "org.apache.logging.log4j"]


@pytest.fixture
def sample_scan_data():
    """示例扫描数据"""
    return {
        "platform": "android",
        "app_name": "测试应用",
        "issues": [
            {"id": "P001", "name": "读取短信", "severity": "high"},
            {"id": "P002", "name": "读取通讯录", "severity": "medium"},
        ],
    }
