"""
多语言国际化模块 v8.0
支持中文和英文界面/报告切换
"""
from typing import Dict, Optional, List

# 翻译字典
TRANSLATIONS = {
    "zh": {
        # 通用
        "app_name": "App 隐私合规检测工具",
        "version": "版本",
        "scan": "扫描",
        "scanning": "正在扫描",
        "scan_complete": "扫描完成",
        "scan_failed": "扫描失败",
        "result": "结果",
        "results": "检测结果",
        "history": "历史记录",
        "about": "关于",
        "settings": "设置",
        "export": "导出",
        "download": "下载",
        "upload": "上传",
        "file": "文件",
        "files": "文件",
        "cancel": "取消",
        "confirm": "确认",
        "close": "关闭",
        "save": "保存",
        "delete": "删除",
        "edit": "编辑",
        "add": "添加",
        "remove": "移除",
        "clear": "清空",
        "refresh": "刷新",
        "search": "搜索",
        "filter": "筛选",
        "sort": "排序",
        "all": "全部",
        "none": "无",
        "total": "总计",
        "count": "数量",
        "status": "状态",
        "progress": "进度",
        "time": "时间",
        "date": "日期",
        "name": "名称",
        "description": "描述",
        "type": "类型",
        "level": "等级",
        "category": "类别",
        "source": "来源",
        "path": "路径",
        "size": "大小",
        "platform": "平台",
        "package_name": "包名",
        "app_name_label": "应用名称",
        "version_name": "版本号",
        "scan_time": "扫描时间",
        # 风险等级
        "high_risk": "高风险",
        "medium_risk": "中风险",
        "low_risk": "低风险",
        "info": "提示",
        "risk_level": "风险等级",
        "risk_score": "风险评分",
        "compliance_score": "合规评分",
        # 检测维度
        "permission": "权限",
        "sdk": "SDK",
        "behavior": "行为",
        "component": "组件",
        "network": "网络",
        "privacy": "隐私",
        "security": "安全",
        "code_audit": "代码审计",
        "owasp_top10": "OWASP Top 10",
        # 按钮
        "start_scan": "开始扫描",
        "stop_scan": "停止扫描",
        "add_file": "添加文件",
        "remove_selected": "移除选中",
        "clear_list": "清空列表",
        "rule_config": "规则配置",
        "rule_editor": "规则编辑器",
        "export_word": "导出 Word",
        "export_html": "导出 HTML",
        "export_pdf": "导出 PDF",
        "export_json": "导出 JSON",
        "export_csv": "导出 CSV",
        "export_excel": "导出 Excel",
        "batch_compare": "批量对比",
        "dashboard": "仪表盘",
        "network_analysis": "网络分析",
        "code_audit_label": "代码审计",
        "owasp_label": "OWASP Top10",
        "score_label": "合规评分",
        # 提示信息
        "no_file_selected": "请先添加文件",
        "no_results": "没有可导出的结果",
        "scan_in_progress": "正在扫描，请稍候...",
        "file_not_exist": "文件不存在",
        "unsupported_format": "不支持的文件格式",
        "export_success": "导出成功",
        "export_failed": "导出失败",
        # 报告
        "report": "报告",
        "report_title": "隐私合规检测报告",
        "report_number": "报告编号",
        "detection_basis": "检测依据",
        "problem_description": "问题描述",
        "legal_basis": "法规依据",
        "detection_evidence": "检测证据",
        "rectification_suggestion": "整改建议",
        "summary": "摘要",
        "details": "详情",
        "overview": "概览",
        "statistics": "统计",
        "analysis": "分析",
        "trend": "趋势",
        "comparison": "对比",
        # Web界面
        "home": "首页",
        "upload_file": "上传文件",
        "select_file": "选择文件",
        "supported_formats": "支持格式",
        "max_file_size": "最大文件大小",
        "detection_content": "检测内容",
        "back_to_home": "返回首页",
        "download_report": "下载报告",
        "no_history": "暂无扫描记录",
        "start_first_scan": "开始第一次扫描",
        # 免责声明
        "disclaimer": "免责声明",
        "disclaimer_text": "本工具基于静态分析技术生成检测结果，仅供参考，不构成法律意见。实际合规情况需结合动态分析、人工审计和业务场景综合判断。仅限检测自己拥有或已获授权的应用。",
    },
    "en": {
        # General
        "app_name": "App Privacy Compliance Checker",
        "version": "Version",
        "scan": "Scan",
        "scanning": "Scanning",
        "scan_complete": "Scan Complete",
        "scan_failed": "Scan Failed",
        "result": "Result",
        "results": "Results",
        "history": "History",
        "about": "About",
        "settings": "Settings",
        "export": "Export",
        "download": "Download",
        "upload": "Upload",
        "file": "File",
        "files": "Files",
        "cancel": "Cancel",
        "confirm": "Confirm",
        "close": "Close",
        "save": "Save",
        "delete": "Delete",
        "edit": "Edit",
        "add": "Add",
        "remove": "Remove",
        "clear": "Clear",
        "refresh": "Refresh",
        "search": "Search",
        "filter": "Filter",
        "sort": "Sort",
        "all": "All",
        "none": "None",
        "total": "Total",
        "count": "Count",
        "status": "Status",
        "progress": "Progress",
        "time": "Time",
        "date": "Date",
        "name": "Name",
        "description": "Description",
        "type": "Type",
        "level": "Level",
        "category": "Category",
        "source": "Source",
        "path": "Path",
        "size": "Size",
        "platform": "Platform",
        "package_name": "Package Name",
        "app_name_label": "App Name",
        "version_name": "Version",
        "scan_time": "Scan Time",
        # Risk levels
        "high_risk": "High Risk",
        "medium_risk": "Medium Risk",
        "low_risk": "Low Risk",
        "info": "Info",
        "risk_level": "Risk Level",
        "risk_score": "Risk Score",
        "compliance_score": "Compliance Score",
        # Dimensions
        "permission": "Permission",
        "sdk": "SDK",
        "behavior": "Behavior",
        "component": "Component",
        "network": "Network",
        "privacy": "Privacy",
        "security": "Security",
        "code_audit": "Code Audit",
        "owasp_top10": "OWASP Top 10",
        # Buttons
        "start_scan": "Start Scan",
        "stop_scan": "Stop",
        "add_file": "Add File",
        "remove_selected": "Remove Selected",
        "clear_list": "Clear List",
        "rule_config": "Rule Config",
        "rule_editor": "Rule Editor",
        "export_word": "Export Word",
        "export_html": "Export HTML",
        "export_pdf": "Export PDF",
        "export_json": "Export JSON",
        "export_csv": "Export CSV",
        "export_excel": "Export Excel",
        "batch_compare": "Batch Compare",
        "dashboard": "Dashboard",
        "network_analysis": "Network Analysis",
        "code_audit_label": "Code Audit",
        "owasp_label": "OWASP Top10",
        "score_label": "Compliance Score",
        # Messages
        "no_file_selected": "Please add a file first",
        "no_results": "No results to export",
        "scan_in_progress": "Scanning in progress, please wait...",
        "file_not_exist": "File does not exist",
        "unsupported_format": "Unsupported file format",
        "export_success": "Export successful",
        "export_failed": "Export failed",
        # Report
        "report": "Report",
        "report_title": "Privacy Compliance Report",
        "report_number": "Report Number",
        "detection_basis": "Detection Basis",
        "problem_description": "Problem Description",
        "legal_basis": "Legal Basis",
        "detection_evidence": "Detection Evidence",
        "rectification_suggestion": "Rectification Suggestion",
        "summary": "Summary",
        "details": "Details",
        "overview": "Overview",
        "statistics": "Statistics",
        "analysis": "Analysis",
        "trend": "Trend",
        "comparison": "Comparison",
        # Web UI
        "home": "Home",
        "upload_file": "Upload File",
        "select_file": "Select File",
        "supported_formats": "Supported Formats",
        "max_file_size": "Max File Size",
        "detection_content": "Detection Content",
        "back_to_home": "Back to Home",
        "download_report": "Download Report",
        "no_history": "No scan history",
        "start_first_scan": "Start your first scan",
        # Disclaimer
        "disclaimer": "Disclaimer",
        "disclaimer_text": "This tool generates detection results based on static analysis technology, for reference only, and does not constitute legal advice. Actual compliance status requires comprehensive judgment combined with dynamic analysis, manual audit, and business scenarios. Only for detecting apps you own or are authorized to detect.",
    }
}

SUPPORTED_LANGUAGES = ["zh", "en"]
DEFAULT_LANGUAGE = "zh"


class I18n:
    """国际化管理器"""

    def __init__(self, language: str = DEFAULT_LANGUAGE):
        self.language = language if language in SUPPORTED_LANGUAGES else DEFAULT_LANGUAGE
        self.translations = TRANSLATIONS.get(self.language, TRANSLATIONS[DEFAULT_LANGUAGE])

    def set_language(self, language: str):
        """设置语言"""
        if language in SUPPORTED_LANGUAGES:
            self.language = language
            self.translations = TRANSLATIONS[language]

    def get_language(self) -> str:
        """获取当前语言"""
        return self.language

    def t(self, key: str, **kwargs) -> str:
        """
        翻译函数
        key: 翻译键
        **kwargs: 格式化参数
        """
        text = self.translations.get(key, key)
        if kwargs:
            try:
                text = text.format(**kwargs)
            except Exception:
                pass
        return text

    def get_supported_languages(self) -> List[str]:
        """获取支持的语言列表"""
        return SUPPORTED_LANGUAGES

    def get_language_name(self, lang: str) -> str:
        """获取语言显示名称"""
        names = {"zh": "中文", "en": "English"}
        return names.get(lang, lang)


# 全局单例
_i18n_instance = None


def get_i18n(language: str = DEFAULT_LANGUAGE) -> I18n:
    """获取全局 i18n 实例"""
    global _i18n_instance
    if _i18n_instance is None:
        _i18n_instance = I18n(language)
    return _i18n_instance


def t(key: str, **kwargs) -> str:
    """便捷翻译函数"""
    return get_i18n().t(key, **kwargs)
