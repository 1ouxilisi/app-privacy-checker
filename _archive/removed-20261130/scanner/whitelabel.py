"""
白标定制模块 v14.0
功能：
- 品牌自定义（Logo/名称/标语/颜色/字体）
- 多主题支持（暗色/亮色/自定义）
- OEM交付配置生成（一键生成白标版本配置）
- 域名配置（自定义域名/CDN/SSL）
- 邮件模板自定义
- 自定义CSS/JS注入
- 页脚/版权信息自定义
- 多语言品牌配置
- 品牌资源管理
"""
import os
import sys
import json
import shutil
import logging
from datetime import datetime
from typing import List, Dict, Optional, Any
from enum import Enum

logger = logging.getLogger(__name__)


class ThemeType(Enum):
    """主题类型"""
    DARK = "dark"
    LIGHT = "light"
    CUSTOM = "custom"


class BrandConfig:
    """品牌配置"""

    def __init__(self, config: Dict = None):
        self.config = config or self._default_config()

    @staticmethod
    def _default_config() -> Dict:
        """默认品牌配置"""
        return {
            "brand": {
                "name": "App 隐私合规检测工具",
                "short_name": "PrivacyChecker",
                "slogan": "企业级移动应用隐私合规检测平台",
                "description": "专业的App隐私合规静态检测工具，支持Android和iOS双平台",
                "logo_url": "/static/img/logo.png",
                "favicon_url": "/static/img/favicon.ico",
                "footer_text": "© 2026 App隐私合规检测工具. All rights reserved.",
                "contact_email": "support@app-privacy-checker.com",
                "website": "https://www.app-privacy-checker.com",
            },
            "theme": {
                "type": "dark",
                "primary_color": "#4dabf7",
                "secondary_color": "#6bcb77",
                "accent_color": "#a78bfa",
                "danger_color": "#ff6b6b",
                "warning_color": "#ffd93d",
                "info_color": "#4dabf7",
                "background_color": "#1a1a2e",
                "surface_color": "#16213e",
                "text_primary": "#ffffff",
                "text_secondary": "#8892b0",
                "border_color": "#2a2a4a",
                "font_family": "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
                "font_size_base": "14px",
                "border_radius": "12px",
                "shadow": "0 4px 12px rgba(0,0,0,0.3)",
            },
            "domain": {
                "primary_domain": "app-privacy-checker.com",
                "api_domain": "api.app-privacy-checker.com",
                "cdn_domain": "cdn.app-privacy-checker.com",
                "custom_domain_enabled": False,
                "ssl_enabled": True,
                "force_https": True,
            },
            "email": {
                "from_name": "App隐私合规检测工具",
                "from_email": "noreply@app-privacy-checker.com",
                "reply_to": "support@app-privacy-checker.com",
                "smtp_host": "smtp.app-privacy-checker.com",
                "smtp_port": 587,
                "templates": {
                    "welcome": {"subject": "欢迎使用 {brand_name}", "enabled": True},
                    "scan_complete": {"subject": "扫描完成 - {app_name}", "enabled": True},
                    "invoice": {"subject": "发票 - {invoice_number}", "enabled": True},
                    "password_reset": {"subject": "重置密码", "enabled": True},
                },
            },
            "customization": {
                "custom_css": "",
                "custom_js": "",
                "custom_header_html": "",
                "custom_footer_html": "",
                "hide_branding": False,
                "show_powered_by": True,
            },
            "seo": {
                "meta_title": "App隐私合规检测工具 - 企业级移动应用隐私合规检测",
                "meta_description": "专业的App隐私合规静态检测工具，支持Android APK和iOS IPA双平台，107+检测规则",
                "meta_keywords": "app隐私合规,隐私检测,apk检测,ipa检测,移动安全,个人信息保护",
                "og_image": "/static/img/og-image.png",
                "twitter_card": "summary_large_image",
            },
            "languages": {
                "default": "zh-CN",
                "supported": ["zh-CN", "en-US"],
                "auto_detect": True,
            },
        }

    def get(self, key: str, default: Any = None) -> Any:
        """获取配置项，支持点分隔路径"""
        keys = key.split(".")
        value = self.config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

    def set(self, key: str, value: Any):
        """设置配置项，支持点分隔路径"""
        keys = key.split(".")
        config = self.config
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        config[keys[-1]] = value

    def update(self, updates: Dict):
        """批量更新配置"""
        def deep_update(base, updates):
            for key, value in updates.items():
                if isinstance(value, dict) and key in base and isinstance(base[key], dict):
                    deep_update(base[key], value)
                else:
                    base[key] = value
        deep_update(self.config, updates)

    def to_dict(self) -> Dict:
        return self.config

    def to_json(self) -> str:
        return json.dumps(self.config, ensure_ascii=False, indent=2)

    @classmethod
    def from_dict(cls, config: Dict) -> "BrandConfig":
        return cls(config)

    @classmethod
    def from_json(cls, json_str: str) -> "BrandConfig":
        return cls(json.loads(json_str))

    def generate_css_variables(self) -> str:
        """生成CSS变量（用于前端主题）"""
        theme = self.config.get("theme", {})
        lines = [":root {"]
        for key, value in theme.items():
            if key != "type":
                css_var = f"--{key.replace('_', '-')}"
                lines.append(f"  {css_var}: {value};")
        lines.append("}")
        return "\n".join(lines)

    def generate_theme_css(self) -> str:
        """生成完整的主题CSS"""
        theme = self.config.get("theme", {})
        custom_css = self.config.get("customization", {}).get("custom_css", "")

        css = self.generate_css_variables()
        css += f"""

/* 自动生成的主题样式 */
body {{
  background-color: var(--background-color);
  color: var(--text-primary);
  font-family: var(--font-family);
  font-size: var(--font-size-base);
}}

.btn-primary {{
  background-color: var(--primary-color);
  color: #fff;
  border-radius: var(--border-radius);
}}

.card {{
  background-color: var(--surface-color);
  border-radius: var(--border-radius);
  box-shadow: var(--shadow);
}}

/* 自定义CSS */
{custom_css}
"""
        return css

    def validate(self) -> List[str]:
        """验证品牌配置"""
        errors = []
        brand = self.config.get("brand", {})
        if not brand.get("name"):
            errors.append("品牌名称不能为空")
        if not brand.get("short_name"):
            errors.append("品牌简称不能为空")

        theme = self.config.get("theme", {})
        for color_key in ["primary_color", "background_color", "text_primary"]:
            color = theme.get(color_key, "")
            if not color.startswith("#"):
                errors.append(f"{color_key} 必须是有效的十六进制颜色值")

        domain = self.config.get("domain", {})
        if domain.get("custom_domain_enabled") and not domain.get("primary_domain"):
            errors.append("启用自定义域名时必须配置主域名")

        return errors


class WhitelabelManager:
    """白标管理器"""

    def __init__(self, config_dir: str = ""):
        self.config_dir = config_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "whitelabel"
        )
        os.makedirs(self.config_dir, exist_ok=True)
        self._brands: Dict[str, BrandConfig] = {}
        self._load_brands()

    def _load_brands(self):
        """加载所有品牌配置"""
        if not os.path.exists(self.config_dir):
            return
        for filename in os.listdir(self.config_dir):
            if filename.endswith(".json"):
                brand_id = filename[:-5]
                try:
                    with open(os.path.join(self.config_dir, filename), "r", encoding="utf-8") as f:
                        config = json.load(f)
                    self._brands[brand_id] = BrandConfig.from_dict(config)
                except Exception as e:
                    logger.error(f"加载品牌配置失败 {filename}: {e}")

    def create_brand(self, brand_id: str, config: Dict = None) -> BrandConfig:
        """创建新品牌配置"""
        if brand_id in self._brands:
            raise ValueError(f"品牌已存在: {brand_id}")

        brand = BrandConfig(config)
        if config:
            brand.update(config)

        # 保存
        filepath = os.path.join(self.config_dir, f"{brand_id}.json")
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(brand.to_json())

        self._brands[brand_id] = brand
        logger.info(f"创建品牌配置: {brand_id}")
        return brand

    def get_brand(self, brand_id: str = "default") -> Optional[BrandConfig]:
        """获取品牌配置"""
        if brand_id in self._brands:
            return self._brands[brand_id]
        # 返回默认配置
        return BrandConfig()

    def update_brand(self, brand_id: str, updates: Dict) -> BrandConfig:
        """更新品牌配置"""
        brand = self._brands.get(brand_id)
        if not brand:
            brand = self.create_brand(brand_id)

        brand.update(updates)

        # 保存
        filepath = os.path.join(self.config_dir, f"{brand_id}.json")
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(brand.to_json())

        self._brands[brand_id] = brand
        return brand

    def delete_brand(self, brand_id: str) -> bool:
        """删除品牌配置"""
        if brand_id not in self._brands:
            return False
        filepath = os.path.join(self.config_dir, f"{brand_id}.json")
        if os.path.exists(filepath):
            os.remove(filepath)
        del self._brands[brand_id]
        return True

    def list_brands(self) -> List[Dict]:
        """列出所有品牌"""
        return [
            {
                "brand_id": bid,
                "name": brand.get("brand.name"),
                "short_name": brand.get("brand.short_name"),
                "theme_type": brand.get("theme.type"),
                "custom_domain": brand.get("domain.primary_domain"),
            }
            for bid, brand in self._brands.items()
        ]

    def generate_oem_package(self, brand_id: str, output_dir: str) -> Dict:
        """
        生成OEM白标交付包

        Args:
            brand_id: 品牌ID
            output_dir: 输出目录

        Returns:
            交付包信息
        """
        brand = self.get_brand(brand_id)
        if not brand:
            raise ValueError(f"品牌不存在: {brand_id}")

        os.makedirs(output_dir, exist_ok=True)

        # 1. 生成品牌配置文件
        config_path = os.path.join(output_dir, "brand_config.json")
        with open(config_path, "w", encoding="utf-8") as f:
            f.write(brand.to_json())

        # 2. 生成主题CSS
        css_path = os.path.join(output_dir, "theme.css")
        with open(css_path, "w", encoding="utf-8") as f:
            f.write(brand.generate_theme_css())

        # 3. 生成环境变量文件
        env_path = os.path.join(output_dir, ".env.oem")
        brand_info = brand.get("brand", {})
        domain_info = brand.get("domain", {})
        env_content = f"""# OEM 白标配置 - {brand_info.get('name')}
BRAND_ID={brand_id}
BRAND_NAME={brand_info.get('name')}
BRAND_SHORT_NAME={brand_info.get('short_name')}
BRAND_SLOGAN={brand_info.get('slogan')}
PRIMARY_DOMAIN={domain_info.get('primary_domain')}
API_DOMAIN={domain_info.get('api_domain')}
CDN_DOMAIN={domain_info.get('cdn_domain')}
THEME_TYPE={brand.get('theme.type')}
PRIMARY_COLOR={brand.get('theme.primary_color')}
"""
        with open(env_path, "w", encoding="utf-8") as f:
            f.write(env_content)

        # 4. 生成Nginx配置（如果启用自定义域名）
        if domain_info.get("custom_domain_enabled"):
            nginx_path = os.path.join(output_dir, "nginx.oem.conf")
            nginx_content = f"""# OEM Nginx配置 - {brand_info.get('name')}
server {{
    listen 443 ssl http2;
    server_name {domain_info.get('primary_domain')};

    ssl_certificate /etc/nginx/ssl/{brand_id}.crt;
    ssl_certificate_key /etc/nginx/ssl/{brand_id}.key;

    root /var/www/{brand_id};
    index index.html;

    location / {{
        try_files $uri $uri/ /index.html;
    }}

    location /api/ {{
        proxy_pass http://localhost:5000/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }}

    location /static/ {{
        alias /var/www/{brand_id}/static/;
        expires 30d;
    }}
}}
"""
            with open(nginx_path, "w", encoding="utf-8") as f:
                f.write(nginx_content)

        # 5. 生成README
        readme_path = os.path.join(output_dir, "README_OEM.md")
        readme_content = f"""# OEM 白标交付包 - {brand_info.get('name')}

## 品牌信息
- 品牌名称: {brand_info.get('name')}
- 品牌简称: {brand_info.get('short_name')}
- 品牌标语: {brand_info.get('slogan')}
- 联系邮箱: {brand_info.get('contact_email')}
- 官方网站: {brand_info.get('website')}

## 文件说明
- `brand_config.json`: 完整品牌配置
- `theme.css`: 自动生成的主题CSS
- `.env.oem`: 环境变量配置
- `nginx.oem.conf`: Nginx配置（如启用自定义域名）

## 部署步骤
1. 将 `theme.css` 复制到前端静态资源目录
2. 配置环境变量（参考 `.env.oem`）
3. 配置Nginx（参考 `nginx.oem.conf`）
4. 替换Logo和Favicon
5. 重启服务

## 生成时间
{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
        with open(readme_path, "w", encoding="utf-8") as f:
            f.write(readme_content)

        return {
            "brand_id": brand_id,
            "brand_name": brand_info.get("name"),
            "output_dir": output_dir,
            "files": [
                "brand_config.json",
                "theme.css",
                ".env.oem",
                "nginx.oem.conf" if domain_info.get("custom_domain_enabled") else None,
                "README_OEM.md",
            ],
            "generated_at": datetime.now().isoformat(),
        }

    def apply_brand_to_app(self, brand_id: str, app_config_path: str) -> bool:
        """将品牌配置应用到应用配置"""
        brand = self.get_brand(brand_id)
        if not brand:
            return False

        # 读取现有配置
        if os.path.exists(app_config_path):
            with open(app_config_path, "r", encoding="utf-8") as f:
                app_config = json.load(f)
        else:
            app_config = {}

        # 应用品牌配置
        app_config["brand"] = brand.get("brand", {})
        app_config["theme"] = brand.get("theme", {})
        app_config["domain"] = brand.get("domain", {})

        # 保存
        with open(app_config_path, "w", encoding="utf-8") as f:
            json.dump(app_config, f, ensure_ascii=False, indent=2)

        return True

    def get_available_themes(self) -> List[Dict]:
        """获取可用主题预设"""
        return [
            {
                "id": "dark_blue",
                "name": "深蓝科技",
                "type": "dark",
                "colors": {"primary": "#4dabf7", "background": "#1a1a2e", "surface": "#16213e"},
            },
            {
                "id": "dark_green",
                "name": "暗夜森林",
                "type": "dark",
                "colors": {"primary": "#6bcb77", "background": "#0f1419", "surface": "#1a2332"},
            },
            {
                "id": "dark_purple",
                "name": "紫色梦幻",
                "type": "dark",
                "colors": {"primary": "#a78bfa", "background": "#1a1025", "surface": "#251a3a"},
            },
            {
                "id": "light_blue",
                "name": "清新蓝",
                "type": "light",
                "colors": {"primary": "#3b82f6", "background": "#f8fafc", "surface": "#ffffff"},
            },
            {
                "id": "light_gray",
                "name": "简约灰",
                "type": "light",
                "colors": {"primary": "#475569", "background": "#f1f5f9", "surface": "#ffffff"},
            },
        ]

    def apply_theme_preset(self, brand_id: str, theme_id: str) -> Optional[BrandConfig]:
        """应用主题预设"""
        themes = {t["id"]: t for t in self.get_available_themes()}
        if theme_id not in themes:
            return None

        theme = themes[theme_id]
        updates = {
            "theme": {
                "type": theme["type"],
                "primary_color": theme["colors"]["primary"],
                "background_color": theme["colors"]["background"],
                "surface_color": theme["colors"]["surface"],
            }
        }
        return self.update_brand(brand_id, updates)


# 全局单例
_whitelabel_manager_instance = None


def get_whitelabel_manager(config_dir: str = "") -> WhitelabelManager:
    """获取全局白标管理器实例"""
    global _whitelabel_manager_instance
    if _whitelabel_manager_instance is None:
        _whitelabel_manager_instance = WhitelabelManager(config_dir)
    return _whitelabel_manager_instance
