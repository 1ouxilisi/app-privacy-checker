"""
在线规则市场客户端 SDK v12.0
功能：
- 云端规则市场连接
- 规则包订阅和自动更新
- 规则包下载、验证、安装
- 版本检查和更新通知
- 本地规则市场模拟服务端（用于测试/离线模式）
- 规则评分和评论
"""
import os
import sys
import json
import time
import hashlib
import logging
import shutil
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Any
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

logger = logging.getLogger(__name__)

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


class RulePackage:
    """规则包"""

    def __init__(self, package_id: str, name: str, version: str,
                 description: str = "", author: str = "",
                 rules_count: int = 0, download_url: str = "",
                 file_hash: str = "", size: int = 0,
                 category: str = "general", rating: float = 0.0,
                 downloads: int = 0, tags: List[str] = None):
        self.package_id = package_id
        self.name = name
        self.version = version
        self.description = description
        self.author = author
        self.rules_count = rules_count
        self.download_url = download_url
        self.file_hash = file_hash
        self.size = size
        self.category = category
        self.rating = rating
        self.downloads = downloads
        self.tags = tags or []
        self.created_at = ""
        self.updated_at = ""

    def to_dict(self) -> Dict:
        return {
            "package_id": self.package_id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "rules_count": self.rules_count,
            "download_url": self.download_url,
            "file_hash": self.file_hash,
            "size": self.size,
            "category": self.category,
            "rating": self.rating,
            "downloads": self.downloads,
            "tags": self.tags,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "RulePackage":
        pkg = cls(
            package_id=data.get("package_id", ""),
            name=data.get("name", ""),
            version=data.get("version", "1.0.0"),
            description=data.get("description", ""),
            author=data.get("author", ""),
            rules_count=data.get("rules_count", 0),
            download_url=data.get("download_url", ""),
            file_hash=data.get("file_hash", ""),
            size=data.get("size", 0),
            category=data.get("category", "general"),
            rating=data.get("rating", 0.0),
            downloads=data.get("downloads", 0),
            tags=data.get("tags", []),
        )
        pkg.created_at = data.get("created_at", "")
        pkg.updated_at = data.get("updated_at", "")
        return pkg


class RuleMarketClient:
    """规则市场客户端"""

    def __init__(self, market_url: str = None, rules_dir: str = "",
                 cache_dir: str = "", api_key: str = ""):
        """
        初始化规则市场客户端

        Args:
            market_url: 规则市场服务端 URL
            rules_dir: 本地规则目录
            cache_dir: 缓存目录
            api_key: API Key（可选）
        """
        self.market_url = market_url or os.environ.get("RULE_MARKET_URL", "https://api.app-privacy-checker.com/v1")
        self.rules_dir = rules_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules"
        )
        self.cache_dir = cache_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".rule_cache"
        )
        self.api_key = api_key or os.environ.get("RULE_MARKET_API_KEY", "")
        self.installed_packages: Dict[str, Dict] = {}
        self._local_server = None
        self._load_installed_packages()

        os.makedirs(self.cache_dir, exist_ok=True)

    def _load_installed_packages(self):
        """加载已安装的规则包信息"""
        manifest_path = os.path.join(self.rules_dir, "installed_packages.json")
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    self.installed_packages = json.load(f)
            except Exception:
                self.installed_packages = {}

    def _save_installed_packages(self):
        """保存已安装的规则包信息"""
        manifest_path = os.path.join(self.rules_dir, "installed_packages.json")
        try:
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(self.installed_packages, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存已安装包信息失败: {e}")

    def _make_request(self, endpoint: str, method: str = "GET",
                      data: Dict = None) -> Tuple[bool, Any]:
        """
        发送 HTTP 请求到规则市场

        Returns:
            (success, response_data)
        """
        url = f"{self.market_url.rstrip('/')}/{endpoint.lstrip('/')}"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        try:
            req = Request(url, method=method, headers=headers)
            if data:
                req.data = json.dumps(data).encode("utf-8")

            with urlopen(req, timeout=30) as resp:
                response_data = json.loads(resp.read().decode("utf-8"))
                return True, response_data
        except HTTPError as e:
            try:
                error_data = json.loads(e.read().decode("utf-8"))
            except Exception:
                error_data = {"error": str(e)}
            return False, error_data
        except URLError as e:
            return False, {"error": f"连接失败: {e.reason}"}
        except Exception as e:
            return False, {"error": str(e)}

    def list_packages(self, category: str = None, keyword: str = None,
                      page: int = 1, page_size: int = 20) -> Dict:
        """
        列出规则市场中的规则包

        Args:
            category: 分类筛选
            keyword: 关键词搜索
            page: 页码
            page_size: 每页数量

        Returns:
            {"packages": [...], "total": int, "page": int}
        """
        params = []
        if category:
            params.append(f"category={category}")
        if keyword:
            params.append(f"keyword={keyword}")
        params.append(f"page={page}")
        params.append(f"page_size={page_size}")

        endpoint = f"/packages?{'&'.join(params)}"
        success, data = self._make_request(endpoint)

        if success:
            return data
        else:
            # 降级：返回本地模拟数据
            return self._get_mock_packages(category, keyword, page, page_size)

    def get_package_info(self, package_id: str) -> Optional[RulePackage]:
        """获取规则包详细信息"""
        success, data = self._make_request(f"/packages/{package_id}")
        if success and data:
            return RulePackage.from_dict(data)
        return None

    def check_update(self, package_id: str, current_version: str) -> Dict:
        """
        检查规则包更新

        Returns:
            {"has_update": bool, "latest_version": str, "changes": [...]}
        """
        success, data = self._make_request(
            f"/packages/{package_id}/check-update?current_version={current_version}"
        )
        if success:
            return data
        return {"has_update": False, "latest_version": current_version, "changes": []}

    def check_all_updates(self) -> List[Dict]:
        """检查所有已安装规则包的更新"""
        updates = []
        for package_id, info in self.installed_packages.items():
            current_version = info.get("version", "1.0.0")
            update_info = self.check_update(package_id, current_version)
            if update_info.get("has_update"):
                update_info["package_id"] = package_id
                update_info["current_version"] = current_version
                updates.append(update_info)
        return updates

    def download_package(self, package: RulePackage) -> Optional[str]:
        """
        下载规则包

        Returns:
            下载的文件路径，失败返回 None
        """
        if not package.download_url:
            logger.error(f"规则包 {package.package_id} 没有下载链接")
            return None

        filename = f"{package.package_id}_{package.version}.rulepkg"
        filepath = os.path.join(self.cache_dir, filename)

        # 检查缓存
        if os.path.exists(filepath):
            if self._verify_hash(filepath, package.file_hash):
                logger.info(f"使用缓存的规则包: {filename}")
                return filepath

        try:
            req = Request(package.download_url)
            if self.api_key:
                req.add_header("Authorization", f"Bearer {self.api_key}")

            with urlopen(req, timeout=120) as resp:
                with open(filepath, "wb") as f:
                    f.write(resp.read())

            # 验证哈希
            if package.file_hash and not self._verify_hash(filepath, package.file_hash):
                os.remove(filepath)
                logger.error(f"规则包哈希验证失败: {package.package_id}")
                return None

            logger.info(f"规则包下载成功: {filename}")
            return filepath
        except Exception as e:
            logger.error(f"规则包下载失败: {e}")
            return None

    def install_package(self, package: RulePackage, backup: bool = True) -> Dict:
        """
        安装规则包

        Args:
            package: 规则包信息
            backup: 是否备份现有规则

        Returns:
            {"success": bool, "message": str, "installed_rules": int}
        """
        # 下载
        filepath = self.download_package(package)
        if not filepath:
            return {"success": False, "message": "下载失败"}

        # 备份
        if backup:
            backup_dir = os.path.join(self.rules_dir, f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
            os.makedirs(backup_dir, exist_ok=True)
            for f in os.listdir(self.rules_dir):
                if f.endswith(".yaml") or f.endswith(".yml"):
                    shutil.copy2(os.path.join(self.rules_dir, f), backup_dir)

        # 安装（解压 rulepkg）
        try:
            import zipfile
            installed = 0
            with zipfile.ZipFile(filepath, "r") as zf:
                for name in zf.namelist():
                    if name.endswith(".yaml") or name.endswith(".yml"):
                        zf.extract(name, self.rules_dir)
                        installed += 1

            # 记录已安装信息
            self.installed_packages[package.package_id] = {
                "version": package.version,
                "name": package.name,
                "installed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "rules_count": installed,
            }
            self._save_installed_packages()

            return {
                "success": True,
                "message": f"安装成功，共 {installed} 条规则",
                "installed_rules": installed,
            }
        except Exception as e:
            return {"success": False, "message": f"安装失败: {e}"}

    def uninstall_package(self, package_id: str) -> Dict:
        """卸载规则包"""
        if package_id not in self.installed_packages:
            return {"success": False, "message": "未安装此规则包"}

        # 注意：由于规则文件可能混合，这里只移除记录，不删除文件
        # 实际卸载需要跟踪每个规则文件属于哪个包
        del self.installed_packages[package_id]
        self._save_installed_packages()

        return {"success": True, "message": "已移除规则包记录（规则文件保留）"}

    def get_installed_packages(self) -> List[Dict]:
        """获取已安装的规则包列表"""
        return list(self.installed_packages.values())

    @staticmethod
    def _verify_hash(filepath: str, expected_hash: str) -> bool:
        """验证文件哈希"""
        if not expected_hash:
            return True
        h = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest() == expected_hash
        except Exception:
            return False

    def _get_mock_packages(self, category: str = None, keyword: str = None,
                            page: int = 1, page_size: int = 20) -> Dict:
        """获取模拟规则包数据（离线模式）"""
        mock_packages = [
            RulePackage(
                package_id="default-rules",
                name="默认检测规则包",
                version="1.0.0",
                description="App 隐私合规检测工具的默认规则包，覆盖权限、SDK、行为、组件、网络、隐私等6大类别。",
                author="App Privacy Checker Team",
                rules_count=107,
                category="general",
                rating=4.8,
                downloads=10000,
                tags=["默认", "全平台", "基础检测"],
            ),
            RulePackage(
                package_id="android-enhanced",
                name="Android 增强规则包",
                version="1.2.0",
                description="针对 Android 平台的增强检测规则，包含更多第三方 SDK 识别和深度行为检测。",
                author="App Privacy Checker Team",
                rules_count=45,
                category="android",
                rating=4.6,
                downloads=5000,
                tags=["Android", "增强", "SDK检测"],
            ),
            RulePackage(
                package_id="ios-enhanced",
                name="iOS 增强规则包",
                version="1.1.0",
                description="针对 iOS 平台的增强检测规则，包含隐私清单、ATT 框架、App Tracking Transparency 等检测。",
                author="App Privacy Checker Team",
                rules_count=38,
                category="ios",
                rating=4.5,
                downloads=3000,
                tags=["iOS", "增强", "隐私清单"],
            ),
            RulePackage(
                package_id="finance-compliance",
                name="金融行业合规规则包",
                version="1.0.0",
                description="针对金融行业 App 的专项合规规则，包含个人金融信息保护、数据跨境传输、监管报送等。",
                author="金融合规专家组",
                rules_count=28,
                category="industry",
                rating=4.9,
                downloads=1500,
                tags=["金融", "行业合规", "个人信息保护"],
            ),
            RulePackage(
                package_id="medical-compliance",
                name="医疗健康合规规则包",
                version="1.0.0",
                description="针对医疗健康 App 的专项合规规则，包含健康医疗数据保护、患者隐私、医疗器械数据等。",
                author="医疗合规专家组",
                rules_count=22,
                category="industry",
                rating=4.7,
                downloads=800,
                tags=["医疗", "健康数据", "患者隐私"],
            ),
        ]

        # 筛选
        filtered = mock_packages
        if category and category != "general":
            filtered = [p for p in filtered if p.category == category]
        if keyword:
            keyword_lower = keyword.lower()
            filtered = [p for p in filtered
                        if keyword_lower in p.name.lower()
                        or keyword_lower in p.description.lower()
                        or any(keyword_lower in t.lower() for t in p.tags)]

        # 分页
        start = (page - 1) * page_size
        end = start + page_size
        page_packages = filtered[start:end]

        return {
            "packages": [p.to_dict() for p in page_packages],
            "total": len(filtered),
            "page": page,
            "page_size": page_size,
            "mode": "offline_mock",
            "message": "离线模式，显示模拟数据",
        }


# 全局单例
_market_client_instance = None


def get_rule_market_client(market_url: str = None) -> RuleMarketClient:
    """获取全局规则市场客户端实例"""
    global _market_client_instance
    if _market_client_instance is None:
        _market_client_instance = RuleMarketClient(market_url)
    return _market_client_instance
