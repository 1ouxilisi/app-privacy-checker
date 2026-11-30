#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
漏洞库同步脚本
从NVD（美国国家漏洞数据库）和CNNVD（中国国家信息安全漏洞库）同步最新CVE漏洞信息
更新 data/vulnerability_database.json
"""
import os
import sys
import json
import time
import logging
from datetime import datetime, timedelta

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(PROJECT_ROOT, "data", "vulnerability_database.json")

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class VulnDBSync:
    """漏洞库同步器"""

    def __init__(self, db_path=None):
        self.db_path = db_path or DB_PATH
        self.db = self._load_db()

    def _load_db(self):
        """加载现有漏洞库"""
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"加载漏洞库失败: {e}")
        return {"components": {}, "last_sync": None, "total_cves": 0}

    def _save_db(self):
        """保存漏洞库"""
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            # 统计CVE总数
            total = 0
            for comp in self.db.get("components", {}).values():
                total += len(comp.get("cves", []))
            self.db["total_cves"] = total
            self.db["last_sync"] = datetime.now().isoformat()

            with open(self.db_path, 'w', encoding='utf-8') as f:
                json.dump(self.db, f, ensure_ascii=False, indent=2)
            logger.info(f"漏洞库已保存: {self.db_path}, 共{total}条CVE")
            return True
        except Exception as e:
            logger.error(f"保存漏洞库失败: {e}")
            return False

    def add_component(self, name, version=None, cve_list=None, description=None):
        """添加组件及其漏洞"""
        if "components" not in self.db:
            self.db["components"] = {}

        if name not in self.db["components"]:
            self.db["components"][name] = {
                "name": name,
                "description": description or "",
                "versions": [],
                "cves": []
            }

        comp = self.db["components"][name]
        if version and version not in comp["versions"]:
            comp["versions"].append(version)

        if cve_list:
            existing_ids = {c["id"] for c in comp["cves"]}
            for cve in cve_list:
                if cve["id"] not in existing_ids:
                    comp["cves"].append(cve)
                    existing_ids.add(cve["id"])

        logger.info(f"添加组件: {name}, 当前CVE数: {len(comp['cves'])}")

    def sync_from_nvd(self, api_key=None, days=30):
        """
        从NVD同步最新漏洞
        注意：NVD API需要网络访问，无API密钥时速率限制为5请求/30秒
        """
        logger.info(f"开始从NVD同步最近{days}天的漏洞...")

        # 常用移动开发组件关键词
        keywords = [
            "okhttp", "retrofit", "glide", "picasso", "firebase",
            "react-native", "flutter", "cordova", "xamarin",
            "openssl", "zlib", "libpng", "sqlite", "bouncycastle",
            "gson", "jackson", "fastjson", "log4j", "spring"
        ]

        added = 0
        try:
            import urllib.request
            import urllib.parse

            base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            headers = {"User-Agent": "AppPrivacyChecker/1.0"}
            if api_key:
                headers["apiKey"] = api_key

            pub_start = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%dT00:00:00.000")
            pub_end = datetime.now().strftime("%Y-%m-%dT23:59:59.999")

            for keyword in keywords[:5]:  # 限制请求数，避免触发速率限制
                try:
                    params = urllib.parse.urlencode({
                        "keywordSearch": keyword,
                        "pubStartDate": pub_start,
                        "pubEndDate": pub_end,
                        "resultsPerPage": 20
                    })
                    url = f"{base_url}?{params}"
                    req = urllib.request.Request(url, headers=headers)

                    with urllib.request.urlopen(req, timeout=30) as resp:
                        data = json.loads(resp.read().decode('utf-8'))

                    cve_list = []
                    for vuln in data.get("vulnerabilities", []):
                        cve = vuln.get("cve", {})
                        cve_id = cve.get("id", "")
                        if not cve_id:
                            continue
                        descriptions = cve.get("descriptions", [])
                        desc = ""
                        for d in descriptions:
                            if d.get("lang") == "zh":
                                desc = d.get("value", "")
                                break
                        if not desc and descriptions:
                            desc = descriptions[0].get("value", "")

                        metrics = cve.get("metrics", {})
                        severity = "medium"
                        score = 0
                        if "cvssMetricV31" in metrics:
                            cvss = metrics["cvssMetricV31"][0].get("cvssData", {})
                            severity = cvss.get("baseSeverity", "medium").lower()
                            score = cvss.get("baseScore", 0)
                        elif "cvssMetricV2" in metrics:
                            cvss = metrics["cvssMetricV2"][0].get("cvssData", {})
                            severity = cvss.get("baseSeverity", "medium").lower()
                            score = cvss.get("baseScore", 0)

                        cve_list.append({
                            "id": cve_id,
                            "description": desc[:500],
                            "severity": severity,
                            "score": score,
                            "published": cve.get("published", ""),
                            "source": "NVD"
                        })

                    if cve_list:
                        self.add_component(keyword, cve_list=cve_list)
                        added += len(cve_list)

                    time.sleep(6)  # 速率限制，无API密钥时每6秒一次请求

                except Exception as e:
                    logger.warning(f"同步{keyword}失败: {e}")
                    continue

        except ImportError:
            logger.warning("urllib不可用，跳过NVD同步")
        except Exception as e:
            logger.error(f"NVD同步失败: {e}")

        logger.info(f"NVD同步完成，新增{added}条CVE")
        return added

    def sync_from_cnnvd(self, days=30):
        """
        从CNNVD同步最新漏洞（中国国家信息安全漏洞库）
        注意：CNNVD无公开API，此处为框架实现，实际使用需对接数据源
        """
        logger.info("CNNVD同步框架已初始化（需对接实际数据源）")
        # CNNVD没有公开的REST API，需要通过爬虫或数据合作获取
        # 此处预留接口，实际使用时实现
        return 0

    def get_stats(self):
        """获取漏洞库统计"""
        components = self.db.get("components", {})
        total_cves = sum(len(c.get("cves", [])) for c in components.values())
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for comp in components.values():
            for cve in comp.get("cves", []):
                sev = cve.get("severity", "medium").lower()
                if sev in severity_counts:
                    severity_counts[sev] += 1

        return {
            "total_components": len(components),
            "total_cves": total_cves,
            "by_severity": severity_counts,
            "last_sync": self.db.get("last_sync"),
            "components": list(components.keys())[:20]
        }

    def run_full_sync(self, nvd_api_key=None, days=30):
        """执行完整同步"""
        logger.info("=" * 60)
        logger.info("开始漏洞库完整同步")
        logger.info("=" * 60)

        stats_before = self.get_stats()
        logger.info(f"同步前: {stats_before['total_components']}个组件, {stats_before['total_cves']}条CVE")

        # 1. 从NVD同步
        nvd_added = self.sync_from_nvd(nvd_api_key, days)

        # 2. 从CNNVD同步（预留）
        cnnvd_added = self.sync_from_cnnvd(days)

        # 3. 保存
        self._save_db()

        stats_after = self.get_stats()
        logger.info(f"同步后: {stats_after['total_components']}个组件, {stats_after['total_cves']}条CVE")
        logger.info(f"本次新增: NVD={nvd_added}, CNNVD={cnnvd_added}")
        logger.info("=" * 60)

        return {
            "nvd_added": nvd_added,
            "cnnvd_added": cnnvd_added,
            "stats_before": stats_before,
            "stats_after": stats_after
        }


def main():
    """主函数"""
    syncer = VulnDBSync()

    # 显示当前统计
    stats = syncer.get_stats()
    print("当前漏洞库统计:")
    print(f"  组件数: {stats['total_components']}")
    print(f"  CVE总数: {stats['total_cves']}")
    print(f"  严重程度: {stats['by_severity']}")
    print(f"  上次同步: {stats['last_sync'] or '从未同步'}")
    print()

    # 执行同步（需要网络，默认不自动执行）
    print("提示: 执行完整同步需要网络访问NVD API")
    print("运行命令: python tools/sync_vuln_db.py --sync --days 30")
    print()

    if "--sync" in sys.argv:
        days = 30
        if "--days" in sys.argv:
            idx = sys.argv.index("--days")
            if idx + 1 < len(sys.argv):
                days = int(sys.argv[idx + 1])
        api_key = os.environ.get("NVD_API_KEY")
        syncer.run_full_sync(nvd_api_key=api_key, days=days)


if __name__ == "__main__":
    main()
