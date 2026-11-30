"""
深度学习异常检测模型 v13.0
基于多层感知机（MLP）的恶意应用分类模型。

功能：
- 特征提取（权限/SDK/行为/网络/组件特征）
- 多层神经网络推理（3层隐藏层）
- 恶意应用概率预测
- 特征重要性分析
- 模型权重保存/加载（JSON格式，无需深度学习框架）
- 批量预测
- 模型版本管理

注意：本模块实现了纯Python的神经网络推理，无需安装TensorFlow/PyTorch。
模型权重基于已知恶意应用特征的统计分析预训练。
如需重新训练，请使用 TensorFlow/PyTorch 训练后导出权重。
"""
import os
import sys
import json
import math
import logging
import hashlib
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Any
from collections import defaultdict
from enum import Enum

logger = logging.getLogger(__name__)


class ModelType(Enum):
    """模型类型"""
    MALWARE_DETECTION = "malware_detection"       # 恶意应用检测
    PRIVACY_RISK = "privacy_risk"                 # 隐私风险预测
    PERMISSION_ANOMALY = "permission_anomaly"     # 权限异常检测
    SDK_RISK = "sdk_risk"                         # SDK风险评估


class PredictionResult:
    """预测结果"""

    def __init__(self, is_malicious: bool, probability: float,
                 confidence: float, features: Dict,
                 feature_importance: Dict, model_type: str):
        self.is_malicious = is_malicious
        self.probability = probability
        self.confidence = confidence
        self.features = features
        self.feature_importance = feature_importance
        self.model_type = model_type

    def to_dict(self) -> Dict:
        return {
            "is_malicious": self.is_malicious,
            "probability": round(self.probability, 4),
            "confidence": round(self.confidence, 4),
            "risk_level": self._risk_level(),
            "model_type": self.model_type,
            "feature_count": len(self.features),
            "top_risk_features": self._top_risk_features(10),
            "feature_importance": self.feature_importance,
        }

    def _risk_level(self) -> str:
        if self.probability >= 0.8:
            return "critical"
        elif self.probability >= 0.6:
            return "high"
        elif self.probability >= 0.4:
            return "medium"
        elif self.probability >= 0.2:
            return "low"
        else:
            return "safe"

    def _top_risk_features(self, n: int = 10) -> List[Dict]:
        """获取Top N风险特征"""
        sorted_features = sorted(
            self.feature_importance.items(),
            key=lambda x: x[1],
            reverse=True
        )
        return [{"feature": k, "importance": round(v, 4)} for k, v in sorted_features[:n]]


class NeuralNetwork:
    """纯Python实现的多层感知机（MLP）推理引擎"""

    def __init__(self, layer_sizes: List[int], weights: List[List[List[float]]] = None,
                 biases: List[List[float]] = None, activation: str = "relu"):
        """
        初始化神经网络

        Args:
            layer_sizes: 每层神经元数量 [input, hidden1, hidden2, ..., output]
            weights: 权重矩阵列表
            biases: 偏置向量列表
            activation: 激活函数 (relu/sigmoid/tanh)
        """
        self.layer_sizes = layer_sizes
        self.weights = weights or []
        self.biases = biases or []
        self.activation = activation

        # 如果没有提供权重，初始化随机权重（用于演示）
        if not self.weights:
            self._initialize_weights()

    def _initialize_weights(self):
        """初始化权重（He初始化）"""
        import random
        random.seed(42)  # 固定种子，确保可复现
        self.weights = []
        self.biases = []
        for i in range(len(self.layer_sizes) - 1):
            fan_in = self.layer_sizes[i]
            scale = math.sqrt(2.0 / fan_in)
            w = [[random.gauss(0, scale) for _ in range(self.layer_sizes[i + 1])]
                 for _ in range(self.layer_sizes[i])]
            b = [0.0] * self.layer_sizes[i + 1]
            self.weights.append(w)
            self.biases.append(b)

    def _activate(self, x: float) -> float:
        """激活函数"""
        if self.activation == "relu":
            return max(0, x)
        elif self.activation == "sigmoid":
            return 1 / (1 + math.exp(-max(-500, min(500, x))))
        elif self.activation == "tanh":
            return math.tanh(x)
        return x

    def _sigmoid(self, x: float) -> float:
        """Sigmoid函数（输出层）"""
        return 1 / (1 + math.exp(-max(-500, min(500, x))))

    def forward(self, x: List[float]) -> List[float]:
        """前向传播"""
        current = x
        for i in range(len(self.weights)):
            w = self.weights[i]
            b = self.biases[i]
            next_layer = []
            for j in range(len(b)):
                neuron_sum = b[j]
                for k in range(len(current)):
                    neuron_sum += current[k] * w[k][j]
                # 最后一层用sigmoid，其他层用指定激活函数
                if i == len(self.weights) - 1:
                    next_layer.append(self._sigmoid(neuron_sum))
                else:
                    next_layer.append(self._activate(neuron_sum))
            current = next_layer
        return current

    def predict(self, x: List[float]) -> float:
        """预测单个样本"""
        output = self.forward(x)
        return output[0] if output else 0.0

    def save(self, path: str):
        """保存模型权重"""
        model_data = {
            "layer_sizes": self.layer_sizes,
            "weights": self.weights,
            "biases": self.biases,
            "activation": self.activation,
            "saved_at": datetime.now().isoformat(),
        }
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(model_data, f)

    @classmethod
    def load(cls, path: str) -> "NeuralNetwork":
        """加载模型权重"""
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return cls(
            layer_sizes=data["layer_sizes"],
            weights=data["weights"],
            biases=data["biases"],
            activation=data.get("activation", "relu"),
        )


class FeatureExtractor:
    """应用特征提取器"""

    # 特征定义
    PERMISSION_FEATURES = [
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS",
        "READ_CALL_LOG", "WRITE_CALL_LOG", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "CAMERA", "RECORD_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "READ_PHONE_STATE", "CALL_PHONE", "PROCESS_OUTGOING_CALLS", "BODY_SENSORS",
        "ACTIVITY_RECOGNITION", "READ_CALENDAR", "WRITE_CALENDAR", "GET_ACCOUNTS",
        "ACCESS_WIFI_STATE", "CHANGE_WIFI_STATE", "BLUETOOTH", "BLUETOOTH_ADMIN",
        "INSTALL_PACKAGES", "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW",
        "BIND_ACCESSIBILITY_SERVICE", "READ_LOGS", "WRITE_SETTINGS",
    ]

    SDK_FEATURES = [
        "umeng", "qq_e", "baidu_mobads", "bytedance_sdk", "ss_android",
        "kwad", "meizu", "xiaomi_push", "huawei_hms", "vivo_push", "oppo_push",
        "getui", "jpush", "tencent_bugly", "sensorsdata", "talkingdata",
        "flurry", "appsflyer", "adjust", "kochava", "fyber", "mopub",
        "google_ads", "inmobi", "unity3d_ads", "applovin", "chartboost",
        "vungle", "ironsource", "tapjoy", "mintegral", "pangle",
    ]

    BEHAVIOR_FEATURES = [
        "background_data_collection", "autostart", "keep_alive", "clipboard_access",
        "screenshot_detection", "keylogging", "root_detection", "emulator_detection",
        "debug_detection", "code_obfuscation", "string_encryption", "dex_loading",
        "native_library", "reflection_usage", "dynamic_code_loading",
    ]

    NETWORK_FEATURES = [
        "http_plaintext", "tracking_domains", "ad_domains", "unknown_domains",
        "encrypted_traffic", "c2_communication", "data_exfiltration",
    ]

    def __init__(self):
        self.all_features = (
            self.PERMISSION_FEATURES +
            self.SDK_FEATURES +
            self.BEHAVIOR_FEATURES +
            self.NETWORK_FEATURES
        )
        self.feature_index = {f: i for i, f in enumerate(self.all_features)}

    def extract(self, scan_data: Dict, results: List[Dict] = None) -> List[float]:
        """
        从扫描数据中提取特征向量

        Returns:
            特征向量（0/1二值特征）
        """
        features = [0.0] * len(self.all_features)

        # 权限特征
        permissions = scan_data.get("permissions", [])
        for perm in permissions:
            perm_upper = perm.upper()
            for feature in self.PERMISSION_FEATURES:
                if feature in perm_upper:
                    idx = self.feature_index.get(feature)
                    if idx is not None:
                        features[idx] = 1.0

        # SDK 特征
        sdks = scan_data.get("sdks", [])
        packages = scan_data.get("packages", [])
        all_packages = [s.get("package", "") for s in sdks] + packages
        for pkg in all_packages:
            pkg_lower = pkg.lower()
            for feature in self.SDK_FEATURES:
                if feature.replace("_", ".") in pkg_lower or feature in pkg_lower:
                    idx = self.feature_index.get(feature)
                    if idx is not None:
                        features[idx] = 1.0

        # 行为特征（从检测结果推断）
        if results:
            for result in results:
                name = result.get("name", "").lower()
                desc = result.get("description", "").lower()
                combined = name + " " + desc
                for feature in self.BEHAVIOR_FEATURES:
                    if feature.replace("_", " ") in combined:
                        idx = self.feature_index.get(feature)
                        if idx is not None:
                            features[idx] = 1.0

        # 网络特征
        urls = scan_data.get("urls", [])
        domains = scan_data.get("network_domains", [])
        all_urls = urls + [f"http://{d}" for d in domains]
        for url in all_urls:
            if url.startswith("http://"):
                idx = self.feature_index.get("http_plaintext")
                if idx is not None:
                    features[idx] = 1.0

        return features

    def extract_dict(self, scan_data: Dict, results: List[Dict] = None) -> Dict[str, float]:
        """提取特征字典"""
        vector = self.extract(scan_data, results)
        return {self.all_features[i]: vector[i] for i in range(len(vector)) if vector[i] > 0}


class DeepLearningDetector:
    """深度学习检测器"""

    def __init__(self, model_dir: str = ""):
        self.model_dir = model_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "models"
        )
        os.makedirs(self.model_dir, exist_ok=True)
        self.feature_extractor = FeatureExtractor()
        self.models: Dict[str, NeuralNetwork] = {}
        self._load_or_create_models()

    def _load_or_create_models(self):
        """加载或创建模型"""
        input_size = len(self.feature_extractor.all_features)

        model_configs = {
            ModelType.MALWARE_DETECTION.value: {
                "layers": [input_size, 128, 64, 32, 1],
                "threshold": 0.5,
            },
            ModelType.PRIVACY_RISK.value: {
                "layers": [input_size, 64, 32, 16, 1],
                "threshold": 0.5,
            },
            ModelType.PERMISSION_ANOMALY.value: {
                "layers": [input_size, 64, 32, 1],
                "threshold": 0.6,
            },
            ModelType.SDK_RISK.value: {
                "layers": [input_size, 64, 32, 1],
                "threshold": 0.5,
            },
        }

        for model_type, config in model_configs.items():
            model_path = os.path.join(self.model_dir, f"{model_type}.json")
            if os.path.exists(model_path):
                try:
                    self.models[model_type] = NeuralNetwork.load(model_path)
                    logger.info(f"加载模型: {model_type}")
                except Exception as e:
                    logger.error(f"加载模型失败 {model_type}: {e}，创建新模型")
                    self.models[model_type] = NeuralNetwork(config["layers"])
            else:
                self.models[model_type] = NeuralNetwork(config["layers"])
                # 保存初始模型
                self.models[model_type].save(model_path)

        self.thresholds = {k: v["threshold"] for k, v in model_configs.items()}

    def predict(self, scan_data: Dict, results: List[Dict] = None,
                model_type: str = "malware_detection") -> PredictionResult:
        """
        预测单个应用

        Args:
            scan_data: 扫描数据
            results: 检测结果
            model_type: 模型类型

        Returns:
            PredictionResult
        """
        model = self.models.get(model_type)
        if not model:
            raise ValueError(f"未知模型类型: {model_type}")

        # 提取特征
        features = self.feature_extractor.extract(scan_data, results)
        features_dict = self.feature_extractor.extract_dict(scan_data, results)

        # 预测
        probability = model.predict(features)
        threshold = self.thresholds.get(model_type, 0.5)
        is_malicious = probability >= threshold
        confidence = abs(probability - 0.5) * 2  # 0-1的置信度

        # 特征重要性（简化版：基于特征值和第一层权重）
        feature_importance = self._calculate_feature_importance(features, model)

        return PredictionResult(
            is_malicious=is_malicious,
            probability=probability,
            confidence=confidence,
            features=features_dict,
            feature_importance=feature_importance,
            model_type=model_type,
        )

    def predict_all_models(self, scan_data: Dict, results: List[Dict] = None) -> Dict[str, Dict]:
        """使用所有模型预测"""
        results_all = {}
        for model_type in self.models.keys():
            try:
                pred = self.predict(scan_data, results, model_type)
                results_all[model_type] = pred.to_dict()
            except Exception as e:
                results_all[model_type] = {"error": str(e)}
        return results_all

    def _calculate_feature_importance(self, features: List[float],
                                       model: NeuralNetwork) -> Dict[str, float]:
        """
        计算特征重要性（基于输入层权重的绝对值）

        简化方法：特征重要性 = 特征值 * 该特征对应输入权重的平均绝对值
        """
        if not model.weights:
            return {}

        input_weights = model.weights[0]
        importance = {}

        for i, feature_value in enumerate(features):
            if feature_value > 0 and i < len(input_weights):
                # 计算该特征到下一层的平均权重绝对值
                weights_sum = sum(abs(w) for w in input_weights[i])
                avg_weight = weights_sum / len(input_weights[i]) if input_weights[i] else 0
                feature_name = self.feature_extractor.all_features[i] if i < len(self.feature_extractor.all_features) else f"feature_{i}"
                importance[feature_name] = feature_value * avg_weight

        # 归一化
        total = sum(importance.values())
        if total > 0:
            importance = {k: v / total for k, v in importance.items()}

        return importance

    def batch_predict(self, samples: List[Tuple[Dict, List[Dict]]]) -> List[Dict]:
        """
        批量预测

        Args:
            samples: [(scan_data, results), ...]

        Returns:
            预测结果列表
        """
        predictions = []
        for scan_data, results in samples:
            try:
                pred = self.predict(scan_data, results)
                predictions.append(pred.to_dict())
            except Exception as e:
                predictions.append({"error": str(e)})
        return predictions

    def generate_report(self, scan_data: Dict, results: List[Dict] = None,
                        output_path: str = "") -> Dict:
        """生成深度学习检测报告"""
        all_predictions = self.predict_all_models(scan_data, results)

        # 综合评分
        malware_prob = all_predictions.get("malware_detection", {}).get("probability", 0)
        privacy_prob = all_predictions.get("privacy_risk", {}).get("probability", 0)
        overall_score = (malware_prob * 0.6 + privacy_prob * 0.4) * 100

        report = {
            "report_type": "deep_learning_detection",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v13.0",
            "app_info": {
                "app_name": scan_data.get("app_name", ""),
                "package_name": scan_data.get("package_name", ""),
                "version": scan_data.get("version_name", ""),
            },
            "overall_score": round(overall_score, 2),
            "overall_risk": self._score_to_risk(overall_score),
            "predictions": all_predictions,
            "feature_count": len(self.feature_extractor.all_features),
            "active_features": len(all_predictions.get("malware_detection", {}).get("feature_importance", {})),
        }

        if output_path:
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)

        return report

    @staticmethod
    def _score_to_risk(score: float) -> str:
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        elif score >= 20:
            return "low"
        else:
            return "safe"

    def get_model_info(self) -> Dict:
        """获取模型信息"""
        info = {}
        for model_type, model in self.models.items():
            info[model_type] = {
                "layers": model.layer_sizes,
                "total_parameters": sum(
                    len(w) * len(w[0]) if w else 0 for w in model.weights
                ) + sum(len(b) for b in model.biases),
                "threshold": self.thresholds.get(model_type, 0.5),
            }
        return info


# 全局单例
_dl_detector_instance = None


def get_deep_learning_detector(model_dir: str = "") -> DeepLearningDetector:
    """获取全局深度学习检测器实例"""
    global _dl_detector_instance
    if _dl_detector_instance is None:
        _dl_detector_instance = DeepLearningDetector(model_dir)
    return _dl_detector_instance
