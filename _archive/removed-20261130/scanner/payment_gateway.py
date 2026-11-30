"""
支付集成模块 v14.0
功能：
- 多支付平台支持（支付宝/微信支付/Stripe）
- 订阅管理（创建/取消/升级/降级/续费）
- 订单管理（创建/查询/退款）
- 支付回调处理（Webhook）
- 发票生成
- 计费周期管理
- 支付方式管理
- 交易记录
"""
import os
import sys
import json
import uuid
import time
import hashlib
import logging
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any
from enum import Enum
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

logger = logging.getLogger(__name__)


class PaymentProvider(Enum):
    """支付提供商"""
    ALIPAY = "alipay"
    WECHAT = "wechat"
    STRIPE = "stripe"


class PaymentStatus(Enum):
    """支付状态"""
    PENDING = "pending"
    PROCESSING = "processing"
    SUCCESS = "success"
    FAILED = "failed"
    REFUNDED = "refunded"
    PARTIALLY_REFUNDED = "partially_refunded"
    CANCELLED = "cancelled"


class SubscriptionStatus(Enum):
    """订阅状态"""
    ACTIVE = "active"
    PAST_DUE = "past_due"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    TRIALING = "trialing"
    PAUSED = "paused"


class RefundStatus(Enum):
    """退款状态"""
    PENDING = "pending"
    SUCCESS = "success"
    FAILED = "failed"


# 订阅计划定义（与SaaS模块一致）
SUBSCRIPTION_PLANS = {
    "free": {"name": "免费版", "price_monthly": 0, "price_yearly": 0, "currency": "CNY"},
    "basic": {"name": "基础版", "price_monthly": 99, "price_yearly": 990, "currency": "CNY"},
    "professional": {"name": "专业版", "price_monthly": 299, "price_yearly": 2990, "currency": "CNY"},
    "enterprise": {"name": "企业版", "price_monthly": 999, "price_yearly": 9990, "currency": "CNY"},
}


class PaymentGateway:
    """支付网关"""

    def __init__(self, provider: str = "stripe", api_key: str = "",
                 api_secret: str = "", webhook_secret: str = "",
                 db_path: str = ""):
        """
        初始化支付网关

        Args:
            provider: 支付提供商
            api_key: API Key
            api_secret: API Secret
            webhook_secret: Webhook签名密钥
            db_path: 数据库路径
        """
        self.provider = provider
        self.api_key = api_key or os.environ.get("PAYMENT_API_KEY", "")
        self.api_secret = api_secret or os.environ.get("PAYMENT_API_SECRET", "")
        self.webhook_secret = webhook_secret or os.environ.get("PAYMENT_WEBHOOK_SECRET", "")
        self.db_path = db_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "payments.db"
        )
        self._init_db()

    def _init_db(self):
        """初始化数据库"""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # 订单表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT,
                plan TEXT NOT NULL,
                billing_cycle TEXT DEFAULT 'monthly',
                amount REAL NOT NULL,
                currency TEXT DEFAULT 'CNY',
                provider TEXT NOT NULL,
                provider_order_id TEXT,
                status TEXT DEFAULT 'pending',
                description TEXT,
                created_at TEXT,
                paid_at TEXT,
                refunded_at TEXT,
                metadata_json TEXT DEFAULT '{}'
            )
        """)

        # 订阅表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT,
                plan TEXT NOT NULL,
                billing_cycle TEXT DEFAULT 'monthly',
                status TEXT DEFAULT 'active',
                provider TEXT NOT NULL,
                provider_sub_id TEXT,
                current_period_start TEXT,
                current_period_end TEXT,
                cancel_at_period_end INTEGER DEFAULT 0,
                created_at TEXT,
                cancelled_at TEXT,
                metadata_json TEXT DEFAULT '{}'
            )
        """)

        # 退款表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS refunds (
                id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                amount REAL NOT NULL,
                currency TEXT DEFAULT 'CNY',
                provider TEXT NOT NULL,
                provider_refund_id TEXT,
                status TEXT DEFAULT 'pending',
                reason TEXT,
                created_at TEXT,
                completed_at TEXT,
                FOREIGN KEY (order_id) REFERENCES orders(id)
            )
        """)

        # 支付方式表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS payment_methods (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT,
                provider TEXT NOT NULL,
                provider_method_id TEXT,
                type TEXT,
                brand TEXT,
                last4 TEXT,
                is_default INTEGER DEFAULT 0,
                created_at TEXT
            )
        """)

        # 发票表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS invoices (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                order_id TEXT,
                subscription_id TEXT,
                amount REAL NOT NULL,
                currency TEXT DEFAULT 'CNY',
                status TEXT DEFAULT 'draft',
                invoice_number TEXT,
                issued_at TEXT,
                due_at TEXT,
                paid_at TEXT,
                pdf_url TEXT,
                created_at TEXT
            )
        """)

        # Webhook事件表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS webhook_events (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT,
                signature TEXT,
                processed INTEGER DEFAULT 0,
                received_at TEXT,
                processed_at TEXT
            )
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_orders_tenant ON orders(tenant_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_subs_tenant ON subscriptions(tenant_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_refunds_order ON refunds(order_id)")

        conn.commit()
        conn.close()

    def _make_request(self, url: str, method: str = "GET",
                      data: Dict = None, headers: Dict = None) -> Tuple[bool, Any]:
        """发送HTTP请求到支付平台"""
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)

        # Stripe认证
        if self.provider == PaymentProvider.STRIPE.value:
            req_headers["Authorization"] = f"Bearer {self.api_key}"

        try:
            req = Request(url, method=method, headers=req_headers)
            if data:
                req.data = json.dumps(data).encode("utf-8")
            with urlopen(req, timeout=30) as resp:
                return True, json.loads(resp.read().decode("utf-8"))
        except HTTPError as e:
            try:
                return False, json.loads(e.read().decode("utf-8"))
            except Exception:
                return False, {"error": str(e), "code": e.code}
        except Exception as e:
            return False, {"error": str(e)}

    # ==================== 订单管理 ====================

    def create_order(self, tenant_id: str, plan: str, billing_cycle: str = "monthly",
                     user_id: str = "", description: str = "", metadata: Dict = None) -> Dict:
        """
        创建订单

        Returns:
            订单信息（包含支付链接/支付参数）
        """
        if plan not in SUBSCRIPTION_PLANS:
            raise ValueError(f"无效的计划: {plan}")

        plan_info = SUBSCRIPTION_PLANS[plan]
        amount = plan_info["price_yearly"] if billing_cycle == "yearly" else plan_info["price_monthly"]

        order_id = f"ord_{uuid.uuid4().hex[:24]}"
        now = datetime.now().isoformat()

        # 创建本地订单记录
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO orders (id, tenant_id, user_id, plan, billing_cycle, amount, currency,
                                provider, status, description, created_at, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
        """, (order_id, tenant_id, user_id, plan, billing_cycle, amount,
              plan_info["currency"], self.provider, description or f"{plan_info['name']}订阅",
              now, json.dumps(metadata or {})))
        conn.commit()
        conn.close()

        # 调用支付平台创建支付
        payment_info = self._create_provider_payment(order_id, amount, plan_info, billing_cycle)

        return {
            "order_id": order_id,
            "tenant_id": tenant_id,
            "plan": plan,
            "plan_name": plan_info["name"],
            "billing_cycle": billing_cycle,
            "amount": amount,
            "currency": plan_info["currency"],
            "status": "pending",
            "description": description or f"{plan_info['name']}订阅",
            "created_at": now,
            "payment": payment_info,
        }

    def _create_provider_payment(self, order_id: str, amount: float,
                                  plan_info: Dict, billing_cycle: str) -> Dict:
        """调用支付平台创建支付"""
        if self.provider == PaymentProvider.STRIPE.value:
            # Stripe: 创建Checkout Session
            url = "https://api.stripe.com/v1/checkout/sessions"
            data = {
                "payment_method_types": ["card"],
                "line_items": [{
                    "price_data": {
                        "currency": plan_info["currency"].lower(),
                        "product_data": {"name": plan_info["name"]},
                        "unit_amount": int(amount * 100),
                    },
                    "quantity": 1,
                }],
                "mode": "payment",
                "success_url": f"/payment/success?order_id={order_id}",
                "cancel_url": f"/payment/cancel?order_id={order_id}",
                "metadata": {"order_id": order_id},
            }
            success, result = self._make_request(url, method="POST", data=data)
            if success:
                return {"provider": "stripe", "checkout_url": result.get("url"), "session_id": result.get("id")}
            return {"provider": "stripe", "error": result.get("error", "创建支付失败")}

        elif self.provider == PaymentProvider.ALIPAY.value:
            # 支付宝：返回支付参数（实际需要签名）
            return {
                "provider": "alipay",
                "out_trade_no": order_id,
                "total_amount": str(amount),
                "subject": plan_info["name"],
                "message": "请使用支付宝SDK完成支付",
            }

        elif self.provider == PaymentProvider.WECHAT.value:
            # 微信支付：返回支付参数
            return {
                "provider": "wechat",
                "out_trade_no": order_id,
                "total_fee": int(amount * 100),
                "body": plan_info["name"],
                "message": "请使用微信支付SDK完成支付",
            }

        return {"provider": self.provider, "error": "不支持的支付提供商"}

    def get_order(self, order_id: str) -> Optional[Dict]:
        """获取订单信息"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM orders WHERE id=?", (order_id,))
        row = cursor.fetchone()
        conn.close()
        if row:
            return {
                "id": row[0], "tenant_id": row[1], "user_id": row[2], "plan": row[3],
                "billing_cycle": row[4], "amount": row[5], "currency": row[6],
                "provider": row[7], "provider_order_id": row[8], "status": row[9],
                "description": row[10], "created_at": row[11], "paid_at": row[12],
                "refunded_at": row[13], "metadata": json.loads(row[14] or "{}"),
            }
        return None

    def list_orders(self, tenant_id: str, limit: int = 50, offset: int = 0) -> List[Dict]:
        """列出租户的订单"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, plan, billing_cycle, amount, currency, status, created_at, paid_at
            FROM orders WHERE tenant_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?
        """, (tenant_id, limit, offset))
        rows = cursor.fetchall()
        conn.close()
        return [
            {"id": r[0], "plan": r[1], "billing_cycle": r[2], "amount": r[3],
             "currency": r[4], "status": r[5], "created_at": r[6], "paid_at": r[7]}
            for r in rows
        ]

    # ==================== 订阅管理 ====================

    def create_subscription(self, tenant_id: str, plan: str,
                            billing_cycle: str = "monthly", user_id: str = "") -> Dict:
        """创建订阅"""
        if plan not in SUBSCRIPTION_PLANS:
            raise ValueError(f"无效的计划: {plan}")

        sub_id = f"sub_{uuid.uuid4().hex[:24]}"
        now = datetime.now()
        period_end = now + timedelta(days=365 if billing_cycle == "yearly" else 30)

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO subscriptions (id, tenant_id, user_id, plan, billing_cycle, status,
                                        provider, current_period_start, current_period_end, created_at)
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
        """, (sub_id, tenant_id, user_id, plan, billing_cycle, self.provider,
              now.isoformat(), period_end.isoformat(), now.isoformat()))
        conn.commit()
        conn.close()

        return {
            "subscription_id": sub_id,
            "tenant_id": tenant_id,
            "plan": plan,
            "plan_name": SUBSCRIPTION_PLANS[plan]["name"],
            "billing_cycle": billing_cycle,
            "status": "active",
            "current_period_start": now.isoformat(),
            "current_period_end": period_end.isoformat(),
            "created_at": now.isoformat(),
        }

    def cancel_subscription(self, subscription_id: str, at_period_end: bool = True) -> Dict:
        """取消订阅"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        now = datetime.now().isoformat()
        if at_period_end:
            cursor.execute("UPDATE subscriptions SET cancel_at_period_end=1 WHERE id=?", (subscription_id,))
            status = "active (will cancel at period end)"
        else:
            cursor.execute("UPDATE subscriptions SET status='cancelled', cancelled_at=? WHERE id=?", (now, subscription_id))
            status = "cancelled"
        conn.commit()
        conn.close()
        return {"subscription_id": subscription_id, "status": status, "cancelled_at": now}

    def update_subscription_plan(self, subscription_id: str, new_plan: str) -> Dict:
        """升级/降级订阅计划"""
        if new_plan not in SUBSCRIPTION_PLANS:
            raise ValueError(f"无效的计划: {new_plan}")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE subscriptions SET plan=? WHERE id=?", (new_plan, subscription_id))
        conn.commit()
        conn.close()
        return {"subscription_id": subscription_id, "new_plan": new_plan, "new_plan_name": SUBSCRIPTION_PLANS[new_plan]["name"]}

    def get_subscription(self, tenant_id: str) -> Optional[Dict]:
        """获取租户当前订阅"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM subscriptions WHERE tenant_id=? AND status='active' ORDER BY created_at DESC LIMIT 1
        """, (tenant_id,))
        row = cursor.fetchone()
        conn.close()
        if row:
            return {
                "id": row[0], "tenant_id": row[1], "user_id": row[2], "plan": row[3],
                "plan_name": SUBSCRIPTION_PLANS.get(row[3], {}).get("name", row[3]),
                "billing_cycle": row[4], "status": row[5], "provider": row[6],
                "provider_sub_id": row[7], "current_period_start": row[8],
                "current_period_end": row[9], "cancel_at_period_end": bool(row[10]),
                "created_at": row[11], "cancelled_at": row[12],
            }
        return None

    # ==================== 退款管理 ====================

    def create_refund(self, order_id: str, amount: float = None,
                      reason: str = "") -> Dict:
        """创建退款"""
        order = self.get_order(order_id)
        if not order:
            raise ValueError(f"订单不存在: {order_id}")
        if order["status"] != "success":
            raise ValueError(f"订单状态不支持退款: {order['status']}")

        refund_amount = amount or order["amount"]
        if refund_amount > order["amount"]:
            raise ValueError("退款金额不能超过订单金额")

        refund_id = f"ref_{uuid.uuid4().hex[:24]}"
        now = datetime.now().isoformat()

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO refunds (id, order_id, tenant_id, amount, currency, provider, status, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
        """, (refund_id, order_id, order["tenant_id"], refund_amount, order["currency"],
              self.provider, reason, now))
        conn.commit()
        conn.close()

        return {
            "refund_id": refund_id,
            "order_id": order_id,
            "amount": refund_amount,
            "currency": order["currency"],
            "status": "pending",
            "reason": reason,
            "created_at": now,
        }

    # ==================== 发票管理 ====================

    def generate_invoice(self, order_id: str) -> Dict:
        """生成发票"""
        order = self.get_order(order_id)
        if not order:
            raise ValueError(f"订单不存在: {order_id}")

        invoice_id = f"inv_{uuid.uuid4().hex[:16]}"
        invoice_number = f"INV-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        now = datetime.now().isoformat()

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO invoices (id, tenant_id, order_id, amount, currency, status,
                                  invoice_number, issued_at, created_at)
            VALUES (?, ?, ?, ?, ?, 'issued', ?, ?, ?)
        """, (invoice_id, order["tenant_id"], order_id, order["amount"],
              order["currency"], invoice_number, now, now))
        conn.commit()
        conn.close()

        return {
            "invoice_id": invoice_id,
            "invoice_number": invoice_number,
            "order_id": order_id,
            "tenant_id": order["tenant_id"],
            "amount": order["amount"],
            "currency": order["currency"],
            "status": "issued",
            "issued_at": now,
            "items": [{
                "description": order["description"],
                "quantity": 1,
                "unit_price": order["amount"],
                "amount": order["amount"],
            }],
        }

    # ==================== Webhook处理 ====================

    def handle_webhook(self, payload: Dict, signature: str = "") -> Dict:
        """
        处理支付平台Webhook回调

        Returns:
            处理结果
        """
        event_id = f"evt_{uuid.uuid4().hex[:24]}"
        event_type = payload.get("type", "unknown")
        now = datetime.now().isoformat()

        # 记录Webhook事件
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO webhook_events (id, provider, event_type, payload_json, signature, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (event_id, self.provider, event_type, json.dumps(payload), signature, now))
        conn.commit()
        conn.close()

        # 处理事件
        result = {"event_id": event_id, "event_type": event_type, "processed": False}

        if self.provider == PaymentProvider.STRIPE.value:
            result.update(self._handle_stripe_event(payload))
        elif self.provider == PaymentProvider.ALIPAY.value:
            result.update(self._handle_alipay_event(payload))
        elif self.provider == PaymentProvider.WECHAT.value:
            result.update(self._handle_wechat_event(payload))

        # 标记为已处理
        if result.get("processed"):
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("UPDATE webhook_events SET processed=1, processed_at=? WHERE id=?",
                           (datetime.now().isoformat(), event_id))
            conn.commit()
            conn.close()

        return result

    def _handle_stripe_event(self, payload: Dict) -> Dict:
        """处理Stripe事件"""
        event_type = payload.get("type", "")
        data = payload.get("data", {}).get("object", {})
        metadata = data.get("metadata", {})
        order_id = metadata.get("order_id", "")

        if event_type == "checkout.session.completed":
            # 支付成功
            if order_id:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("UPDATE orders SET status='success', paid_at=?, provider_order_id=? WHERE id=?",
                               (datetime.now().isoformat(), data.get("id", ""), order_id))
                conn.commit()
                conn.close()
            return {"processed": True, "action": "payment_success", "order_id": order_id}

        elif event_type == "charge.refunded":
            return {"processed": True, "action": "refund_success"}

        elif event_type == "customer.subscription.updated":
            return {"processed": True, "action": "subscription_updated"}

        elif event_type == "customer.subscription.deleted":
            return {"processed": True, "action": "subscription_cancelled"}

        return {"processed": False, "action": "unhandled_event"}

    def _handle_alipay_event(self, payload: Dict) -> Dict:
        """处理支付宝事件"""
        trade_status = payload.get("trade_status", "")
        order_id = payload.get("out_trade_no", "")

        if trade_status == "TRADE_SUCCESS":
            if order_id:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("UPDATE orders SET status='success', paid_at=? WHERE id=?",
                               (datetime.now().isoformat(), order_id))
                conn.commit()
                conn.close()
            return {"processed": True, "action": "payment_success", "order_id": order_id}

        elif trade_status == "TRADE_CLOSED":
            return {"processed": True, "action": "payment_closed"}

        elif trade_status == "REFUND_SUCCESS":
            return {"processed": True, "action": "refund_success"}

        return {"processed": False, "action": "unhandled_event"}

    def _handle_wechat_event(self, payload: Dict) -> Dict:
        """处理微信支付事件"""
        result_code = payload.get("result_code", "")
        order_id = payload.get("out_trade_no", "")

        if result_code == "SUCCESS":
            if order_id:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("UPDATE orders SET status='success', paid_at=? WHERE id=?",
                               (datetime.now().isoformat(), order_id))
                conn.commit()
                conn.close()
            return {"processed": True, "action": "payment_success", "order_id": order_id}

        return {"processed": False, "action": "unhandled_event"}

    # ==================== 统计 ====================

    def get_billing_stats(self, tenant_id: str) -> Dict:
        """获取账单统计"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*), COALESCE(SUM(amount),0) FROM orders WHERE tenant_id=? AND status='success'", (tenant_id,))
        total_orders, total_spent = cursor.fetchone()

        cursor.execute("SELECT COUNT(*) FROM orders WHERE tenant_id=? AND status='pending'", (tenant_id,))
        pending_orders = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*), COALESCE(SUM(amount),0) FROM refunds WHERE tenant_id=? AND status='success'", (tenant_id,))
        total_refunds, total_refunded = cursor.fetchone()

        conn.close()

        return {
            "total_orders": total_orders,
            "total_spent": round(total_spent, 2),
            "pending_orders": pending_orders,
            "total_refunds": total_refunds,
            "total_refunded": round(total_refunded, 2),
            "net_spent": round(total_spent - total_refunded, 2),
        }

    def list_plans(self) -> List[Dict]:
        """列出所有订阅计划"""
        return [
            {"id": k, "name": v["name"], "price_monthly": v["price_monthly"],
             "price_yearly": v["price_yearly"], "currency": v["currency"],
             "yearly_discount": round((1 - v["price_yearly"] / (v["price_monthly"] * 12)) * 100, 1) if v["price_monthly"] > 0 else 0}
            for k, v in SUBSCRIPTION_PLANS.items()
        ]


# 全局单例
_payment_gateway_instance = None


def get_payment_gateway(provider: str = "stripe", api_key: str = "") -> PaymentGateway:
    """获取全局支付网关实例"""
    global _payment_gateway_instance
    if _payment_gateway_instance is None:
        _payment_gateway_instance = PaymentGateway(provider, api_key)
    return _payment_gateway_instance
