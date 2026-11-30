# Kubernetes 部署指南 v13.0

## 快速部署

```bash
# 1. 创建命名空间
kubectl apply -f k8s/namespace.yaml

# 2. 部署基础设施（Redis + PostgreSQL）
kubectl apply -f k8s/infra.yaml

# 3. 部署配置和密钥
kubectl apply -f k8s/configmap.yaml

# 4. 部署应用（Web + Worker）
kubectl apply -f k8s/deployment.yaml

# 5. 部署服务
kubectl apply -f k8s/service.yaml

# 6. 部署 Ingress
kubectl apply -f k8s/ingress.yaml

# 7. 部署自动扩缩
kubectl apply -f k8s/hpa-pvc.yaml

# 查看状态
kubectl get all -n app-privacy
kubectl get pods -n app-privacy -w
```

## Helm 部署（推荐）

```bash
# 安装
helm install app-privacy-checker ./helm \
  --namespace app-privacy \
  --create-namespace \
  --set web.replicaCount=5 \
  --set worker.replicaCount=10 \
  --set ingress.hosts[0].host=your-domain.com

# 升级
helm upgrade app-privacy-checker ./helm --namespace app-privacy

# 卸载
helm uninstall app-privacy-checker --namespace app-privacy
```

## 架构图

```
                    ┌─────────────┐
                    │   Ingress   │ (Nginx + TLS)
                    └──────┬──────┘
                           │
              ┌────────────┼────────────┐
              │            │            │
        ┌─────▼─────┐ ┌──▼──────┐ ┌──▼──────┐
        │  Web Pod  │ │ Web Pod │ │ Web Pod │  (HPA: 2-10)
        └─────┬─────┘ └──┬──────┘ └──┬──────┘
              │           │            │
              └───────────┼────────────┘
                          │
              ┌───────────▼───────────┐
              │      Redis (Broker)    │  (任务队列 + 缓存)
              └───────────┬───────────┘
                          │
        ┌─────────────────┼─────────────────┐
        │                 │                 │
   ┌────▼────┐      ┌────▼────┐      ┌────▼────┐
   │ Worker  │      │ Worker  │      │ Worker  │  (HPA: 3-20)
   └────┬────┘      └────┬────┘      └────┬────┘
        │                 │                 │
        └─────────────────┼─────────────────┘
                          │
              ┌───────────▼───────────┐
              │     PostgreSQL         │  (数据持久化)
              └────────────────────────┘
```

## 资源规划

| 组件 | 最小副本 | 最大副本 | CPU请求 | 内存请求 |
|---|---|---|---|---|
| Web | 2 | 10 | 250m | 512Mi |
| Worker | 3 | 20 | 500m | 1Gi |
| Redis | 1 | 1 | 100m | 256Mi |
| PostgreSQL | 1 | 1 | 250m | 512Mi |

**最小集群配置**：4核8GB
**推荐集群配置**：16核32GB（支持10 Web + 20 Worker）

## 监控

- Prometheus 指标：`/metrics`
- 健康检查：`/health`
- 自动扩缩基于 CPU/内存利用率
- Worker 基于 Celery 队列长度扩缩

## 生产环境注意事项

1. **密钥管理**：使用 Kubernetes Secrets 或外部密钥管理服务（Vault）
2. **数据库备份**：配置 PostgreSQL 定时备份
3. **日志收集**：部署 ELK/Loki 收集应用日志
4. **TLS证书**：使用 cert-manager 自动管理证书
5. **网络策略**：配置 NetworkPolicy 限制 Pod 间通信
6. **资源配额**：配置 ResourceQuota 限制命名空间资源
