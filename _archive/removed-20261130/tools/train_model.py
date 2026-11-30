#!/usr/bin/env python3
"""
模型训练脚本 v14.0
用法:
    python tools/train_model.py --dataset data/train.json --epochs 100 --batch-size 32
    python tools/train_model.py --dataset data/train.json --cross-validate --k 5
"""
import os
import sys
import json
import argparse
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.model_trainer import ModelTrainer

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description='App隐私合规检测 - 深度学习模型训练')
    parser.add_argument('--dataset', type=str, required=True, help='训练数据集路径(JSON)')
    parser.add_argument('--output', type=str, default='data/models/malware_detector.json', help='模型输出路径')
    parser.add_argument('--epochs', type=int, default=100, help='训练轮数')
    parser.add_argument('--batch-size', type=int, default=32, help='批次大小')
    parser.add_argument('--learning-rate', type=float, default=0.001, help='学习率')
    parser.add_argument('--optimizer', type=str, default='adam', choices=['sgd', 'momentum', 'adam', 'rmsprop'])
    parser.add_argument('--activation', type=str, default='relu', choices=['relu', 'sigmoid', 'tanh', 'leaky_relu'])
    parser.add_argument('--hidden-layers', type=str, default='128,64,32', help='隐藏层大小，逗号分隔')
    parser.add_argument('--val-split', type=float, default=0.2, help='验证集比例')
    parser.add_argument('--early-stopping', type=int, default=15, help='早停耐心值')
    parser.add_argument('--cross-validate', action='store_true', help='执行K折交叉验证')
    parser.add_argument('--k', type=int, default=5, help='交叉验证折数')
    parser.add_argument('--standardize', action='store_true', help='特征标准化')
    args = parser.parse_args()

    print("=" * 60)
    print("  App 隐私合规检测工具 - 模型训练 v14.0")
    print("=" * 60)

    # 加载数据集
    print(f"\n[1/5] 加载数据集: {args.dataset}")
    if not os.path.exists(args.dataset):
        logger.error(f"数据集不存在: {args.dataset}")
        sys.exit(1)

    X, y = ModelTrainer.load_dataset_from_json(args.dataset)
    print(f"  样本数: {len(X)}, 特征数: {len(X[0])}, 正样本: {sum(y)}, 负样本: {len(y) - sum(y)}")

    # 划分验证集
    if not args.cross_validate and args.val_split > 0:
        split_idx = int(len(X) * (1 - args.val_split))
        X_train, X_val = X[:split_idx], X[split_idx:]
        y_train, y_val = y[:split_idx], y[split_idx:]
        print(f"  训练集: {len(X_train)}, 验证集: {len(X_val)}")
    else:
        X_train, y_train = X, y
        X_val, y_val = None, None

    # 特征标准化
    if args.standardize:
        print("\n[2/5] 特征标准化")
        trainer = ModelTrainer([len(X[0])] + [int(x) for x in args.hidden_layers.split(',')] + [1],
                               activation=args.activation, optimizer=args.optimizer, learning_rate=args.learning_rate)
        X_train = trainer.standardize_features(X_train, fit=True)
        if X_val:
            X_val = trainer.standardize_features(X_val, fit=False)
    else:
        print("\n[2/5] 跳过特征标准化")
        trainer = ModelTrainer([len(X[0])] + [int(x) for x in args.hidden_layers.split(',')] + [1],
                               activation=args.activation, optimizer=args.optimizer, learning_rate=args.learning_rate)

    # 训练
    print(f"\n[3/5] 开始训练")
    if args.cross_validate:
        print(f"  执行 {args.k} 折交叉验证")
        cv_results = trainer.cross_validate(X, y, k=args.k, epochs=args.epochs, batch_size=args.batch_size)
        print(f"\n  交叉验证结果:")
        print(f"  平均准确率: {cv_results['average_accuracy']:.4f} ± {cv_results['std_accuracy']:.4f}")
        print(f"  平均F1: {cv_results['average_f1']:.4f}")
    else:
        history = trainer.fit(
            X_train, y_train, X_val, y_val,
            epochs=args.epochs, batch_size=args.batch_size,
            early_stopping_patience=args.early_stopping, verbose=True
        )

    # 评估
    print(f"\n[4/5] 模型评估")
    if X_val and y_val:
        eval_results = trainer.evaluate(X_val, y_val)
        print(f"  准确率: {eval_results['accuracy']:.4f}")
        print(f"  精确率: {eval_results['precision']:.4f}")
        print(f"  召回率: {eval_results['recall']:.4f}")
        print(f"  F1分数: {eval_results['f1']:.4f}")
        print(f"  AUC: {eval_results['auc']:.4f}")
        print(f"  混淆矩阵: TP={eval_results['confusion_matrix']['tp']} FP={eval_results['confusion_matrix']['fp']} "
              f"FN={eval_results['confusion_matrix']['fn']} TN={eval_results['confusion_matrix']['tn']}")
    else:
        eval_results = trainer.evaluate(X_train, y_train)
        print(f"  训练集准确率: {eval_results['accuracy']:.4f}")

    # 保存模型
    print(f"\n[5/5] 保存模型")
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    metadata = {
        "dataset": args.dataset,
        "samples": len(X),
        "features": len(X[0]),
        "epochs": args.epochs,
        "batch_size": args.batch_size,
        "optimizer": args.optimizer,
        "learning_rate": args.learning_rate,
        "activation": args.activation,
    }
    trainer.save(args.output, metadata=metadata)
    print(f"  模型已保存: {args.output}")

    # 保存训练报告
    report_path = args.output.replace('.json', '_report.json')
    report = trainer.generate_training_report(eval_results)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"  训练报告已保存: {report_path}")

    print("\n" + "=" * 60)
    print("  训练完成!")
    print("=" * 60)


if __name__ == "__main__":
    main()
