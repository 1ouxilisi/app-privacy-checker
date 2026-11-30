// App 隐私合规检测工具 - Jenkins Pipeline
pipeline {
    agent any

    environment {
        PYTHON_VERSION = '3.11'
        DOCKER_IMAGE = 'app-privacy-checker'
    }

    options {
        timeout(time: 30, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    stages {
        stage('检出代码') {
            steps {
                checkout scm
                echo "代码检出完成: ${env.BRANCH_NAME}"
            }
        }

        stage('安装依赖') {
            steps {
                sh '''
                    python -m venv venv
                    . venv/bin/activate
                    pip install --upgrade pip
                    pip install -r requirements.txt
                    pip install flask reportlab pytest
                '''
            }
        }

        stage('代码检查') {
            steps {
                sh '''
                    . venv/bin/activate
                    echo "=== 语法检查 ==="
                    python -m py_compile scanner/*.py gui/*.py
                    echo "语法检查通过"
                '''
            }
        }

        stage('模块测试') {
            steps {
                sh '''
                    . venv/bin/activate
                    python -c "
import sys; sys.path.insert(0, '.')
modules = [
    'scanner.apk_scanner', 'scanner.ipa_scanner', 'scanner.rule_engine',
    'scanner.report_gen', 'scanner.html_report', 'scanner.export_manager',
    'scanner.database', 'scanner.dashboard_v2', 'scanner.sanitize',
    'scanner.auth', 'scanner.i18n', 'scanner.rule_market'
]
for m in modules:
    __import__(m)
    print(f'  OK {m}')
print('所有模块导入成功')
"
                '''
            }
        }

        stage('规则测试') {
            steps {
                sh '''
                    . venv/bin/activate
                    python -c "
import sys; sys.path.insert(0, '.')
from scanner.rule_engine import RuleEngine
engine = RuleEngine('rules')
print(f'加载规则: {len(engine.rules)} 条')
assert len(engine.rules) >= 100, '规则数量不足'
print('规则加载测试通过')
"
                '''
            }
        }

        stage('演示扫描') {
            steps {
                sh '''
                    . venv/bin/activate
                    echo "=== 下载测试APK ==="
                    curl -L -o test_app.apk "https://mirrors.tuna.tsinghua.edu.cn/fdroid/archive/org.fdroid.fdroid_1019052.apk" || true
                    echo "=== 执行扫描 ==="
                    if [ -f test_app.apk ]; then
                        python main.py scan --file test_app.apk --format all --output output/jenkins_scan --quiet || true
                        echo "扫描测试完成"
                    else
                        echo "APK下载失败，跳过扫描"
                    fi
                '''
            }
        }

        stage('构建EXE') {
            when {
                expression { isUnix() == false }
            }
            steps {
                bat '''
                    pip install pyinstaller
                    pyinstaller --onefile --windowed --name "AppPrivacyChecker" --add-data "rules;rules" --add-data "scanner;scanner" --add-data "gui;gui" --hidden-import androguard --hidden-import lxml --hidden-import jinja2 app.py
                '''
            }
        }

        stage('构建Docker') {
            when {
                branch 'main'
            }
            steps {
                sh '''
                    docker build -t ${DOCKER_IMAGE}:${BUILD_NUMBER} .
                    docker tag ${DOCKER_IMAGE}:${BUILD_NUMBER} ${DOCKER_IMAGE}:latest
                    echo "Docker镜像构建完成: ${DOCKER_IMAGE}:${BUILD_NUMBER}"
                '''
            }
        }
    }

    post {
        always {
            echo "=== 构建结束 ==="
            echo "构建状态: ${currentBuild.currentResult}"
            echo "构建编号: ${env.BUILD_NUMBER}"
            echo "分支: ${env.BRANCH_NAME}"
        }
        success {
            echo "构建成功！"
        }
        failure {
            echo "构建失败，请检查日志"
        }
        cleanup {
            cleanWs()
        }
    }
}
