# AI工具安全准入清单核查引擎

AI Tool Security Checklist Engine — 将AI工具安全准入要素结构化为检查清单，自动化核查配置并输出准入合规报告。

## 目标用户

- **信息科**（主要）：负责AI供应商准入核查
- **医务部**（次要）：负责整改审批

## 触发场景

- 新AI供应商引入评估
- 等保评测前自查

## 核心功能

- **规则配置层(M1)**：可配置的检查维度JSON Schema
- **配置解析层(M2)**：支持JSON/YAML/TOML格式解析
- **检测引擎层(M3)**：API数据外泄、设备指纹、SLA承诺三大维度
- **报告生成层(M4)**：SQLite审计日志 + JSON/HTML报告
- **接口层(M5)**：REST API + CLI双入口

## 快速开始

### 安装

```bash
pip install -r requirements.txt
```

### 配置

```bash
cp .env.example .env
# 编辑 .env 配置数据库路径和日志级别
```

### CLI 使用

```bash
# 检查AI工具配置
python -m ai_tool_security_checklist_engine.cli check --input examples/sample_pre_consultation_config.json

# 列出历史报告
python -m ai_tool_security_checklist_engine.cli list

# 查看指定报告
python -m ai_tool_security_checklist_engine.cli report <report_id>
```

### API 启动

```bash
uvicorn ai_tool_security_checklist_engine.api:app --host 0.0.0.0 --port 8000
```

### API 调用示例

```bash
curl -X POST http://127.0.0.1:8000/check \
  -H "Content-Type: application/json" \
  -d @examples/sample_pre_consultation_config.json
```

## 数据契约

输入：AI工具配置JSON
输出：{维度评分 + 整改建议 + 报告ID}

## 技术栈

- Python 3.11+
- FastAPI
- Typer (CLI)
- SQLite

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |