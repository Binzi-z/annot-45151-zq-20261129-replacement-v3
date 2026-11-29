# 离线多方签章恢复审计 (sealaudit)

安全组复核用的完全离线审计工具，仅使用 **Windows Python 3.12 标准库**。
输入只有虚构签封编号、公开承诺标签，以及仅代表核验结果的布尔值；工具
**不接触、不存储、不恢复任何私钥**（`parse_log` 会拒绝任何疑似密钥字段或
私钥 PEM 内容）。

题面文件见 `task/PROMPT.txt`；`fixture.json` 与 `tests/test_fixture.py` 是仓库
自带的输入检查，保持原样。

## 核心概念

| 概念 | 定义 |
| --- | --- |
| 承诺身份 `Slot` | `(session, group, generation, source)`；**不含 tag**。 |
| 独立性 | 仅由共同会话范围、参与者控制组、**同代**分配来源判定；tag 不参与。 |
| 重试 vs 重复消费 | 同一承诺上**同一**签封号的多次消费记录是重试；**不同**签封号则是重复消费。 |
| 不可重复使用集合 | 每个「版本」(generation) 中所有发生确定消费的承诺集合。 |
| 最短歧义证明 | 在全部歧义证据中，按记录条数最少、再按确定性次序选取的证明。 |
| 检查点 | 可恢复、因而可变的状态，**只用于解释，不进入独立校验**。 |

签字方保留三类记录：`reserve`（承诺预留）、`seal`（确定签封消费）、
`cancel`（检查点后才到达的取消回执）。

## 目录

```
sealaudit/
  model.py       数据模型、schema 校验、拒绝密钥材料
  audit.py       独立审计：独立性、消费、每代不可复用集合、最短歧义证明
  checkpoints.py 可恢复检查点：请求绑定 + 实际可见响应 + 多检查点联合一致性
  enumerate.py   小案例全枚举：按 DAG 线性扩展逐个重放并对照真值
  scenarios.py   cancel-before-observe / shared-allocator / partial-unpublished
  synthetic.py   确定性的较大合成记录（5 代、含一条跨代取消）
  replay.py      跨代取消的局部重放与「需重新证明」分区实测
  report.py      Markdown 报告
  cli.py         命令行
samples/         生成的示例输入与报告
tests/           单元测试
```

## 用法

```powershell
# 独立审计（只读不可变记录）
python -m sealaudit audit samples/synthetic_log.json
python -m sealaudit verify samples/clean_pair.json      # 有发现时返回非 0

# 检查点解释（请求绑定 + 可见响应）
python -m sealaudit recover samples/synthetic_log.json

# 小案例全枚举
python -m sealaudit enumerate            # 或 --scenario cancel-before-observe --json

# 跨代取消局部重放 + 重新证明分区
python -m sealaudit replay samples/synthetic_log.json

# 完整 Markdown 报告
python -m sealaudit report samples/synthetic_log.json --out samples/report.md
```

省略输入路径时默认使用内置确定性合成记录（`synthetic`）。

## 题面各点的落点

- **三类记录 / 重试不重复消费**：`model.py` 解析；`audit.py` 区分 `retry` 与 `double-consume`。
- **tag 跨代可相同、独立性只依会话/控制组/同代来源**：`Slot` 排除 tag，`linked()` 只看向三要素。
- **多个可恢复检查点须同时说明请求绑定与实际可见响应**：`recover()` 单独解释每个检查点并做时间线一致性检查。
- **各版本不可重复使用集合 + 最短歧义证明**：`audit().non_reusable` / `shortest_ambiguity`。
- **独立校验不依赖可变检查点**：`audit()` 只接收 `Record`，从不读取 `Checkpoint`（有测试断言）。
- **小案例完整枚举双机中断与恢复**：`enumerate.py` + `scenarios.py`，对全部 N! 交错逐一重放，并用真值谓词证明审计器在该案例上既可靠又完备。
- **较大合成记录局部重放一条跨代取消并实测需重新证明的分区**：`replay.py`——定位唯一的跨代取消，构造最小证明窗口局部重放，并按代分区、对比移除该取消前后的摘要，产出需重新证明 vs 不受影响的分区。

## 运行测试

```powershell
python -m unittest discover -s tests -v
```
