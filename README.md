设备指纹按字符串完全相等比较，浏览器升级一个小版本就被判成新设备，风控天天误报：请实现一个由稳定信号组成、带权重、允许有限漂移、可审计且不以指纹单独承担认证的设备指纹判定模块。

契约

指纹必须由稳定信号组成并带权重。比较必须容忍策略允许的漂移。漂移超过策略上限时必须判定为新设备并给出告警。指纹不得单独作为认证因子。每次指纹变更必须写入变更历史。批量判定时各请求必须独立。

信号形状

信号是普通字典，键为信号名，值为记录。记录含 value、weight 与 stable 三个字段。value 是信号值，weight 是该信号在相似度中的权重，stable 表示该信号是否属于稳定集合。信号名与文本值按大小写不敏感处理，首尾空白忽略。

策略形状

策略是普通字典，含 weights、stable、same_threshold、suspect_threshold、drift_limit 与 require_auth。weights 把信号名映射到权重，stable 是稳定信号名列表。same_threshold 是同设备判定下限。suspect_threshold 是疑似判定下限。drift_limit 是允许的稳定信号漂移上限。require_auth 表示判定同设备时是否必须已有独立认证。

记录形状

判定输入是记录字典，含 signals 与 auth。signals 是信号字典。auth 表示调用方已经完成的独立认证，只允许来自认证流程，不允许用指纹本身填充。

批量形状

批量请求是普通字典列表，每项含 request_id、known 与 presented。返回字典把 request_id 映射到判定结果。判定结果是 same_device、suspect 与 new_device 之一。

不变量

稳定信号不变时不会判为新设备。漂移超限必然触发告警。

测试

公开测试覆盖解析、稳定集合、相似度、漂移判定与批量独立性。完整契约另由独立测试验证。

## 判定模块说明（engine/devfp/fp.py）

### 判定流程

1. **归一化**：信号名与文本值去首尾空白并转小写，因此大小写/空白差异不再制造"新设备"。
2. **加权相似度 `compare`**：以策略 `weights` 为准（信号记录自带权重仅作回退），命中信号的权重和 / 全部信号的权重和；任一侧缺失的信号只计入分母。
3. **稳定信号漂移 `_stable_drift`**：单独对 `stable` 集合计算加权漂移比例。漂移严格超过 `drift_limit` 时（带 1e-9 浮点容差，恰等上限视为允许），无论总分多高都判 `new_device` 并产生 `stable_drift_exceeded` 告警——漂移超限必然告警。
4. **分档**：相似度 ≥ `same_threshold` 为 `same_device`；≥ `suspect_threshold` 为 `suspect`；否则 `new_device`。不变量：稳定信号无漂移时绝不会判 `new_device`（最低降为 `suspect`，交由增强认证处理，而不是风控误报）。
5. **独立认证约束 `require_auth`**：`same_device` 若要求认证而呈现记录没有顶层 `auth`，降级为 `suspect` 并产生 `authentication_required` 告警。认证只读取记录顶层字段，指纹自身无法填充。
6. **变更历史 `record_change` / `changes`**：仅当指纹实际变化时，向存储的 `history` 列表追加带时间戳、判定结果与告警的快照（深拷贝归一化值，调用方后续改数据不影响历史）。
7. **批量 `fp_batch`**：每个请求独立调用 `evaluate`，请求间不共享任何状态；传入 `store` 时自动写变更历史。

### 公开 API

| 函数 | 用途 |
| --- | --- |
| `parse_signals` | 归一化信号名/值/权重，非法或负权重归零 |
| `stable_signals` | 返回 `stable=True` 的稳定子集 |
| `compare(a, b, policy)` | 加权相似度，0.0–1.0 |
| `check_drift(score, policy)` | 相似度是否在漂移预算内（0 分永远拒绝） |
| `evaluate(known, presented, policy)` | 完整判定：verdict + 分数/漂移/逐信号明细/告警/理由，可直接落审计 |
| `decide(...)` | 仅返回 `same_device` / `suspect` / `new_device` |
| `fingerprint_changed` | 两份指纹是否存在实际差异 |
| `record_change(store, subject, fp, now, ...)` | 追加并返回一条变更历史 |
| `changes(store)` | 读取变更历史 |
| `fp_batch(requests, policy, *, store=None, now=None)` | 批量独立判定，可选写历史 |
| `validate_policy` | 策略校验（权重、稳定集合、阈值区间与次序、require_auth 类型） |

### 典型语义

- 浏览器小版本升级只影响易变信号 → 稳定漂移为 0 → 最多 `suspect`（触发增强认证），不再误报新设备。
- canvas/OS 等稳定信号被篡改且漂移超 `drift_limit` → 强制 `new_device` + 告警。
- 指纹完全一致但无独立认证 → 不得 `same_device`，指纹不单独承担认证。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

