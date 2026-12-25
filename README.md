# gatecheck


[![ci](https://github.com/xuange-hu/gatecheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/gatecheck/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/gatecheck/releases/tag/v1)

**CI 里那个安全扫描步骤真的会拦住构建吗？gatecheck 找出永远不可能 fail 的门禁：continue-on-error、`|| true`、断言被 always() 吞掉。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd gatecheck
python -m pip install "gatecheck @ git+https://github.com/xuange-hu/gatecheck@v1"
python -m gatecheck --workflow config/ci.yml
python -m gatecheck --workflow config/ci.yml --format json
python -m gatecheck --workflow config/ci.yml --fail-on critical
```

第一条命令输出：

```text
gatecheck report
  scanned   : 13
  findings  : 3
  [critical] GC001 ci.yml:8 continue-on-error on security step
             evidence: continue-on-error: true
  [high    ] GC002 ci.yml:11 swallowed exit with true
             evidence: run: skillvet scan . || true
  [high    ] GC003 ci.yml:13 gate disabled by input
             evidence: run: civet scan . --fail-on none
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| GC001 | critical | step named scan/audit/lint is marked continue-on-error |
| GC002 | high | command pipes result into `|| true`, hiding failure |
| GC003 | high | fail-on set to none disables the threshold |
| GC004 | medium | workflow has no scan/audit step |

## 设计要点

- A step is security-related when its name or command mentions scan/audit/lint/secret.
- continue-on-error is fatal on a security step; `|| true` is graded separately as a silent swallow.
- An entirely missing security step is a finding, so an empty workflow never passes silently.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：zanadir 专门找「can never fail the build」的检查；skylos 也主打合并前门禁。规则多不等于门禁有效——gatecheck 查的是门禁是否真的会拦。

## 许可

MIT — xuange-hu
