# tools/strings —— 字符串批量解密工具

配合 [docs/15_字符串解密全集.md](../../docs/15_字符串解密全集.md) 使用。全部脚本假设**当前目录为仓库根**。

## 前置

```bash
python tools/unpack.py samples/Nian_3.0-16.sh   # 生成 payload.bin
mkdir -p extract
python tools/funcs.py                            # 生成 extract/funcs.tsv（FDE 函数表）
```

## 流程

```bash
# 1. 内联解密：两遍字节级模拟（覆盖 161 个对象）
python tools/strings/strings_sim.py              # -> extract/strings_sim.tsv
python tools/strings/export_all.py               # -> extract/all_objs.txt（532 对象密文总表）
python tools/strings/dump_dec.py                 # -> extract/dump_dec2.txt

# 2. 通用解密器路径（覆盖 42 个对象）
python tools/strings/scan_dec2.py                # 列出 43 个解密器及长度
python tools/strings/solve4.py                   # -> extract/solve4.txt

# 3. 合并
python tools/strings/merge.py                    # -> extract/final_strings.txt（202 条）
```

## 辅助

| 脚本 | 用途 |
| --- | --- |
| `objtrace.py <addr>` | 打印对象所有 ADRP+ADD 引用点及其后 46 条指令 |
| `range_dis.py <start> <end>` | 反汇编指定区间 |
| `which2.py <addr>` | 反查地址所属函数（读 `extract/funcs.tsv`） |

## 两个 capstone 陷阱

1. AArch64 `MOVK Wd, #imm, LSL #16` 只有 2 个 operand，移位在 `ops[1].shift.value`，不在 `ops[2].imm`；取错会让 32/64 位常量只剩低 16 位。
2. Q 寄存器编号 123+n、V 寄存器 310+n、D 寄存器 46+n，必须用 `ins.reg_name()` 归一化后再运算。
