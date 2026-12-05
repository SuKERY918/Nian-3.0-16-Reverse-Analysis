# 原始样本

| 项 | 值 |
| --- | --- |
| 文件 | `Nian_3.0-16.sh`（本目录下，原样上传，未做任何修改） |
| 大小 | 27,345,955 字节 |
| SHA256 | `6856FBADF62517EB76F57C26A656AAAC14CBEDE70A91A09F07C1D8ADAE4DD746` |
| MD5 | `561984AEDEB6CC486B98FA2CEBF075B8` |

## 校验

```bash
sha256sum samples/Nian_3.0-16.sh
# 6856fbadf62517eb76f57c26a656aaac14cbede70a91a09f07c1d8adae4dd746
```

## 使用说明

- 这是一个可在 Android 设备上运行的游戏外挂（恶意载荷）。仅在 **隔离环境** 中分析：无账号的测试机、断网或代理到抓包环境、不登录任何游戏账号。
- `head -2 samples/Nian_3.0-16.sh` 可只看 loader；第 511 字节起是 gzip 数据流，解包方式见 `docs/01_投递与自解压.md` 与 `tools/unpack.sh`。
- 样本的著作权及相关权利归原作者；本仓库仅因安全研究、取证与防御目的归档。下载者自行承担因使用样本产生的一切后果。
