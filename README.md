# BGI Save Converter (`ラブピカルポッピー！` 跨汉化补丁存档转换工具)

纯 Python 标准库实现的 **BGI / Ethornell 引擎存档转换工具**，用于将《ラブピカルポッピー！》（Lovepical Poppy!）从 `_Crack.exe`（Claude-3 汉化补丁：松散脚本 + CP932 + `uif_config.json` 字符替换）的存档与全局已读记录完整迁移到 `yi-lightning.exe`（Enigma Virtual Box 封包 + UTF-8 脚本）版本下。

零第三方依赖，仅需 Python 3.8+。

## 为什么不同汉化补丁的 BGI 存档无法直接互通？

虽然两版共用同一个 `UserData/*.sud` 和 `BGI.gdb`，但 BGI 引擎在存档中同时强校验了 5 层内部状态：

1. **8 字节脚本校验哈希（`bgi_hash8`）**：`.sud` 文件头以及内部每个 VM 快照帧都会保存已加载脚本的 64 位校验值（乘数 `0xE9` + 4 字节累加/异或校验）。只要翻译后的脚本字节不同，引擎就会直接拒读。
2. **连续虚拟地址偏移**：BGI 将加载的脚本按 16 字节对齐拼入同一虚拟地址空间。例如 `yi-lightning` 的 `root_common` 比 `_Crack` 版大 `0x40` 字节，导致 5 号槽位脚本（如 `005_com03`）基址从 `0x25B70` 后移至 `0x25BB0`，所有 PC 指针与调用栈返回地址都会整体错位。
3. **字符串表指针重定位**：VM 寄存器与栈上保存的源码路径、语音 ID、表情名与台词指针均指向脚本末尾的字符串表；两版译文长度不同，需遍历字节码中的 `push_str`（`op == 3`）指令建立精确的一一映射表进行重定位。
4. **文本编码差异**：存档预览文本、章节标题、回顾（Backlog）缓存及角色名表在 `_Crack` 中为 `CP932 + UIF 替换表`，在 `yi-lightning` 中为标准 `UTF-8`。
5. **多层压缩与全局已读位图**：每个 `.sud` 包含最多 3 个 `SDC FORMAT 1.00`（Borland LCG 流加密 + LZSS）包裹的 `DCFS FORMAT 1.00`（LEB128 变长整数差分帧流，最多 200 帧快照）；`BGI.gdb` 内还记录了每个脚本对应的已读位图长度。

## 项目结构

| 文件 | 说明 |
| --- | --- |
| `bgi_formats.py` | 底层二进制编解码库：`bgi_hash8`、`SDC FORMAT 1.00` 加解密/LZSS 压缩解压、`DCFS FORMAT 1.00` 差分帧编解码、`EVBArchive` + `aPLib` 虚拟文件提取 |
| `convert_saves.py` | 主转换脚本：自动备份原存档，批量迁移 `UserData/*.sud` 并同步更新 `BGI.gdb` |
| `verify_saves.py` | 完整性校验脚本：逐文件校验 SDC 校验和、DCFS 解码、脚本哈希、槽位基址与 UTF-8 编码 |
| `inspect_save.py` | 调试分析工具：查看 `.sud` 存档头/帧信息或列出 EVB 封包内虚拟文件 |

## 使用方法

### 1. 试运行（Dry-Run，不修改任何文件）

```bash
python convert_saves.py --game-dir "D:\Games\ラブピカルポッピー！" --dry-run
```

### 2. 正式转换（自动备份原存档到 `存档备份_转换前_<时间戳>`）

```bash
python convert_saves.py --game-dir "D:\Games\ラブピカルポッピー！"
```

如目标可执行文件名不是 `*yi-lightning*.exe`，可通过 `--target-exe` 手动指定：

```bash
python convert_saves.py \
  --game-dir "D:\Games\ラブピカルポッピー！" \
  --target-exe "D:\Games\ラブピカルポッピー！\ラブピカルポッピー！yi-lightning.exe"
```

### 3. 完整性校验

```bash
python verify_saves.py --game-dir "D:\Games\ラブピカルポッピー！"
```

### 4. 查看存档或 EVB 封包详情

```bash
python inspect_save.py sud "D:\Games\ラブピカルポッピー！\UserData\LovepicalPoppy007.sud"
python inspect_save.py evb "D:\Games\ラブピカルポッピー！\ラブピカルポッピー！yi-lightning.exe"
```

## 技术格式备忘

- **SDC FORMAT 1.00**：32 字节头（`16B magic + u32 key + u32 comp_size + u32 uncomp_size + u16 sum16 + u16 xor16`），加密采用 16 位拆分的 Borland LCG（`0x015A4E35`），压缩采用经典字节级 LZSS（回溯距离 `2..2049`，长度 `2..17`）。
- **DCFS FORMAT 1.00**：24 字节头（`16B magic + u32 frame_size + u32 frame_count`），首帧原样存储，后续帧以 LEB128 变长整数交替编码“与上一帧相同字节数 / 差异字面量字节”。
- **BGI 脚本结构**：前部字节码在两版汉化间指令偏移 100% 一致，差异仅存在于 `op=3` 的字符串偏移操作数与文件末尾的字符串表。

## 免责声明

本项目仅包含通用的存档格式解析与转换脚本，不包含任何游戏本体、脚本、资源或补丁文件。请在转换前妥善保留自动生成的存档备份。

## License

MIT
