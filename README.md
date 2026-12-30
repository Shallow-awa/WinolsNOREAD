# WinolsNOREAD

一个带桌面可视化界面和命令行的纯文件级 WinOLS 数据标签检查与恢复工具。它可以识别 ECU 数据中的
`NOREAD`、`EVC.EVC.`、`BDM2GO`、`Tag:`、旧式兼容标记，以及 WinOLS 5.9.8
`Edit > Sign Hexdump` 写入 map 数据通道的现代隐藏签名。它不是 Hook、注入器或进程补丁工具，
不附加任何程序，也不修改 WinOLS 本体。

> **作者个人观点**
>
> 数据应该公开，不应该被加密。加密无法阻挡真正想理解数据的用户，反而会制造
> 信息壁垒、增加重复摸索的成本，拖慢整个行业和时代的进步。研究工具应该让数据
> 可观察、可比较、可验证，而不是把理解数据变成少数人的特权。

## 主要功能

- 分析 BIN、Intel HEX 和 Motorola S-record 数据。
- 识别常见明文保护标记，并区分明文扫描与强结构校验的边界。
- 识别旧式保护标记，避免只清理一种标签后仍被其他标记命中。
- 按 WinOLS 原生算法解码五种现代 map 隐藏签名，报告编码、客户记录号、Hidden、文本及有效记录长度。
- 明文标签写为空白 `FF`；现代签名只翻转 magic 对应的一个载体字节，避免破坏整条 map。
- 给定 WinOLS original 版本和 `START:CELLS` 元数据时，按自动识别或显式指定的编码精确恢复被签名覆写过的 bit/nibble/byte 平面。
- 清理或恢复后再次扫描输出，确认有效签名计数和修改范围。
- 保持输入文件只读，仅写入明确指定的新输出文件。
- 输入格式与输出地址保持不变；文本容器会按统一规则重新组织记录行。
- 桌面界面支持拖入文件、自动分析、签名明细、一键失效化和结果复检。

## 桌面界面

直接启动图形界面：

```powershell
cargo run --bin winols-noread-gui
```

也可以把数据文件直接作为启动参数：

```powershell
cargo run --bin winols-noread-gui -- data.hex
```

界面操作：

1. 把 BIN、HEX 或 S19 文件拖入窗口，或者点击“打开数据”。
2. 等待自动分析，查看 NOREAD、BDM2GO、Tag 和现代 map 签名明细。
3. 点击“失效化全部签名并另存”，选择输出路径。
4. 工具在后台处理、原子写回、重新解析并确认剩余有效签名数。
5. 点击“打开输出文件夹”定位生成的文件。

界面默认同时失效化现代 map 签名，不会覆盖输入文件，也不会未经允许覆盖已有输出。界面显示的
“记录载体长度”是有效记录所需长度，不是 WinOLS 随机化过的整条 map 通道宽度。

## 使用方法

从源码运行：

```powershell
cargo run -- inspect data.bin
cargo run -- clean data.hex --output data-clean.hex
cargo run -- clean data.bin --output data-clean.bin
cargo run -- restore signed.bin --original original.bin --output restored.bin --carrier 0x006852:545
```

安装后：

```powershell
cargo install --path .
winols-noread inspect data.s19
winols-noread clean data.hex --output data-clean.hex
winols-noread restore signed.bin --original original.bin --output restored.bin --carrier 0x006852:545
```

查看全部选项：

```powershell
winols-noread --help
```

清理命令默认不会覆盖已有输出，也不会原地覆盖输入。只有明确指定 `--force` 时
才替换已有输出文件。若只想查看现代 map 签名、暂时保留这些记录，可使用
`--keep-hidden`。

`restore` 用于手上有 WinOLS original/undo 版本或签名前原图的情况。
`--carrier START:CELLS[:TYPE]` 来自 map 元数据，可重复多次。省略 `TYPE` 时从
有效签名自动读取编码；签名已被扰动时显式给 `START:CELLS:TYPE`，不必依赖有效记录。
工具只恢复 WinOLS 实际覆盖的平面，同一格其他 bit/byte 和通道外调校保持当前值。

## 支持的容器

| 容器 | 扩展名示例 | 处理方式 |
|---|---|---|
| 原始二进制 | `.bin`, `.raw`, `.eol` | 按原始字节顺序处理 |
| Intel HEX | `.hex`, `.ihex`, `.ihx` | 校验记录长度、地址和校验和 |
| Motorola S-record | `.s19`, `.s28`, `.s37`, `.srec`, `.mot` | 校验记录长度、地址和校验和 |

格式可以自动识别，也可以使用 `--format bin|hex|s19` 明确指定。

## 工作原理

工具先把容器还原为带逻辑地址的数据区间，再按三个层次检查：

1. **明文标签层**：检查常见标签标记和旧式兼容标记。
2. **现代 map 签名层**：按 WinOLS 5.9.8 的五种载体编码还原记录，验证
   `F5 C3 24`、长度、客户记录号、Hidden 和 checksum，再提取载荷。
3. **处理验证层**：明文槽写 `FF`；现代签名默认只翻转 magic 的一个载体字节并
   重新扫描，确认有效签名计数为零。有 original 与 `START:CELLS` 时，`restore`
   只恢复 WinOLS 覆写过的通道平面并报告修改字节数。

WinOLS 安装现代签名时会把伪随机流铺满选定 map 的一条通道。有效记录只在开头，
其后的随机覆盖不保存原值。因此“签名失效”与“原始标定恢复”必须分开计算。

完整的数据布局、编码规则、判断链、安全设计、模块划分和实现说明见
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 设计与安全边界

- **纯文件操作**：不附加进程、不读写其他程序内存、不使用系统 Hook。
- **分层定位**：现代签名必须通过 WinOLS 原生结构链；明文标签历史扫描仍按固定标记定位。
- **独立输出**：输入文件不会被原地修改。
- **输出保护**：已有输出必须显式允许覆盖；写入先落到同目录临时文件。
- **结果复检**：清理完成后必须重新扫描，确认没有残留的**可验证**签名；这不等于整条 map 原值已恢复。
- **可审计性**：分析命令展示记录类型、逻辑数据地址、长度、账号字段和解码载荷。

对于已经覆盖过非空数据的明文槽位，签名本身没有保存此前的原始字节。工具会写入
无标签空槽 `FF`，不会虚构“精确恢复旧字节”。现代签名更严格：没有 original 时
只能让记录失效；精确恢复使用 `restore --original --carrier START:CELLS`。

## 开发与测试

核心库和 CLI 只使用 Rust 标准库。桌面界面使用 `eframe/egui` 渲染，并使用
`rfd` 调用系统文件对话框。界面与命令行共用同一套解析、检测、失效化和复检逻辑；
精确通道恢复通过同一核心库的 `restore` 入口提供。

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
cargo build --release --bin winols-noread-gui
```

真实样本回归可以通过环境变量启用：

```powershell
$env:WINOLS_NOREAD_SAMPLE_HEX = "path\to\sample.hex"
cargo test optional_real_hex_regression
```

## 范围说明

本项目处理的是 ECU 数据文件中的 WinOLS 保护签名。WinOLS 自身的项目文件密码、
在线账号授权和其他软件级加密机制不属于此工具的范围。工具不会把“移除数据标签”
描述成“破解任意加密文件”，也不会把签名 BIN 中已被随机流替换掉的原始位宣称为
可从签名 BIN 单独恢复。WinOLS 5.9.8 的逐 RVA 证据见
[docs/WinOLS-5.9.8-sign-hashemp-rc.md](docs/WinOLS-5.9.8-sign-hashemp-rc.md)。

## License

MIT
