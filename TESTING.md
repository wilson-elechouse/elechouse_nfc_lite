# 测试与复现

## 在电脑上测试

从仓库顶层执行。测试通过自带的寄存器、总线和测试卡模型运行，不需要读卡器。保留 assert，不要定义 NDEBUG。

```sh
c++ -std=c++17 -Wall -Wextra -Itests/native -Isrc src/*.cpp tests/native/test.cpp -o test
./test
```

Windows 的 Visual Studio x64 开发人员 PowerShell 也可以直接运行。

```powershell
cl.exe /std:c++17 /utf-8 /EHsc /nologo /W4 /Itests/native /Isrc src/*.cpp tests/native/test.cpp /Fe:test.exe
.\test.exe
```

## ESP32-S3 SuperMini 实板

使用 [README 接线](README.md)，读卡器和测试卡之间保持稳定。以下 PowerShell 命令从仓库顶层执行。需要 Arduino CLI、ESP32 Arduino Core、Python 3 和 pyserial。按本机情况修改 CLI 路径、串口和备份目录。上传会覆盖主控中的程序。

```powershell
$cli = 'D:\GreenSoftware\Arduino_cli\arduino-cli.exe'
$board = 'esp32:esp32:esp32s3:USBMode=hwcdc,CDCOnBoot=cdc,FlashMode=dio,FlashSize=4M,PSRAM=enabled'
$port = 'COM8'
$sketch = 'examples/S50Bench'
& $cli compile --library $PWD.Path --fqbn $board --warnings all $sketch
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
& $cli upload --port $port --fqbn $board $sketch
python -m pip install pyserial
python tools/s50_bench.py $port inspect
python tools/s50_bench.py $port power
```

关掉串口监视器后再执行 Python 脚本。`inspect` 使用出厂测试密钥做只读检查。`power` 需要有卡，以便在两次唤醒之后重新寻卡。这里的 LPCD 由主控定时退出，仅验证校准、配置和退出流程。实际检卡中断另用 `LPCDIRQ` 示例测试。

### 可恢复的写卡回归

**下列命令只适用于可覆盖的 S50 测试卡。** 先读 [NDEF 操作说明](README.md#s50-ndef-范围)。暂停其他写卡程序。只放一张卡。每条命令成功后再执行下一条。备份文件放在仓库之外，每张卡用不同的文件名。

```powershell
$save = Join-Path $HOME 'test-card.snapshot'
python tools/s50_bench.py $port backup $save
python tools/s50_bench.py $port block4 $save --write
python tools/s50_bench.py $port ndef $save --write
python tools/s50_bench.py $port verify $save
```

- `backup` 连续两次读取并比对，创建文件后回读核对。文件共 120 字节，依次是 UID 长度、右侧补零的 7 字节 UID、块 1–7 的 112 字节。原文件不会被覆盖。
- `block4` 写入 16 字节随机数、回读、写回原数据。`ndef` 在核对已保存的快照后，执行格式化、空记录检查、中文文本及 URI 回读，并尝试恢复原配置。两项写测试完成后，主机都会另读一次快照。
- `verify` 独立比较 UID 和 7 个块。Key A 在卡片读取时会被屏蔽，校验方式为使用原 Key A 实际认证。
- 若写入期间断电或移卡，保留原文件，放回同一张卡并先检查串口日志。只有在确认该快照属于此卡并允许覆盖块 1–7 时，才执行 `python tools/s50_bench.py $port restore $save --write`。恢复程序不处理未知密钥或其他访问配置。恢复失败后请停止写入。

### 持续读写

将上面的 `$sketch` 改为 `examples/VerifyLoop` 后重新编译上传。115200 串口发送小写 `w`，观察每轮 `compare=1 restored=1`，发送 `s` 停止并检查 `read only`。上电时默认只读。需要重新比对备份时再烧录 S50Bench 并执行 verify。

## S50 版本验证范围（0.1.0）

| 环境 | 已检查 |
| --- | --- |
| ESP32 Arduino Core 3.3.8，4 MB Flash，2 MB PSRAM | ReadUID、S50Bench、VerifyLoop、LPCDIRQ 四个示例均通过编译 |
| 四线 UART，SL2823 版本 0x82，单张 S50 | FIFO、复位、场开关、增益、4 字节 UID、ATQA 04 00、SAK 08、分步选卡、HLTA 后 REQA、单卡枚举、A 优先轮询、原始读帧、Key A、扇区读取 |
| 同一张 S50 | 连续 8 轮不同随机数的写入比对与恢复、停止后只读。MAD1、Key B、空记录、中文文本、URI、两扇区恢复、原始备份比对 |
| 四线低功耗流程 | 中断寄存器、软件掉电后唤醒寻卡、LPCD 校准与定时退出后寻卡 |
| Windows MSVC，寄存器模型 | UART 回显及超时、SPI 指令字与 CS、I²C 地址及错误、7/10 字节级联、双卡碰撞、错误注入、4K 扇区边界、NFC-V 及 A/V 切换、IRQ 标志、校准失败、NDEF 容量和权限边界、5 个写入点各模拟拒写与应答丢失 |

当前版本的 ICODE DNA 测试另见 [ICODE_DNA.md](ICODE_DNA.md)。

0.1.0 未做 SPI、I²C 实板测试，未接 IRQ 线，未测静态电流或移卡唤醒率。多卡、长 UID、NFC-V 在此版本中仅做软件测试。NDEF 使用本库和数据布局测试，未做手机或第三方读卡器互操作测试。
