# ELECHOUSE NFC Lite

Arduino 读卡器库，适用于搭载 SL2823 的 ELECHOUSE NFC Lite 模块。支持 ESP32-S3 SuperMini、MIFARE Classic 1K（S50）及 [ISO 15693 / ICODE DNA](ICODE_DNA.md)。部分接口沿用 ELECHOUSE PN532 的命名，底层直接访问 SL2823 寄存器。

## 接线及安装

断电接线。UART 模式下 J1、J2 均断开。下表中的引脚方向从各自器件看。

| NFC Lite | ESP32-S3 SuperMini |
| --- | --- |
| VCC | 3V3 |
| GND | GND |
| TX | GPIO13，RX1 |
| RX | GPIO10，TX1 |

USB 串口监视器使用 115200，读卡模块使用 UART 9600 8N1。板载 RGB 使用 GPIO48。其他开发板请调整串口、引脚和指示灯代码。

将本目录放入 Arduino 的 `libraries` 目录，或用 Arduino CLI 的 `--library` 参数指定本目录。先运行 [ReadUID](examples/ReadUID/ReadUID.ino)，模块上只放一张卡。

```cpp
#include <NfcLite.h>
NfcLiteUART uart(Serial1);
NfcLite nfc(uart);

void setup() {
  Serial.begin(115200);
  Serial1.begin(9600, SERIAL_8N1, 13, 10);
  if (!nfc.begin()) {
    Serial.println(nfc.errorName());
    while (true) delay(1000);
  }
}

void loop() {
  NfcLite::Card card;
  if (nfc.poll(card)) {
    NfcLite::PrintHex(Serial, card.uid, card.length);
    Serial.println();
  }
  nfc.inRelease();
  delay(300);
}
```

SPI 只闭合 J2，先调用 `SPI.begin(...)` 和 `NfcLiteSPI::begin()`。I²C 只闭合 J1，先调用 `Wire.begin(...)`，确认总线有上拉，默认 7 位地址为 `0x28`。切换焊桥时先断电。三个接口共享同一个 `NfcLite` API。

## 示例

| 示例 | 用途 |
| --- | --- |
| [ReadUID](examples/ReadUID/ReadUID.ino) | 上电自检，依次尝试 Type A 和 ISO 15693，输出识别信息，全程只读 |
| [VerifyLoop](examples/VerifyLoop/VerifyLoop.ino) | 默认只读。串口发送小写 `w` 开始，`s` 停止。锁定本轮 UID，循环读取原块 4、写随机数、比对并恢复，成功亮绿灯。识别失败、换卡或比对失败后停止写入并熄灯 |
| [DnaBench](examples/DnaBench/DnaBench.ino) | 运行 [ICODE DNA 测试](ICODE_DNA.md)，包括备份、签名、Type 5 NDEF、计数器、EAS 与可选 AES 发卡。默认 GPIO5 接 RST、GPIO4 接 IRQ，上电等待命令 |
| [S50Bench](examples/S50Bench/S50Bench.ino) | 配合 [Python 脚本](tools/s50_bench.py) 做自检、备份、块 4、标准 NDEF、恢复、低功耗回归。默认等待命令 |
| [LPCDIRQ](examples/LPCDIRQ/LPCDIRQ.ino) | 需要额外的 IRQ 线。空场校准，等待中断或超时，退出 LPCD 后重新寻卡 |

**仅在可覆盖的测试卡上运行写入操作。** 循环写入会消耗 EEPROM 寿命。测试时保持卡片位置及供电稳定。循环示例将原始块保存在 RAM，断电或移卡可能丢失该轮原始内容。测试后及时停止。

## 接口速查

完整声明见 [NfcLite.h](src/NfcLite.h) 和 [NfcLiteNdef.h](src/NfcLiteNdef.h)。所有传输对象、串口及读卡器实例在调用期间均应保持有效。单个实例不支持并发调用。

| 功能 | 说明 |
| --- | --- |
| 初始化及诊断 | `begin()` 执行复位、版本读取及 FIFO 自检。单独调用 `selfTest()` 需先关场。`getChipVersion()` 返回芯片版本。用 `lastError()`、`errorName()` 和 `lastRfError()` 读取最近状态 |
| 寄存器与射频 | `readRegister`、`writeRegister` 自动切换扩展页并返回页 0。保留页选择地址。直接改寄存器可能影响内部状态，结束后执行 `reset()`。`setReceiveGain(0..7)` 设置 A 模式增益，`setRFField` 开关射频场 |
| 单卡 | `poll(Card&)` 返回 UID、长度、ATQA、SAK。`poll(Target&)` 优先 A，只在无响应时尝试 V。`readPassiveTargetID(0, uid, &length, timeoutMs)` 需要 10 字节缓冲。超时在完整尝试之间判断，0 表示只试一次。`setPassiveActivationRetries` 限制追加次数，255 由超时决定 |
| 分步寻卡 | `startPassiveTargetIDDetection()` 后反复调用 `pollStep()`，直至 Found、Empty 或 Failed。Found 时用 `card()` 取结果。每步最多一次寄存器传输，单次 UART 访问仍有等待时间。用 `inRelease()` 取消操作并关场 |
| 多卡 | `listCards(cards,capacity)` 按碰撞位选择分支，通过 HLTA 和 REQA 枚举。返回数量，部分成功时也要检查错误。已枚举的卡处于 HALT 状态，使用前重新选卡并比对 UID。相同 UID 无法靠 UID 区分 |
| Classic 1K | `authenticate(block, Key::A 或 Key::B, key)` 或 `mifareclassic_AuthenticateBlock(uid,length,block,keyNumber,key)`。0 选 A，1 选 B。只使用卡片所有者已知的 6 字节密钥。切换扇区建议重新寻卡并核对 UID |
| 数据块 | `mifareclassic_ReadDataBlock` / `mifareclassic_WriteDataBlock` 使用绝对块号 0–63 和 16 字节缓冲。`readSector` 读取已认证扇区的三个数据块共 48 字节。`writeVerified` 校验两次 ACK 并读回比较。普通写接口拒绝整个扇区 0 及所有尾块。首块和尾块判断函数包含 4K 的几何规则，读写仅支持 S50 |
| 原始帧 | `transceive` 在开场后交换一个字节对齐的 A 帧，最多 64 字节，可关闭硬件 CRC。调用后需重新认证。原始帧不提供块写保护。没有实现 ISO-DEP 分帧、PN532 主机命令、SAM 或卡模拟 |
| NFC-V | 单时隙 Inventory、AFI 过滤、系统信息、单块读写与校验、多块分批读、锁状态、AFI/DSFID、Select/Stay Quiet/Reset to Ready。UID 以 E0 在前的顺序存放。8 位块号，1–32 字节，Option=0 |
| ICODE DNA | [NfcLiteDna.h](src/NfcLiteDna.h) 提供掩码盘点、用户区读写、计数器、EAS、签名与客户 ID、Type 5 NDEF 和 ESP32 的 AES 标签认证及双向认证。密钥激活和永久锁定不可逆，请先阅读[操作说明](ICODE_DNA.md) |
| 低功耗 | `powerDown` / `wakeup`，`setIRQ` / `irqStatus`，`startLPCD(period,sensitivity)` / `stopLPCD(adc,irq)`。period 是寄存器值。以当前天线环境的四次 ADC 读数平均值为基线，实际部署前在空场调整参数。中断回调中只置标志 |

## S50 NDEF 范围

采用 [NXP AN1305](https://www.nxp.com/docs/en/application-note/AN1305.pdf) 的 Classic 读写布局与 [AN10787](https://www.nxp.com/docs/en/application-note/AN10787.pdf) 的 MAD1 目录。本实现使用扇区 1 作为唯一的 NFC 扇区，AID 为 E103，其他目录项为零。48 字节可放一个短记录 TLV。支持空记录、UTF-8 文本和 URI。语言码为两字节时，文本最多 39 **字节**。URI 前缀代码和后缀分开保存，后缀最多 41 字节。暂不解析其他目录布局、多记录或跨扇区消息。

1. `NfcLiteNdef::backup` 只接受空目录、两个扇区均为出厂测试密钥且访问位与 GPB 为 `FF 07 80 69` 的卡。Key A 通过实际认证确认，Key B 依据当前访问位从尾块核对。备份含密钥和卡内数据，应私下保存。
2. `format` 核对 UID 和整份备份后才写入。它会更改块 1–7 内的目录、数据、密钥及访问位，保留厂商块 0。尾块 3 使用 `78 77 88 C1`，尾块 7 使用 `7F 07 88 40`。测试配置保留默认 Key B，**仅供实验**。
3. `writeText`、`writeURI` 与 `read` 均需传入目标卡信息。写入时先置空消息，写完后续块才提交最终长度。返回的 URI 前缀 4 表示 `https://`。
4. `restore` 使用原备份，识别原始配置和本库写入的配置，逐扇区恢复并校验。操作无法保证断电原子性，尾块在写入时损坏可能无法恢复。

[查看复现步骤和实测范围](TESTING.md)
