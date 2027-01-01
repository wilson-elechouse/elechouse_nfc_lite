# ICODE DNA（SL2S6002）与 ISO 15693

[DnaBench](examples/DnaBench/DnaBench.ino) 默认用于 ESP32-S3 SuperMini 和 SL2823 EVT3 的 UART 模式。USB 串口为 115200，Serial1 为 9600 8N1。

| SL2823 | ESP32-S3 | 作用 |
| --- | --- | --- |
| 3V3、GND | 3V3、GND | 共地供电 |
| RX（H8.3） | GPIO10 TX | 主控发送，空闲高电平 |
| TX | GPIO13 RX | 主控接收 |
| NRSTPD / RST（H8.8） | GPIO5 | 开漏拉低复位，释放后由板上 R6 上拉 |
| IRQ（H8.7） | GPIO4 | 仅作输入，低电平有效 |

未接 RST 或 IRQ 时，将对应的 `RST_PIN` 或 `IRQ_PIN` 设为 `-1` 后重新编译。四线连接时两项均设为 `-1`，不具备硬件复位恢复功能。下方最小示例仅使用四线。

DnaBench 上电等待命令。发送小写 `p` 只检查串口，正常返回 `UART=1 version=82/82 page=00 speed=EB` 和 `DONE=1`。发送小写 `i` 只读检查卡片，接好 IRQ 时可观察到 `IRQ=1/0/1`（盘点前、盘点完成、关闭中断后）。GPIO48 绿灯表示最近一次卡片操作成功，失败熄灭。`p` 不改变指示灯。

## 最小只读示例

```cpp
#include <NfcLiteDna.h>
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
  NfcLite::TagV tag;
  if (nfc.iso15693_Inventory(tag) && tag.isIcodeDna()) {
    NfcLiteDna dna(nfc, tag);
    NfcLite::VSystemInfo info;
    uint8_t data[16];
    if (dna.identify(info) && dna.read(0, 4, data, sizeof(data))) {
      NfcLite::PrintHex(Serial, tag.uid, 8);
      Serial.println();
      NfcLite::PrintHexChar(Serial, data, sizeof(data));
      Serial.println();
    } else {
      Serial.print(nfc.errorName());
      Serial.print(" ISO error 0x");
      Serial.println(nfc.lastTagError(), HEX);
    }
  }
  nfc.inRelease();
  delay(500);
}
```

## 接口和边界

- [NfcLite.h](src/NfcLite.h) 提供单时隙 Inventory、AFI 过滤、系统信息、选中与静默、Reset to Ready、单块读写、写后比对、分批多块读取、逐块锁状态及 AFI/DSFID 写入。UID 以 E0 在前的顺序传入。读多块以实际块数为参数，底层自动编码 N-1，单批数据不超过 48 字节。命令使用普通 8 位块号，Option=0。Stay Quiet 的预期结果是静默，单凭无应答不能证明卡仍在场。
- [NfcLiteDna.h](src/NfcLiteDna.h) 先匹配 UID 类型位，再由 `identify` 核对系统信息和总容量。一次只放一张卡。对象复制标签 UID，普通操作使用 UID 寻址。读写块号 0–62，共 252 字节。块 63 由 `readCounter` 读取，普通写接口不允许修改。安全状态的永久锁定位与认证访问权限是两个独立概念。
- `formatNdef(writableBlocks)` 支持 Type 5 四字节 CC 和一个在块 1 开始的短 NDEF TLV。容量以 8 字节为单位向下取整，排除 CC 和计数器。传 62 时数据区 240 字节，最多容纳 238 字节的消息。支持原始消息、单条短 UTF-8 文本、URI、空消息。先置零长度再提交，无法防止断电造成的数据丢失。
- `inspect` 查看用户槽状态、权限和高区起点。`authenticateTag` 做 AES-128 标签认证，结束时关场。`beginMutual` 成功后只能用同一个对象的 `protectedRead`、`protectedWrite`。结束或出错时调用 `endSession`，再访问前重新盘点。认证使用 ESP32 核心提供的 mbedTLS，其他平台没有启用 AES。每次认证都需要新的 10 字节安全随机挑战。若收到单独的忙响应，当前实现报超时，不重发认证帧。
- `readSignature` 返回 32 字节签名。上位机用 ICODE 公钥与卡 UID 验签。自定义签名需要对应的公钥。验签只校验签名与 UID 的对应关系，不替代动态认证。
- 本库没有开放永久锁块、销毁、隐私模式和计数器递增操作。没有实现 16 时隙多卡枚举、扩展块号及要求额外 EOF 的写入方式。原有 S50 示例和 NFC-V 单块接口仍可用。

参考 [NXP 的 ICODE DNA 简版数据手册](https://www.nxp.com/docs/en/data-sheet/SL2S6002_SDS.pdf)，尤其是第 5–7 页的 UID、内存和出厂状态定义。

## 编译和测试

参照 [TESTING.md](TESTING.md) 的开发板和上传命令，把 `$sketch` 改为 `examples/DnaBench`。进入仓库根目录并关闭其他串口监视器。脚本默认不打印密钥或用户数据。

```powershell
python -m pip install pyserial ecdsa
$port = "COM8"
$private = Join-Path $HOME "dna-test-card"
python tools/dna_bench.py $port inspect $private
python tools/dna_bench.py $port signature $private
python tools/dna_bench.py $port backup $private
python tools/dna_bench.py $port verify $private
```

每张卡使用单独的私有目录。备份包含 UID、用户区可读数据、锁状态、系统信息、签名、计数器及槽位状态，文件有 SHA-256 校验。密钥另存。脚本先比较两次完整检查的结果，拒绝覆盖已有备份。

**仅使用可覆盖的测试卡。** 每次只运行一条命令，查看通过结果再继续。以下三项分别临时写入块 4、AFI/DSFID 和 Type 5 NDEF，正常完成后都恢复并独立复查。断电后先核对备份，可用 `restore` 恢复可公开读取的用户块和系统字节，不会撤销密钥或权限配置。

```powershell
python tools/dna_bench.py $port block4 $private --write
python tools/dna_bench.py $port system $private --write
python tools/dna_bench.py $port ndef $private --write
```

### 可选的 AES 发卡测试

**激活槽会永久锁定该槽。启用保护改变高区权限。** 只对空白测试卡执行，先做完整备份。使用独立的本地目录，限制访问并另存密钥。密钥通过 USB 和板内串口明文传输，测试过程只适合受控环境。不要使用生产密钥。若已配置密钥，不执行 stage 或 activate。将已知 16 字节原始密钥存为私有目录下的大写 UID 加 `-slot0.key`。其他用户槽用 `--slot 1` 或 `--slot 2`。

| 动作 | 效果 |
| --- | --- |
| stage | 生成并保存 16 字节随机测试密钥或使用该卡保存的密钥，逐段写入未激活的槽，再读回核对。权限为读写 |
| activate | 重新核对未启用状态、权限和完整密钥后永久启用该槽 |
| tag / mutual | 分别进行标签认证和双向认证，后者还比对块 62 |
| boundary / protect | 设置块 62 为高区起点，然后在验证双向认证后启用高区读写保护 |
| protected | 验证未认证读被拒绝，认证后临时写块 62 并恢复，重新认证复核，再关场检查未认证读 |
| restore62 | 用备份和已知密钥重新认证并恢复块 62，适用于写入中断后 |

```powershell
$uid = Read-Host "Enter test UID from inspect"
python tools/dna_bench.py $port stage $private --write --commit-uid $uid
# Back up the private key file before the irreversible step.
python tools/dna_bench.py $port activate $private --write --commit-uid $uid
python tools/dna_bench.py $port tag $private
python tools/dna_bench.py $port mutual $private
python tools/dna_bench.py $port boundary $private --write --commit-uid $uid
python tools/dna_bench.py $port protect $private --write --commit-uid $uid
python tools/dna_bench.py $port protected $private --write
python tools/dna_bench.py $port verify $private
```

### 离线回归

[电脑测试](tests/native/test.cpp) 使用寄存器模型覆盖多块读取、边界、计数器防误写、NDEF 和权限检查。另将 [DnaVectors](tests/DnaVectors/DnaVectors.ino) 编译上传到 ESP32，可在无读卡板时核对 mbedTLS 认证运算和错误输入处理。固定数据仅供回归，使用 `python tools/dna_vectors.py` 和 pycryptodome 复算。

## 0.2.0 验证记录

- 四线 UART 样机用只读探测固件完成了 Inventory、Get System Information、单块读取、分批多块读取和锁状态读取。响应为 64 × 4 字节，整卡两次读取一致。
- DnaBench 与 DnaVectors 均通过 ESP32 Arduino 3.3.8 编译。DnaVectors 在 ESP32-S3 上连续通过三次。寄存器模型通过读写及错误回归。运行 `python tests/test_dna_bench.py` 可检查主机命令和备份保护。
- 加接 RST 和 IRQ 后，DnaBench 在同一张 ICODE DNA 上通过只读检查、NXP ICODE 公钥验签、双读备份和重新核对。252 字节用户数据与首次读取一致。发卡、真实标签认证、保护区、NDEF 和系统字节写入仍待实卡验证。

## UART 启动异常与复测

在这块 EVT3 样机上，ESP32-S3 进入 ROM 下载模式再返回时，读卡板有时无法在 9600 波特率下应答。只执行 `esptool --chip esp32s3 --port COM8 --no-stub read-mac` 即可复现，不需要写 Flash，也不需要初始化射频或操作卡片。对照结果如下。

| 条件 | 结果 |
| --- | --- |
| 仅执行 `ESP.restart()` | 10 次均正常 |
| 下载模式返回，未自动复位模块，连续复测 6 次 | 6 次均失联，单独复位模块后全部恢复 |
| 暂停 GPIO10 输出 1.5 秒，关闭内部上拉 | 每轮记录 8,860–55,823 个下降沿，10 次中 6 次失联 |
| 同样暂停输出，启用内部上拉 | 每轮均为 0 个下降沿，10 次均正常 |
| 新版 DnaBench 在启动时复位模块，再重复下载模式测试 | 连续 6 次 `p` 均通过 |

实测支持 GPIO10 停止驱动期间模块 RX 悬空、产生干扰这一解释。尚未直接捕获下载期间模块收到的字节。EVT3 的 R14 默认不装，建议在 R14 焊接 4.7–10 kΩ 电阻，将模块 RX 上拉到 3.3 V。也可在 GPIO10 与 3.3 V 之间外接同值电阻。以上对照使用 ESP32 内部上拉，外接电阻效果尚待实板复测。程序内上拉在应用启动之后才生效。

DnaBench 启动时先把 RST 拉低至少 15 ms，等 UART 就绪再释放，等待 40 ms 后开始工作。每条命令前连续两次核对版本 0x82，再核对页号 0 和速率寄存器 0xEB。异常时只复位模块一次并重查，仍失败就停止，不自动重发写卡命令。IRQ 用于观察盘点状态，串口恢复无需 IRQ。
