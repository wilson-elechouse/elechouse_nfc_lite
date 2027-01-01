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
- `writeBlocks` 按块读取永久锁状态和高低区权限，再逐块写入和回读，返回已核验的块数。整个批次不保证原子性。如中途失败，当前块需单独复核。
- `incrementCounter` 和 `presetCounter` 是块 63 的专用接口。设置计数器需要有效双向认证，拒绝把数值 1 作为预置值。递增在 0xFFFF 停止，不会因应答丢失自动重试。
- 未实现 16 时隙多卡枚举、扩展块号、要求额外 EOF 的写入、认证次数限制配置、隐私模式、销毁指令、传输密钥变更和 EAS/AFI 的专用认证策略设置。不可将其他 ICODE 型号的口令指令直接套用于 DNA。

参考 [NXP 的 ICODE DNA 简版数据手册](https://www.nxp.com/docs/en/data-sheet/SL2S6002_SDS.pdf) 第 5–7 页的 UID、内存和出厂状态，以及 [AN11809](https://www.nxp.com/docs/en/application-note/AN11809.pdf) 的型号差异。兼容命令的报文格式参考 [SLIX2 数据手册](https://www.nxp.com/docs/en/data-sheet/SL2S2602.pdf)，以 DNA 实测结果为准。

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
python tools/dna_bench.py $port block4 $private --write --cycles 5
python tools/dna_bench.py $port system $private --write
python tools/dna_bench.py $port ndef $private --write
```

`block4` 默认执行一轮，`--cycles` 可指定 1–1000 轮。每轮写入新的随机数，回读核对后恢复原块。失败即停止，所有轮次结束后再比对卡片快照。

### 可选的 AES 发卡测试

**激活槽会永久锁定该槽。启用保护改变高区权限。** 只对空白测试卡执行，先做完整备份。使用独立的本地目录，限制访问并另存密钥。密钥通过 USB 和板内串口明文传输，测试过程只适合受控环境。不要使用生产密钥。若该槽已配置密钥，不执行 stage 或 activate。将已知 16 字节原始密钥存为私有目录下的大写 UID 加 `-slot0.key`。其他用户槽用 `--slot 1` 或 `--slot 2`。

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

### 扩展测试

`features` 读 NXP 保护区起点、访问条件、锁位、32 位功能标志，并把 Inventory Read 的前 12 块与标准读命令对比。`mask` 按 UID 低位匹配，先测 13 位、再测错一位，最后匹配全部 64 位。`quiet` 用短暂关场后的盘点和唤醒后的 UID 做交叉检查。`identity` 只读配置区 0–9，核对两种方式读取的签名。

```powershell
foreach ($op in 'features','mask','quiet','identity') {
  python tools/dna_bench.py $port $op $private
  if ($LASTEXITCODE -ne 0) { break }
}
```

以下操作需要原始备份，运行时加 `--write`。不要在生产卡上运行。每条命令独立调用，如 `python tools/dna_bench.py $port multi $private --write`。

| 操作 | 范围和恢复 |
| --- | --- |
| multi | 块 3–6 连续写随机数据，逐块验证后批量读取，写回原值再整段核对 |
| eas | 开启报警、读取 32 字节序列和 ID、修改并恢复 ID、关闭报警后确认卡仍可读，再恢复原开关状态。EAS 开关和 ID 的原值仅在本次运行中保留 |
| counter | 需要有效读写槽。设置 40，递增为 41，再恢复原值。跳过原值为 1 或已启用保护的卡 |
| counter-protection | 需要有效读写槽。设置 50 和保护位 1，重新认证后递增为 51，恢复备份中的计数器和保护位。测试确认了带保护位的认证操作，没有测试无认证递增 |
| restore-counter | 读取原始快照中的数值和保护位并重新认证恢复。数值 1 表示递增，无法直接预置为 1 |

### 权限对照

先完成上面的槽 0 发卡流程，再按需使用空闲槽。以下每组的 `activate` **永久锁定对应的密钥和权限**。密钥文件保存在 `$private`，应在激活前另存副本。

```powershell
python tools/dna_bench.py $port stage $private --write --commit-uid $uid --slot 1 --read-only
python tools/dna_bench.py $port activate $private --write --commit-uid $uid --slot 1 --read-only
python tools/dna_bench.py $port readonly $private --write --slot 1
python tools/dna_bench.py $port stage $private --write --commit-uid $uid --slot 2 --write-only
python tools/dna_bench.py $port activate $private --write --commit-uid $uid --slot 2 --write-only
python tools/dna_bench.py $port writeonly $private --write --slot 2 --reader-slot 0
```

`--write-only` 指权限位 0x02。此测试先确认读取被拒绝，然后实测该槽是否可写。若拒写，会明确打印拒绝结果并用读写槽确认原值。若成功，用独立槽回读，再用受测槽恢复并复核。测试过程中断时可用槽 0 执行 `restore62`。应用层的 `protectedWriteOnly` 只检查写入应答，常规应用优先使用 `protectedWrite`。

### 身份配置和永久锁定

`personalize` 需要 NXP 原厂签名能通过校验，并要求身份区尚未锁定。脚本备份 CID，使用一次性测试签名密钥，临时写入测试 CID 和签名，回读验签后恢复并再次验证原厂签名。断电时可用 `restore-identity` 从同一目录的原始快照与 `original-cid.bin` 恢复。两条命令均要求 `--write --commit-uid $uid`。

**以下为不可逆操作**。每个动作都需要单独输入 `python tools/dna_bench.py $port 动作名 $private --write --commit-uid $uid`。先完成所有可恢复的测试。锁定后的卡无法重复对应的写入测试。

| 动作名 | 作用 |
| --- | --- |
| lock61 | 永久锁定块 61。回读安全状态，验证同值写入被拒绝。主机将本次锁定记录在 `block61.lock`，与原快照摘要绑定，不改动原始备份 |
| lock-afi / lock-dsfid | 永久锁定当前 AFI 或 DSFID 并验证拒写 |
| lock-eas | 关闭 EAS，确认报警消失，永久锁定并验证拒写 |
| lock-identity | 校验原厂签名、CID 和配置区副本，再锁定签名及 CID |

`verify` 复核公开区、系统字节、签名、计数器和各用户块的锁状态。用 `features` 另查 AFI、EAS 和 DSFID 锁位，用 `identity` 查身份区锁位，用 `mutual` 读取受保护块 62。快照不含任何密钥，也无法解除永久锁定。

### 离线回归

[电脑测试](tests/native/test.cpp) 使用寄存器模型覆盖多块读取、边界、计数器防误写、NDEF 和权限检查。另将 [DnaVectors](tests/DnaVectors/DnaVectors.ino) 编译上传到 ESP32，可在无读卡板时核对 mbedTLS 认证运算和错误输入处理。固定数据仅供回归，使用 `python tools/dna_vectors.py` 和 pycryptodome 复算。

## 实板验证记录

- 最初用四线 UART 样机和只读探测固件完成了 Inventory、Get System Information、单块读取、分批多块读取和锁状态读取。响应为 64 × 4 字节，整卡两次读取一致。
- DnaBench 与 DnaVectors 均通过 ESP32 Arduino 3.3.8 编译。DnaVectors 在 ESP32-S3 上连续通过三次。寄存器模型通过读写及错误回归。运行 `python tests/test_dna_bench.py` 可检查主机命令和备份保护。
- 加接 RST 和 IRQ 后，DnaBench 在同一张 ICODE DNA 上通过只读检查、NXP ICODE 公钥验签、双读备份和重新核对。252 字节用户数据与首次读取一致。在同一块板上使用 Arduino ESP32 3.3.8 编译并测试 0.3.0。

| 功能 | 本次 ICODE DNA 实测 |
| --- | --- |
| 盘点与读取 | 单时隙、AFI、13 和 64 位 UID 掩码、错误掩码、带 UID 的 Inventory Read、选中、复位、静默与持久静默唤醒通过 |
| 普通写入 | 块 4 随机数、块 3–6 批量写入、AFI、DSFID 修改和恢复通过 |
| Type 5 | 格式化、空消息、中文文本、URI、238 字节写入读取、239 字节拒绝及恢复通过 |
| AES | 三个用户槽分别激活，标签和双向认证通过。TAM1、MAM1、MAM2 的响应头实测为 `06 A7`、`04 A7`、`00 A7`。旧版只接受首字节 00，会误报帧错误 |
| 块 62 | 高区起点 62，条件 0x30。未认证拒读。槽 0（03）读写并恢复通过，关场后拒读。槽 1（01）读成功、写拒绝。槽 2（02）读写均被卡片拒绝，错误码 0F，槽 0 复核内容未变 |
| 计数器 | 槽 0 和槽 2 均可预置 40、递增到 41、恢复到 0。槽 0 另测保护位 01 下 50 → 51，恢复 0 和保护位 00 |
| EAS | 报警、ID 读写恢复、关闭和静默确认通过 |
| 身份 | 配置区与 READ_SIGNATURE 结果一致。测试 CID 和临时签名读写、验签、恢复通过。恢复 CID 0xC000 与 NXP 签名后锁定，配置头 0xE7，NXP 验签再次通过 |
| 永久锁 | 块 61 的锁状态为 01。AFI、DSFID、关闭状态的 EAS 依次锁定，NXP 锁位为 01 → 05 → 07，写入均被拒绝 |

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
