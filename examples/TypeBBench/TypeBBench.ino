// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. U2 pin 4 RX, 7 TX, 8 RST, 1 IRQ.
// USB 115200. No card access until a command arrives.
#include <NfcLiteTypeB.h>
#include <string.h>

using B=NfcLiteTypeB;
NfcLiteUART transport(Serial1);
NfcLite reader(transport);
B typeB(reader);
constexpr int RESET_PIN=5, IRQ_PIN=4;
constexpr uint8_t testBlock=7;

void resetModule() {
  if (RESET_PIN>=0) {
    pinMode(RESET_PIN,OUTPUT_OPEN_DRAIN);
    digitalWrite(RESET_PIN,LOW);
    delay(15);
    digitalWrite(RESET_PIN,HIGH);
    pinMode(RESET_PIN,INPUT);
  }
  delay(40);
  while (Serial1.available()) Serial1.read();
}

void setup() {
  Serial.begin(115200);
  Serial.setTimeout(2500);
  if (IRQ_PIN>=0) pinMode(IRQ_PIN,INPUT_PULLUP);
  Serial1.begin(9600,SERIAL_8N1,13,10);
  resetModule();
  rgbLedWrite(48,0,0,0);
}

bool probe() {
  uint8_t a=0,b=0,p=255,s=0;
  bool ok=transport.read(0x37,a) && transport.read(0x37,b) && a==0x82 && b==a &&
          transport.read(0x3F,p) && p==0 && transport.read(0x1F,s) && s==0xEB;
  Serial.printf("UART=%d version=%02X/%02X page=%02X speed=%02X\n",ok,a,b,p,s);
  return ok;
}

void hexLine(const char *name,const uint8_t *data,size_t n) {
  Serial.print(name);
  for (size_t i=0;i<n;i++) Serial.printf("%02X",data[i]);
  Serial.println();
}

void diagnostic() {
  Serial.printf("ERROR=%s rf=%02X\n",reader.errorName(),reader.lastRfError());
}

bool identify(B::Tag &tag) {
  if (!typeB.poll(tag)) return false;
  if (tag.kind==B::Kind::IsoB) {
    Serial.println("TYPE=ISO14443B");
    hexLine("ATQB=",tag.atqb,12);
    hexLine("PUPI=",tag.atqb+1,4);
    return true;
  }
  Serial.printf("TYPE=%s\nCHIP_ID=%02X\n",tag.isSrt512()?"SRT512":"SR",tag.chipId);
  hexLine("UID=",tag.uid,8);
  return true;
}

bool inspectCard(bool dump) {
  B::Tag tag;
  if (!identify(tag)) return false;
  if (!tag.isSrt512()) return !dump;
  B::Image image;
  if (!typeB.readImage(tag,image)) return false;
  uint16_t locked=0;
  for (uint8_t i=0;i<16;i++) if (image.locked(i)) locked|=uint16_t(1u<<i);
  Serial.printf("BLOCKS=16\nBLOCK_SIZE=4\nLOCKED=%04X\nBLANK=%u\n",locked,image.factoryBlank());
  if (dump) hexLine("IMAGE=",reinterpret_cast<const uint8_t*>(&image),sizeof(image));
  return true;
}

bool reselect(const uint8_t *uid,B::Tag &tag,B::Image &image) {
  if (!reader.inRelease() || !typeB.selectSR(tag) || !tag.isSrt512() ||
      memcmp(uid,tag.uid,8)) return false;
  return typeB.readImage(tag,image);
}

// Only a blank image and the original UID are accepted. On recovery allow
// block 7 to differ only by the exact pending value recorded by the host.
bool runTest(bool recovery,const uint8_t *uid,const B::Image &saved,const uint8_t *values) {
  if (!saved.factoryBlank()) return false;
  B::Tag tag;
  B::Image current,expected=saved;
  if (recovery) memcpy(expected.blocks[testBlock],values,4);
  if (!reselect(uid,tag,current) || memcmp(&expected,&current,sizeof(current))) {
    Serial.println("REFUSED=card or image mismatch");
    return false;
  }
  const unsigned rounds=recovery?1:3;
  bool passed=true;
  for (unsigned i=0;i<rounds;i++) {
    B::Block sent,got;
    memcpy(sent,values+4*i,4);
    if (!recovery) {
      if (!memcmp(sent,saved.blocks[testBlock],4)) return false;
      hexLine("TX=",sent,4);
      passed=typeB.writeVerified(tag,testBlock,sent) &&
             typeB.readBlock(tag,testBlock,got) && !memcmp(sent,got,4);
      if (passed) hexLine("RX=",got,4);
      else diagnostic();
    }
    // Rebind after field loss. Never write if a different card or an
    // unrelated modification is observed.
    if (!reselect(uid,tag,current)) return false;
    expected=saved;
    memcpy(expected.blocks[testBlock],sent,4);
    bool pending=!memcmp(&expected,&current,sizeof(current));
    if (!pending && memcmp(&saved,&current,sizeof(current))) return false;
    if (pending && !typeB.writeVerified(tag,testBlock,saved.blocks[testBlock])) return false;
    if (!reselect(uid,tag,current) || memcmp(&current,&saved,sizeof(saved))) return false;
    Serial.printf("RESTORED=%u\n",i+1);
    if (!pending || !passed) return false;
  }
  Serial.println("BLANK=1");
  return true;
}

bool sweep() {
  bool any=false;
  for (uint8_t gain=0;gain<8;gain++) {
    B::Tag tag;
    B::Image image;
    uint16_t start=typeB.readRetries();
    bool ok=typeB.setGain(gain) && typeB.selectSR(tag) && typeB.readImage(tag,image);
    Serial.printf("GAIN=%u ok=%d retries=%u rf=%02X\n",gain,ok,
                  uint16_t(typeB.readRetries()-start),reader.lastRfError());
    any|=ok;
  }
  typeB.setGain(B::DefaultGain);
  return any;
}

void loop() {
  int c=Serial.read();
  if (c!='p' && c!='i' && c!='b' && c!='T' && c!='R' && c!='s') { delay(2); return; }
  rgbLedWrite(48,0,0,0);
  uint8_t uid[8],values[12];
  B::Image saved;
  if (c=='T' || c=='R') {
    uint8_t marker[4];
    size_t count=c=='T'?12:4;
    if (Serial.readBytes(marker,4)!=4 || memcmp(marker,"EST:",4) ||
        Serial.readBytes(uid,8)!=8 ||
        Serial.readBytes(reinterpret_cast<uint8_t*>(&saved),sizeof(saved))!=sizeof(saved) ||
        Serial.readBytes(values,count)!=count) {
      Serial.println("DONE=0");
      return;
    }
  }
  bool ok=probe();
  if (!ok && RESET_PIN>=0) { resetModule(); ok=probe(); }
  if (ok && c!='p') {
    uint16_t start=typeB.readRetries();
    ok=reader.begin() && (c=='s'?sweep():(c=='i' || c=='b')?inspectCard(c=='b'):runTest(c=='R',uid,saved,values));
    if (!ok) diagnostic();
    Serial.printf("READ_RETRIES=%u\n",uint16_t(typeB.readRetries()-start));
    if (!reader.inRelease()) ok=false;
    rgbLedWrite(48,0,ok?20:0,0);
  }
  Serial.printf("DONE=%u\n",ok);
}
