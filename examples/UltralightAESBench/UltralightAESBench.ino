// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. USB 115200 baud, module UART 9600 baud.
#include <NfcLiteUltralightAES.h>
#include <mbedtls/sha256.h>
#include <esp_random.h>

struct Packet;

NfcLiteUART transport(Serial1);
NfcLite reader(transport);
NfcLiteUltralightAES tag(reader);
constexpr int RESET_PIN=5;
constexpr int IRQ_PIN=4;
void holdReset() {
  if (RESET_PIN<0) return;
  pinMode(RESET_PIN,OUTPUT_OPEN_DRAIN);
  digitalWrite(RESET_PIN,LOW);
  delay(15);
}
void releaseReset() {
  if (RESET_PIN>=0) {
    digitalWrite(RESET_PIN,HIGH);
    pinMode(RESET_PIN,INPUT);
  }
  delay(40);
  while (Serial1.available()) Serial1.read();
}
void setup() {
  holdReset();
  if (IRQ_PIN>=0) pinMode(IRQ_PIN,INPUT_PULLUP);
  Serial.begin(115200);
  Serial.setTimeout(3000);
  Serial1.begin(9600,SERIAL_8N1,13,10);
  delay(10);
  releaseReset();
  rgbLedWrite(48,0,0,0);
}
bool probe() {
  uint8_t a=0,b=0,p=255,s=0;
  bool ok=transport.read(0x37,a) && transport.read(0x37,b) && a==0x82 && b==a &&
          transport.read(0x3F,p) && p==0 && transport.read(0x1F,s) && s==0xEB;
  Serial.printf("UART=%d version=%02X/%02X page=%02X speed=%02X\n",ok,a,b,p,s);
  return ok;
}
void hexLine(const char *label,const uint8_t *data,size_t n) {
  Serial.print(label);
  for (size_t i=0;i<n;i++) Serial.printf("%02X",data[i]);
  Serial.println();
}

// Capture pages 0 through 47, ending before the two write-only AES keys.
struct Snapshot {
  uint8_t version[8],signature[48],counters[3][3],memory[192];
} image;
struct Packet {
  uint8_t action,uid[7],sha[32],length,value[144];
};
static_assert(sizeof(Snapshot)==257 && sizeof(Packet)==185,"Serial layout");
size_t snapshotSize() { return sizeof(image); }

bool identify() {
  if (!tag.select()) return false;
  memcpy(image.version,tag.model().version,8);
  if (!tag.readSignature(image.signature)) return false;
  for (uint8_t i=0;i<3;i++) {
    uint32_t value=0;
    auto *p=image.counters[i];
    if (!tag.readCounter(i,value)) return false;
    for (int j=0;j<3;j++) p[j]=uint8_t(value>>(8*j));
  }
  return true;
}

bool info() {
  Serial.printf("AN13452=%d\n",tag.selfTest());
  const auto &m=tag.model();
  Serial.printf("TYPE=%s\nPAGES=%u\nUSER=%u\n",m.name(),m.pages(),m.userBytes());
  hexLine("UID=",reader.card().uid,7);
  hexLine("ATQA=",reader.card().atqa,2);
  Serial.printf("SAK=%02X\n",reader.card().sak);
  hexLine("VERSION=",image.version,8);
  hexLine("SIG=",image.signature,48);
  for (int i=0;i<3;i++) {
    const auto *c=image.counters[i];
    Serial.printf("COUNT%d=%u\n",i,unsigned(c[0]|(c[1]<<8)|(c[2]<<16)));
  }
  const uint8_t iid[16]={},caps[4]={};
  uint8_t type=0;
  if (!tag.virtualCardSelect(iid,caps,type)) return false;
  Serial.printf("VCTID=%02X\n",type);
  return true;
}

bool capture(bool compare) {
  const auto &m=tag.model();
  const uint8_t pages=48;
  if (!tag.fastRead(0,pages,image.memory,sizeof(image.memory))) return false;
  const auto *id=reader.card().uid;
  if (memcmp(id,image.memory,3) || memcmp(id+3,image.memory+4,4)) return false;
  if (!compare) return true;
  for (uint8_t i=0;i<pages;i++) {
    uint8_t page[4];
    if (!tag.readPage(i,page) || memcmp(page,image.memory+4*i,4)) return false;
  }
  uint8_t last[4];
  if (!reader.mifareultralight_ReadPage(m.lastUser,last) ||
      memcmp(last,image.memory+4*m.lastUser,4)) return false;
  Serial.println("READ_MATCH=1");
  uint8_t scratch[144],message[144];
  size_t length=0;
  if (tag.readNdef(message,sizeof(message),length,scratch,sizeof(scratch)))
    Serial.printf("MESSAGE_BYTES=%u\n",unsigned(length));
  else if (reader.lastError()!=NfcLite::Error::Frame &&
           reader.lastError()!=NfcLite::Error::Protected) return false;
  return true;
}

bool getPacket(Packet &req) {
  char prefix[4];
  uint8_t tail[8],hash[32];
  auto *p=reinterpret_cast<uint8_t*>(&req);
  return Serial.readBytes(prefix,4)==4 && !memcmp(prefix,"AES:",4) &&
         Serial.readBytes(p,41)==41 && req.length<=sizeof(req.value) &&
         Serial.readBytes(req.value,req.length)==req.length && Serial.readBytes(tail,8)==8 &&
         !mbedtls_sha256(p,41+req.length,hash,0) && !memcmp(hash,tail,8);
}

bool execute(const Packet &req) {
  const auto &m=tag.model();
  const auto *p=image.memory;
  const auto *cfg=p+4*m.configPage();
  uint8_t hash[32],scratch[144],check[144];
  if (memcmp(reader.card().uid,req.uid,7) ||
      mbedtls_sha256(reinterpret_cast<const uint8_t*>(&image),snapshotSize(),hash,0) ||
      memcmp(hash,req.sha,32) || p[10] || p[11] || cfg[-4] || cfg[-3] || cfg[-2] ||
      cfg[0] || cfg[3]!=0x3C || cfg[4]!=0x8C || cfg[6] || cfg[7] || p[45*4]) return false;
  const uint8_t cc[]={0xE1,0x10,uint8_t(m.userBytes()/8),0};
  const uint8_t blank[4]={};
  const bool formatted=!memcmp(p+12,cc,4);
  if (!formatted && memcmp(p+12,blank,4)) return false;
  const uint8_t n=req.length;
  if (req.action==0 && n==4) {
    if (!reader.mifareultralight_WritePage(m.lastUser,req.value)) return false;
  } else if (req.action==1 && formatted && n) {
    size_t used=0;
    if (!tag.writeNdef(req.uid,req.value,n,scratch,sizeof(scratch)) ||
        !tag.readNdef(check,sizeof(check),used,scratch,sizeof(scratch)) ||
        used!=n || memcmp(check,req.value,n)) return false;
    Serial.printf("NDEF=%u\n",n);
  } else if (req.action==2 && formatted && n==m.userBytes()) {
    // Publish the saved TLV length last, including during interrupted recovery.
    const uint8_t control[]={1,3,0xA0,12,0x34};
    const int pos=!memcmp(req.value,control,5) ? 5 : 0;
    if (memcmp(p+16,req.value,pos+1) || req.value[pos]!=3 || pos+2+req.value[pos+1]>n ||
        !tag.update(req.uid,4,n/4,req.value,n,pos+1)) return false;
  } else if (req.action==3 && !n) {
    // Explicit transport test on a known factory-configured sample. No retries.
    using T=NfcLiteUltralightAES;
    if (!T::selfTest()) return false;
    const T::Block key={};
    T::Block a;
    esp_fill_random(a,sizeof(a));
    if (!tag.authenticate(T::Key::DataProtection,key,a,T::Messaging::Plain) ||
        !tag.readPage(4,check) || memcmp(check,p+16,4) ||
        !tag.fastRead(4,36,check,sizeof(check)) || memcmp(check,p+16,144)) return false;
    Serial.println("AES_AUTH=1");
  } else return false;
  Serial.println("MATCH=1");
  return true;
}

void loop() {
  const int cmd=Serial.read();
  if (cmd!='p' && cmd!='i' && cmd!='b' && cmd!='v' && cmd!='U') { delay(2); return; }
  rgbLedWrite(48,0,0,0);
  Packet req={};
  bool ok=cmd!='U' || getPacket(req);
  if (ok && !probe()) { holdReset(); releaseReset(); ok=probe(); }
  if (ok && cmd!='p') {
    ok=reader.begin() && identify();
    if (ok && cmd=='i') ok=info();
    else if (ok) {
      ok=capture(cmd=='b');
      if (ok && cmd=='U') ok=execute(req);
      else if (ok) hexLine("DATA=",reinterpret_cast<const uint8_t*>(&image),snapshotSize());
    }
    if (!ok) Serial.printf("FAILED=%s rf=%02X\n",reader.errorName(),reader.lastRfError());
    if (!reader.inRelease()) ok=false;
    delay(15);
    rgbLedWrite(48,0,ok?20:0,0);
  }
  Serial.printf("DONE=%d\n",ok);
}
