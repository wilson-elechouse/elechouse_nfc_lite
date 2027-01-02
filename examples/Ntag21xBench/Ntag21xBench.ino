// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. USB 115200 baud, module UART 9600 baud.
#include <NfcLiteNtag21x.h>
#include <mbedtls/sha256.h>

struct Packet;

NfcLiteUART transport(Serial1);
NfcLite reader(transport);
NfcLiteNtag21x tag(reader);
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
// USB serial commands never start writes merely by opening the port.
struct Packet {
  uint8_t action,uid[7],sha[32],lenLo,lenHi,value[888];
  uint16_t size() const { return lenLo | (uint16_t(lenHi)<<8); }
};
struct Snapshot {
  uint8_t version[8],signature[32],memory[916];
};
Snapshot image;
static_assert(sizeof(Snapshot)==956 && sizeof(Packet)==930,"Serial layout");

bool selectTag() {
  if (!tag.select()) return false;
  memcpy(image.version,tag.model().version,8);
  return tag.readSignature(image.signature);
}

bool inspect() {
  if (!selectTag()) return false;
  const auto &m=tag.model();
  Serial.printf("TYPE=%s\nPAGES=%u\nUSER=%u\n",m.name(),m.pages(),m.userBytes());
  hexLine("UID=",reader.card().uid,7);
  hexLine("ATQA=",reader.card().atqa,2);
  Serial.printf("SAK=%02X\n",reader.card().sak);
  hexLine("VERSION=",image.version,8);
  hexLine("SIG=",image.signature,32);
  uint32_t count=0;
  if (tag.readCounter(count)) Serial.printf("COUNT=%lu\n",(unsigned long)count);
  else if (reader.lastError()==NfcLite::Error::Nack)
    Serial.printf("COUNT_NAK=%X\n",reader.lastTagError());
  else return false;
  return true;
}

bool sweep() {
  bool found=false;
  for (uint8_t gain=0;gain<8;++gain) {
    if (!reader.setReceiveGain(gain)) return false;
    bool ok=tag.select();
    Serial.printf("GAIN=%u present=%u reader=%s rf=%02X\n",gain,ok,reader.errorName(),reader.lastRfError());
    if (ok) found=true;
    if (!reader.inRelease()) return false;
    delay(15);
  }
  return reader.setReceiveGain(4) && found;
}

size_t snapshotSize() { return 40+4*(tag.model().pages()-2); }

bool capture(bool compare) {
  const auto &m=tag.model();
  // Omit the two masked password pages. No test writes any configuration byte.
  uint8_t config[8];
  if (!tag.fastRead(m.lastUser+2,2,config,8)) return false;
  Serial.printf("AUTH0=%02X\nACCESS=%02X\nMIRROR=%u\n",config[3],config[4],config[0]>>6);
  if ((config[4]&0x10) || (config[0]&0xC0)) return false;
  if (!tag.fastRead(0,m.pages()-2,image.memory,sizeof(image.memory))) return false;
  const auto *id=reader.card().uid;
  const auto *p=image.memory;
  if (memcmp(id,p,3) || memcmp(id+3,p+4,4)) return false;
  if (compare) {
    for (uint8_t i=0;i<m.pages()-2;i++) {
      uint8_t data[4];
      if (!tag.readPage(i,data) || memcmp(data,p+i*4,4)) return false;
    }
    Serial.println("READ_MATCH=1");
    uint8_t message[872],scratch[872];
    size_t n=0;
    if (tag.readNdef(message,sizeof(message),n,scratch,sizeof(scratch)))
      Serial.printf("MESSAGE_BYTES=%u\n",(unsigned)n);
    else if (reader.lastError()!=NfcLite::Error::Frame &&
             reader.lastError()!=NfcLite::Error::Protected) return false;
  }
  return !memcmp(config,p+4*(m.lastUser+2),8);
}

bool getPacket(Packet &req,int cmd,uint8_t &lastUser) {
  uint8_t digest[32],tail[8];
  char prefix[5];
  auto *p=reinterpret_cast<uint8_t*>(&req);
  // Bind each prefix to a single model before accepting its length or payload.
  if (Serial.readBytes(prefix,5)!=5) return false;
  if (cmd=='W' && !memcmp(prefix,"RITE:",5)) lastUser=39;
  else if (cmd=='T' && !memcmp(prefix,"215!:",5)) lastUser=129;
  else if (cmd=='T' && !memcmp(prefix,"216!:",5)) lastUser=225;
  else return false;
  const bool large=cmd=='T';
  const size_t header=large?42:41;
  req.lenHi=0;
  if (Serial.readBytes(p,header)!=header || req.size()>4*(lastUser-3)) return false;
  const size_t n=req.size();
  if (Serial.readBytes(p+header,n)!=n || Serial.readBytes(tail,8)!=8 ||
      mbedtls_sha256(p,header+n,digest,0)!=0 || memcmp(tail,digest,8)) return false;
  if (!large) {
    memmove(req.value,p+header,n);
    req.lenHi=0;
  }
  return true;
}

bool test(const Packet &req,uint8_t lastUser) {
  const auto &m=tag.model();
  if (m.lastUser!=lastUser || memcmp(reader.card().uid,req.uid,7)) return false;
  const uint8_t *p=image.memory;
  uint8_t hash[32];
  if (mbedtls_sha256(reinterpret_cast<uint8_t*>(&image),snapshotSize(),hash,0) ||
      memcmp(hash,req.sha,32)) return false;
  // Only static tags with public, unlocked user memory and the standard CC.
  const uint8_t cc[]={0xE1,0x10,uint8_t(m.ccBytes()/8),0};
  const uint8_t *locks=p+4*(m.lastUser+1);
  if (memcmp(p+12,cc,4) || p[10] || p[11] || locks[0] || locks[1] || locks[2] ||
      (locks[4]&0xC0) || locks[7]!=255 || locks[8]!=0) return false;
  uint8_t scratch[872],check[888];
  const size_t length=req.size();
  size_t used=0;
  if (req.action==0 && length==4) {
    if (!tag.writeVerified(req.uid,m.lastUser,req.value)) return false;
  } else if ((req.action==1 || req.action==4) && length) {
    if (!tag.writeNdef(req.uid,req.value,length,scratch,sizeof(scratch),req.action==4) ||
        !tag.readNdef(check,sizeof(check),used,scratch,sizeof(scratch)) ||
        used!=length || memcmp(req.value,check,used)) return false;
    Serial.printf("NDEF=%u\n",(unsigned)used);
  } else if (req.action==2 && length==m.userBytes()) {
    const uint8_t control[]={1,3,0xA0,0x0C,0x34};
    const uint8_t tlv=(lastUser==39 && !memcmp(req.value,control,5))?5:0;
    if (memcmp(p+16,req.value,tlv+1) || req.value[tlv]!=3) return false;
    const bool extended=req.value[tlv+1]==255;
    const unsigned msg=extended ? (unsigned(req.value[tlv+2])<<8)|req.value[tlv+3]
                                : req.value[tlv+1];
    if ((extended && msg<255) || tlv+(extended?4:2)+msg>m.ccBytes()) return false;
    // Preserve any user pages beyond the data area advertised by the CC.
    const uint8_t pages=uint8_t(m.ccBytes()/4);
    if (memcmp(p+16+m.ccBytes(),req.value+m.ccBytes(),length-m.ccBytes()) ||
        !tag.update(req.uid,4,pages,req.value,m.ccBytes(),tlv+1) ||
        !tag.fastRead(4,uint8_t(length/4),check,sizeof(check)) ||
        memcmp(check,req.value,length)) return false;
  } else if (req.action==3 && !length) {
    // Single explicit test with NXP transport credentials on an unprotected tag.
    const NfcLiteNtag21x::Page pwd={255,255,255,255};
    const uint8_t pack[]={0,0};
    if (!tag.authenticate(pwd,pack) || !tag.readPage(4,check) || memcmp(check,p+16,4)) return false;
    Serial.println("PWD_AUTH=1");
  } else return false;
  Serial.println("MATCH=1");
  return true;
}

void loop() {
  int cmd=Serial.read();
  const bool modify=cmd=='W' || cmd=='T';
  if (cmd!='p' && cmd!='i' && cmd!='b' && cmd!='s' && !modify && cmd!='v') {
    delay(2); return;
  }
  rgbLedWrite(48,0,0,0);
  Packet req={};
  uint8_t lastUser=0;
  bool ok=!modify || getPacket(req,cmd,lastUser);
  if (ok && !probe()) { holdReset(); releaseReset(); ok=probe(); }
  if (ok && cmd!='p') {
    ok=reader.begin();
    if (ok && cmd=='i') ok=inspect();
    else if (ok && cmd=='s') ok=sweep();
    else if (ok) {
      ok=selectTag() && capture(cmd=='b');
      if (ok && modify) ok=test(req,lastUser);
      else if (ok) hexLine("DATA=",reinterpret_cast<const uint8_t*>(&image),snapshotSize());
    }
    if (!ok) Serial.printf("FAILED=%s rf=%02X\n",reader.errorName(),reader.lastRfError());
    if (!reader.inRelease()) ok=false;
    delay(15);
    rgbLedWrite(48,0,ok?20:0,0);
  }
  Serial.printf("DONE=%d\n",ok);
}
