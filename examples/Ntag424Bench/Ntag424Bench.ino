// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. USB 115200 baud, module UART 9600 baud.
#include <NfcLiteNtag424.h>
#include <mbedtls/sha256.h>

struct Request;

NfcLiteUART transport(Serial1);
NfcLite reader(transport);
NfcLiteNtag424 tag(reader);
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
// Snapshot order is also the on-disk layout used by tools/ntag424_bench.py.
struct Snapshot {
  uint8_t version[28],files[3][7],versions[5],signature[56],cc[32],ndef[256],priv[128];
};
struct Request {
  uint8_t file,uid[7],nonce[16],before[32],value[32],check[8];
};
static_assert(sizeof(Snapshot)==526 && sizeof(Request)==96,"USB layout");
Snapshot image;
constexpr size_t plainSize=sizeof(image)-128;
bool metadata(bool inspect) {
  const bool ok=tag.activate();
  const auto &info=tag.info();
  if (inspect) {
    hexLine("UID=",info.card.uid,info.card.length);
    hexLine("HW=",info.version,7);
    hexLine("SW=",info.version+7,7);
    Serial.printf("FIXED=%d SAK=%02X LEN=%u\n",info.fixedUid(),info.card.sak,info.versionLength);
  }
  if (!ok) return false;
  for (int i=0;i<3;i++) {
    const auto &f=info.files[i];
    if (inspect) {
      Serial.printf("FILE%d=",i+1);
      hexLine("",f.raw,f.length);
    }
    if (!inspect && f.length!=7) return false;
    memcpy(image.files[i],f.raw,7);
  }
  if (!inspect && (info.versionLength!=28 || !info.fixedUid())) return false;
  memcpy(image.version,info.version,28);
  for (int i=0;i<5;++i) if (!tag.keyVersion(i,image.versions[i])) return false;
  if (inspect) hexLine("VERSIONS=",image.versions,5);
  if (!info.fixedUid()) return inspect;
  if (!tag.readSignature(image.signature)) return false;
  if (inspect) hexLine("SIG=",image.signature,56);
  return true;
}
bool checkFile(uint8_t file,uint8_t *target,size_t n) {
  uint8_t tmp[256];
  if (!tag.readData(file,0,target,n)) { Serial.println("FAILED=ReadData"); return false; }
  if (!tag.readBinary(file,0,tmp,n)) { Serial.println("FAILED=ReadBinary"); return false; }
  return !memcmp(target,tmp,n);
}
bool capture(const Request &r,bool full,bool writing) {
  const auto &info=tag.info();
  if ((full || writing) && memcmp(r.uid,info.card.uid,7)) return false;
  if (!checkFile(1,image.cc,32) || !checkFile(2,image.ndef,256)) return false;
  const uint16_t len=(uint16_t(image.ndef[0])<<8)|image.ndef[1];
  Serial.printf("NLEN=%u\n",len);
  if (full) {
    // Only an explicitly selected transport-configured test card. No key search.
    const uint8_t settings[]={0,3,0x30,0x23,128,0,0};
    const NfcLiteNtag424::Block transportKey={};
    if (memcmp(image.files[2],settings,7) || image.versions[3]!=0) return false;
    if (!tag.authenticate(3,transportKey,r.nonce)) { Serial.println("FAILED=EV2"); return false; }
    if (!tag.readSecure(0,image.priv,128)) { Serial.println("FAILED=FullRead"); return false; }
    Serial.println("EV2=1");
  }
  const size_t n=full?sizeof(image):plainSize;
  const auto *src=reinterpret_cast<const uint8_t*>(&image);
  if (!writing) { hexLine("DATA=",src,n); return true; }
  uint8_t digest[32];
  if (mbedtls_sha256(src,n,digest,0)!=0 || memcmp(digest,r.before,32)) return false;
  const uint8_t ccFile[]={4,6,0xE1,4,1,0,0,0};
  if (len>254 || memcmp(image.cc+7,ccFile,8)) return false;
  uint8_t check[32];
  if (r.file==2) {
    if (r.value[0] || r.value[1]>254 || !tag.writeNdefBytes(r.uid,0,r.value,32) ||
        !tag.readData(2,0,check,32) || memcmp(check,r.value,32)) return false;
  } else if (r.file==3) {
    if (!tag.writeSecure(r.uid,0,r.value,16) || !tag.readSecure(0,check,16) ||
        memcmp(check,r.value,16)) return false;
  } else return false;
  Serial.println("MATCH=1");
  return true;
}

bool request(int cmd,Request &r) {
  if (cmd=='B') return Serial.readBytes(r.uid,7)==7 && Serial.readBytes(r.nonce,16)==16;
  if (cmd!='W') return true;
  char prefix[5];
  uint8_t check[32];
  auto *buf=reinterpret_cast<uint8_t*>(&r);
  return Serial.readBytes(prefix,5)==5 && !memcmp(prefix,"RITE:",5) &&
         Serial.readBytes(buf,sizeof(r))==sizeof(r) && (r.file==2 || r.file==3) &&
         mbedtls_sha256(buf,sizeof(r)-8,check,0)==0 && !memcmp(check,r.check,8);
}

void loop() {
  int cmd=Serial.read();
  if (cmd!='i' && cmd!='p' && cmd!='b' && cmd!='B' && cmd!='W') { delay(2); return; }
  rgbLedWrite(48,0,0,0);
  Request r={};
  bool ok=request(cmd,r);
  if (ok && !probe()) { holdReset(); releaseReset(); ok=probe(); }
  if (ok && cmd!='p') {
    ok=reader.begin() && metadata(cmd=='i');
    if (ok && cmd!='i') ok=capture(r,cmd=='B' || r.file==3,cmd=='W');
    if (!ok) Serial.printf("STATUS=%04X err=%u reader=%s rf=%02X\n",tag.status(),(unsigned)tag.lastError(),reader.errorName(),reader.lastRfError());
    if (!tag.release()) ok=false;
    memset(&image,0,sizeof(image));
    rgbLedWrite(48,0,ok?20:0,0);
  }
  Serial.printf("DONE=%d\n",ok);
}
