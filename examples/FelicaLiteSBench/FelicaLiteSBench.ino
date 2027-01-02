// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. USB 115200 baud, module UART 9600 baud.
#include <NfcLiteFelicaLiteS.h>
#include <NfcLiteFelicaMac.h>
#include <mbedtls/sha256.h>

struct Packet;

NfcLiteUART transport(Serial1);
NfcLite reader(transport);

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

using F=NfcLiteFelicaLiteS;
F tag(reader);
F::Image image;
struct Packet {
  uint8_t action,idm[8],sha[32],length,value[224];
};
static_assert(sizeof(Packet)==266,"USB packet layout");

bool packet(Packet &req) {
  char prefix[4];
  auto *p=reinterpret_cast<uint8_t*>(&req);
  uint8_t hash[32],tail[8];
  return Serial.readBytes(prefix,4)==4 && !memcmp(prefix,"LSW:",4) &&
         Serial.readBytes(p,42)==42 && req.length<=224 &&
         Serial.readBytes(req.value,req.length)==req.length && Serial.readBytes(tail,8)==8 &&
         !mbedtls_sha256(p,42+req.length,hash,0) && !memcmp(hash,tail,8);
}

bool inspect() {
  const auto &card=tag.card();
  hexLine("IDM=",card.idm,8);
  hexLine("PMM=",card.pmm,8);
  Serial.printf("SYSTEM=%04X\n",card.systemCode);
  uint16_t perf=0;
  if (!tag.performance(perf)) return false;
  Serial.printf("PERFORMANCE=%04X\n",perf);
  F::Block mc,counter,crc;
  if (!tag.readBlock(0x88,mc) || !tag.readBlock(0x90,counter) || !tag.readBlock(0xA0,crc))
    return false;
  hexLine("MC=",mc,16);
  Serial.printf("WCNT=%06X\nCRC_CHECK=%02X\n",
                unsigned(counter[0]|(counter[1]<<8)|(counter[2]<<16)),crc[0]);
  return true;
}

bool capture(bool compare) {
  if (!tag.snapshot(image)) return false;
  if (compare) {
    F::Image check;
    if (!tag.snapshot(check,true) || memcmp(&image,&check,sizeof(image))) return false;
    Serial.println("READ_MATCH=1");
    size_t length=0,capacity=0;
    if (image.ndef(length,capacity)) {
      uint8_t data[208];
      size_t read=0;
      if (!tag.readNdef(data,sizeof(data),read) || read!=length ||
          memcmp(data,reinterpret_cast<const uint8_t*>(image.user)+16,read)) return false;
      Serial.printf("NDEF=%u\nCAPACITY=%u\n",unsigned(length),unsigned(capacity));
    }
  }
  return true;
}

bool execute(const Packet &req) {
  uint8_t hash[32];
  if (image.crc[0] || memcmp(req.idm,image.idm,8) ||
      mbedtls_sha256(reinterpret_cast<const uint8_t*>(&image),sizeof(image),hash,0) ||
      memcmp(hash,req.sha,32)) return false;
  size_t length=0,capacity=0;
  if (req.action==0 && req.length==16) {
    // Only use a spare block, never alter an active NDEF message as raw data.
    if (image.mc[3] && (!image.ndef(length,capacity) || length>192 || !image.user[0][10]))
      return false;
    F::Block last;
    memcpy(last,req.value,16);
    if (!tag.writeVerified(req.idm,13,last)) return false;
  } else if (req.action==1 && req.length) {
    uint8_t data[208];
    if (!tag.writeNdef(req.idm,req.value,req.length) ||
        !tag.readNdef(data,sizeof(data),length) || length!=req.length ||
        memcmp(data,req.value,length)) return false;
    Serial.printf("NDEF=%u\n",unsigned(length));
  } else if (req.action==2 && req.length==224) {
    if (!tag.update(image,req.value,req.length,true)) return false;
  } else if ((req.action==3 || req.action==4) && req.length==32) {
    // Diagnostic only. The USB protocol never accepts a card key.
    if (!NfcLiteFelicaMac::selfTest()) return false;
    Serial.println("MAC_VECTORS=1");
    F::Block a,b;
    memcpy(a,req.value,16);
    memcpy(b,req.value+16,16);
    NfcLiteFelicaMac mac(tag);
    if (!mac.checkResponses(image,a,b) || mac.authenticated()) return false;
    Serial.println("MAC_RESPONSES=1");
    Serial.println("CK_VERIFIED=0");
  } else if (req.action==5 && req.length==16) {
    F::Block rc;
    memcpy(rc,req.value,16);
    uint8_t reply[48];
    NfcLiteFelicaMac mac(tag);
    if (!mac.requestProof(req.idm,rc,reply)) return false;
    hexLine("PROOF=",reply,sizeof(reply));
    // The host verifies this response. The reader has no card key.
    Serial.println("CK_VERIFIED=0");
  } else return false;
  Serial.println("MATCH=1");
  return true;
}

void loop() {
  int cmd=Serial.read();
  if (cmd=='m') {
    const bool ok=NfcLiteFelicaMac::selfTest();
    Serial.printf("MAC_VECTORS=%d\nDONE=%d\n",ok,ok);
    return;
  }
  if (cmd<1 || !strchr("pibvztF",cmd)) { delay(2); return; }
  rgbLedWrite(48,0,0,0);
  Packet req={};
  bool ok=cmd!='F' || packet(req);
  if (ok && !probe()) { holdReset(); releaseReset(); ok=probe(); }
  if (ok && cmd!='p') {
    uint16_t system=cmd=='i' ? 0xFFFF : cmd=='t' ? 0x12FC : 0x88B4;
    const bool fast=cmd=='z' || (cmd=='F' && req.action==4);
    ok=reader.begin() && tag.poll(system,fast?F::Rate::K424:F::Rate::K212);
    if (ok && (cmd=='i' || cmd=='t')) ok=inspect();
    else if (ok) {
      ok=capture(cmd=='b');
      if (ok && cmd=='F') ok=execute(req);
      else if (ok) hexLine("DATA=",reinterpret_cast<const uint8_t*>(&image),sizeof(image));
    }
    if (!ok) Serial.printf("FAILED=%s rf=%02X status=%04X\n",
                            reader.errorName(),reader.lastRfError(),tag.status());
    if (!reader.inRelease()) ok=false;
    delay(15);
    // The ESP32 cannot signal success for host-side verification.
    rgbLedWrite(48,0,(ok && !(cmd=='F' && req.action==5))?20:0,0);
  }
  Serial.printf("DONE=%d\n",ok);
}
