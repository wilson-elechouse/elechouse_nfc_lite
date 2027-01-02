// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. USB 115200 baud, module UART 9600 baud.
#include <NfcLiteSlix.h>
#include <mbedtls/sha256.h>

using S=NfcLiteSlix;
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

S::Image image;

struct Packet {
  uint8_t action,uid[8],sha[32],length,value[112];
};
static_assert(sizeof(Packet)==154,"USB packet format");

bool packet(Packet &req) {
  char prefix[4];
  uint8_t *p=reinterpret_cast<uint8_t*>(&req);
  uint8_t hash[32],tail[8];
  return Serial.readBytes(prefix,4)==4 && !memcmp(prefix,"LIX:",4) &&
         Serial.readBytes(p,42)==42 && req.length<=112 &&
         Serial.readBytes(req.value,req.length)==req.length && Serial.readBytes(tail,8)==8 &&
         !mbedtls_sha256(p,42+req.length,hash,0) && !memcmp(hash,tail,8);
}

bool diagnostics(S &card,const S::Tag &t) {
  S::User data;
  if (!card.inventoryRead(0,28,data,sizeof(data)) || memcmp(data,image.user,112)) return false;
  Serial.println("INVENTORY_READ=1");
  uint8_t a[2],b[2];
  if (!card.getRandom(a) || !card.getRandom(b)) return false;
  Serial.printf("RANDOM=%d\n",memcmp(a,b,2)!=0);
  S::Tag other;
  if (!reader.iso15693_InventoryMask(other,t,64) || memcmp(t.uid,other.uid,8)) return false;
  Serial.println("UID_MASK=1");
  if (!reader.iso15693_InventoryAFI(other,image.afi) || memcmp(t.uid,other.uid,8)) return false;
  Serial.println("AFI_FILTER=1");
  if (!reader.iso15693_Select(t) || !reader.iso15693_ResetToReady(t) ||
      !reader.iso15693_StayQuiet(t) || !reader.iso15693_Inventory(other) ||
      memcmp(t.uid,other.uid,8)) return false;
  Serial.println("SELECT_RESET_QUIET=1");
  uint8_t length,capacity;
  if (image.ndef(length,capacity)) {
    if (card.writeNdef(data,capacity+1) || reader.lastError()!=NfcLite::Error::Argument) return false;
    Serial.printf("REJECT_SIZE=%u\n",unsigned(capacity+1));
  }
  if (card.read(28,1,data,4) || reader.lastError()!=NfcLite::Error::Argument) return false;
  Serial.println("BOUNDS=1");
  return true;
}

bool execute(S &card,const Packet &req) {
  uint8_t hash[32];
  if (memcmp(req.uid,image.uid,8) ||
      mbedtls_sha256(reinterpret_cast<const uint8_t*>(&image),sizeof(image),hash,0) ||
      memcmp(hash,req.sha,32)) return false;
  if (req.action==0 && req.length==4) {
    S::Block block;
    memcpy(block,req.value,4);
    if (!card.write(27,block)) return false;
  } else if (req.action==1) {
    if (!card.writeNdef(req.value,req.length)) return false;
  } else if (req.action==2 && req.length==112) {
    if (!card.replaceUser(image.user,req.value)) return false;
  } else if (req.action==3 && !req.length) {
    if (!card.formatNdef()) return false;
  } else if (req.action==4 && req.length==1) {
    if (!card.writeAFI(req.value[0])) return false;
  } else if (req.action==5 && req.length==1) {
    if (!card.writeDSFID(req.value[0])) return false;
  } else if (req.action==6 && req.length==1 && req.value[0]<=1) {
    if (!card.setEas(req.value[0]!=0)) return false;
  } else return false;
  if (req.action==1 || req.action==3) {
    uint8_t msg[106],length;
    if (!card.readNdef(msg,sizeof(msg),length) || length!=req.length ||
        memcmp(msg,req.value,length)) return false;
    Serial.printf("NDEF=%u\n",unsigned(length));
  }
  Serial.println("MATCH=1");
  return true;
}

bool runTest(int cmd,const Packet &req) {
  S::Tag t;
  if (!reader.begin() || !reader.iso15693_Inventory(t)) return false;
  S card(reader,t);
  if (!card.snapshot(image,cmd=='b') || image.dsfid!=t.dsfid) return false;
  if (cmd=='S') return execute(card,req);
  if (cmd=='d') return diagnostics(card,t);
  if (cmd=='b') Serial.println("READ_MATCH=1");
  if (cmd=='i') {
    Serial.printf("SLIX=1 IC=%02X BLOCKS=28 SIZE=4 AFI=%02X DSFID=%02X EAS_REPLY=%u\n",
                  image.ic,image.afi,image.dsfid,unsigned(image.alarm));
    hexLine("UID=",t.uid,8);
    hexLine("LOCKS=",image.locks,28);
  }
  uint8_t length,capacity;
  if (image.ndef(length,capacity)) {
    uint8_t n,msg[106];
    if (cmd=='b' && (!card.readNdef(msg,sizeof(msg),n) || n!=length ||
                      memcmp(msg,image.user+6,n))) return false;
    Serial.printf("NDEF=%u\nCAPACITY=%u\n",unsigned(length),unsigned(capacity));
  }
  if (cmd!='i') hexLine("DATA=",reinterpret_cast<const uint8_t*>(&image),sizeof(image));
  return true;
}

void loop() {
  int cmd=Serial.read();
  if (cmd<1 || !strchr("pibvdS",cmd)) { delay(2); return; }
  rgbLedWrite(48,0,0,0);
  Packet req={};
  bool ok=cmd!='S' || packet(req);
  if (ok && !probe()) { holdReset(); releaseReset(); ok=probe(); }
  if (ok && cmd!='p') {
    ok=runTest(cmd,req);
    if (!ok) Serial.printf("FAILED=%s rf=%02X code=%02X\n",
                            reader.errorName(),reader.lastRfError(),reader.lastTagError());
    if (!reader.inRelease()) ok=false;
    delay(15);
    rgbLedWrite(48,0,ok?20:0,0);
  }
  Serial.printf("DONE=%d\n",ok);
}
