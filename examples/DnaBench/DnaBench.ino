// ESP32-S3, SL2823 UART. Send 'i' for read-only inspection.
// Other commands use the binary USB protocol in tools/dna_bench.py.
#include <NfcLiteDna.h>
#include <mbedtls/platform_util.h>
#include <esp_random.h>

NfcLiteUART bus(Serial1);
NfcLite nfc(bus);
using Dna=NfcLiteDna;
using Tag=NfcLite::TagV;
struct Request {
  uint8_t uid[8], slot;
  Dna::Key key;
  Dna::Nonce nonce;
  uint8_t data[4];
};
static_assert(sizeof(Request)==39,"wire layout");
void dump(const char *label,const uint8_t *d,size_t length) {
  Serial.print(label);
  for (size_t i=0;i<length;++i) Serial.printf("%02X",d[i]);
  Serial.println();
}
bool step(const char *name,bool ok) {
  Serial.printf("%s=%d error=%s RF=%02X tag=%02X\n",name,ok,nfc.errorName(),
                nfc.lastRfError(),nfc.lastTagError());
  return ok;
}
bool checkState(Dna &d,uint8_t slot,Dna::State &s) {
  if (!step("inspect",d.inspect(slot,s))) return false;
  Serial.printf("STATE=%u,%02X,%02X,%02X,%u,%02X\n",slot,s.global,s.header,
                s.privileges,s.boundary,s.policy);
  return true;
}
bool info(Dna &d,const Tag &tag) {
  NfcLite::VSystemInfo sys;
  if (!d.identify(sys)) return false;
  dump("UID=",tag.uid,8);
  Serial.printf("INFO=%02X,%02X,%02X,%u,%u,%02X\n",sys.flags,sys.afi,sys.dsfid,
                sys.blockCount,sys.blockSize,sys.icReference);
  Dna::Counter counter;
  if (!step("counter",d.readCounter(counter))) return false;
  Serial.printf("COUNTER=%u,%02X\n",counter.value,counter.protection);
  uint8_t sig[32], status[64];
  if (!step("signature",d.readSignature(sig))) return false;
  dump("SIG=",sig,32);
  if (!step("status",nfc.iso15693_GetMultipleBlockSecurityStatus(tag,0,64,status,64))) return false;
  dump("STATUS=",status,64);
  Dna::State s;
  for (uint8_t i=0;i<3;++i) if (!checkState(d,i,s)) return false;
  uint8_t bytes[252];
  uint8_t blocks=s.global==Dna::Enabled && s.policy==0x30 ? s.boundary : 63;
  if (!step("multi",d.read(0,blocks,bytes,sizeof(bytes)))) return false;
  dump("DATA=",bytes,blocks*4);
  if (!step("select",nfc.iso15693_Select(tag))) return false;
  if (!step("ready",nfc.iso15693_ResetToReady(tag))) return false;
  if (!step("quiet",nfc.iso15693_StayQuiet(tag))) return false;
  Tag found;
  return step("afiFilter",nfc.iso15693_InventoryAFI(found,sys.afi) && !memcmp(found.uid,tag.uid,8));
}
bool changes(Dna &d, const Tag &tag, const Request &q, int cmd) {
  if (cmd=='A') {
    NfcLite::VSystemInfo before, during, after;
    if (!d.identify(before) || (before.flags&3)!=3) return false;
    const uint8_t afi=before.afi==0xA1 ? 0xA2 : 0xA1;
    const uint8_t dsfid=before.dsfid^0x5A;
    Tag filtered;
    bool ok=step("systemWrite",nfc.iso15693_WriteAFI(tag,afi) &&
           nfc.iso15693_WriteDSFID(tag,dsfid) && d.identify(during) &&
           during.afi==afi && during.dsfid==dsfid &&
           nfc.iso15693_InventoryAFI(filtered,afi) &&
           !memcmp(tag.uid,filtered.uid,8) && filtered.dsfid==dsfid);
    bool restored=step("systemRestore",nfc.iso15693_WriteAFI(tag,before.afi) &&
             nfc.iso15693_WriteDSFID(tag,before.dsfid) && d.identify(after) &&
             after.afi==before.afi && after.dsfid==before.dsfid);
    return ok && restored;
  }
  if (cmd=='Y') return nfc.iso15693_WriteAFI(tag,q.data[0]) &&
                       nfc.iso15693_WriteDSFID(tag,q.data[1]);
  if (cmd=='U') return d.write(q.slot,q.data);
  if (cmd=='B') {
    uint8_t data[4], old[4];
    if (!d.read(4,1,old,4) || memcmp(old,q.data,4)) return false;
    esp_fill_random(data,4);
    bool ok=step("random4",d.write(4,data));
    bool restored=step("restore4",d.write(4,old));
    return ok && restored;
  }
  return false;
}
bool ndefTest(Dna &d) {
  Dna::Record r;
  if (!step("format",d.formatNdef(62) && d.readRecord(r) && r.kind==Dna::Record::Empty)) return false;
  const char msg[]="ELECHOUSE NFC Lite 中文读写测试";
  if (!step("utf8",d.writeText(msg,"zh") && d.readRecord(r) && r.kind==Dna::Record::Text &&
            !strcmp(r.language,"zh") && !strcmp(r.value,msg))) return false;
  const char uri[]="www.elechouse.com/";
  return step("uri",d.writeURI(4,uri) && d.readRecord(r) && r.kind==Dna::Record::URI &&
              r.prefix==4 && !strcmp(r.value,uri));
}
bool reversibleNdef(Dna &d) {
  // 62 public blocks => 30 eight-byte units plus one CC block.
  uint8_t original[244], after[244];
  if (!d.read(0,61,original,sizeof(original))) return false;
  bool pass=ndefTest(d);
  if (!d.read(0,61,after,sizeof(after))) return false;
  for (int i=60;i>=0;--i)
    if (memcmp(after+4*i,original+4*i,4) && !d.write(i,original+4*i)) return false;
  return step("restoreNdef",d.read(0,61,after,sizeof(after)) &&
              !memcmp(original,after,sizeof(after))) && pass;
}
bool accessTag(int cmd,Dna &d,const Tag &tag,const Request &q) {
  uint8_t slot=q.slot;
  if (cmd=='i') return info(d,tag);
  if (memcmp(tag.uid,q.uid,8)) return false;
  if (cmd=='U') return slot<63 && changes(d,tag,q,cmd);
  if (slot>2) return false;
  if (cmd=='A' || cmd=='B' || cmd=='Y') return changes(d,tag,q,cmd);
  if (cmd=='N') return reversibleNdef(d);
  Dna::State s;
  if (!checkState(d,slot,s)) return false;
  switch (cmd) {
    case 'K': return d.stageKey(slot,q.key,3);
    case 'L': return d.activateKey(slot,q.key,3);
    case 'T': return d.authenticateTag(slot,q.key,q.nonce);
    case 'S': return d.stageProtection(62);
    case 'E': return d.enableProtection(62,slot,q.key,q.nonce);
    case 'D': {
      uint8_t data[4];
      bool got=d.read(62,1,data,4);
      Serial.printf("public62=%d tag=%02X\n",got,nfc.lastTagError());
      if (got) dump("PUBLIC=",data,4);
      return got || nfc.lastError()==NfcLite::Error::Nack;
    }
    case 'M': case 'W': case 'X': {
      if (!step("mutual",d.beginMutual(slot,q.key,q.nonce))) return false;
      uint8_t old[4];
      if (!step("read62",d.protectedRead(62,1,old,4))) return false;
      dump("SECURE=",old,4);
      if (cmd=='M') return d.endSession();
      if (cmd=='X') return d.protectedWrite(62,q.data);
      if (memcmp(old,q.data,4)) return false;
      uint8_t data[4];
      esp_fill_random(data,4);
      bool pass=step("secureWrite",d.protectedWrite(62,data));
      bool restored=step("secureRestore",d.protectedWrite(62,old));
      return pass && restored;
    }
    default: return false;
  }
}
void setup() {
  Serial.begin(115200);
  Serial.setTimeout(2500);
  pinMode(10,INPUT_PULLUP);
  pinMode(13,INPUT_PULLUP);
  delay(50);
  Serial1.begin(9600,SERIAL_8N1,13,10);
  delay(40);
  rgbLedWrite(48,0,0,0);
}
bool linkReady() {
  // Never start a register write sequence on a link returning invalid bytes.
  // Transactions in this example always end on page 0.
  uint8_t first=0, second=0;
  if (bus.read(0x37,first) && bus.read(0x37,second) &&
      first==second && first==0x82) return true;
  Serial.println("Check UART and cycle reader power");
  return false;
}

void loop() {
  int cmd=Serial.read();
  if (cmd<=0 || !strchr("iKLTSEDMWXABNYU",cmd)) { delay(2); return; }
  Request q={};
  rgbLedWrite(48,0,0,0);
  bool valid=cmd=='i' || Serial.readBytes((uint8_t*)&q,sizeof(q))==sizeof(q);
  Tag tag;
  const bool linkedAtStart=valid && linkReady();
  bool pass=linkedAtStart && step("begin",nfc.begin()) &&
            step("inventory",nfc.iso15693_Inventory(tag)) && tag.isIcodeDna();
  if (!pass) {
    uint8_t version=0;
    bool linked=nfc.readRegister(0x37,version);
    Serial.printf("link=%d version=%02X RXidle=%d\n",linked,version,digitalRead(13));
  }
  if (pass) {
    Dna d(nfc,tag);
    pass=accessTag(cmd,d,tag,q);
  }
  mbedtls_platform_zeroize(&q,sizeof(q));
  step("operation",pass);
  if (linkedAtStart && !nfc.inRelease()) pass=false;
  rgbLedWrite(48,0,pass?20:0,0);
  Serial.printf("DONE=%d\n",pass);
}
