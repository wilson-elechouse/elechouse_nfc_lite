#include <NfcLite.h>
#include <NfcLiteNdef.h>
#include <esp_random.h>

NfcLiteUART bus(Serial1);
NfcLite nfc(bus);
NfcLiteNdef ndef(nfc);
using Backup = NfcLiteNdef::Backup;
using Card = NfcLite::Card;
const uint8_t key[6] = {255,255,255,255,255,255};
static_assert(sizeof(Backup) == 120, "snapshot layout changed");

bool same(const Backup &b, const Card &c) {
  return c.isS50() && c.length == b.length && !memcmp(c.uid,b.uid,c.length);
}
bool selectSector(const Backup &b, uint8_t block) {
  Card c;
  return nfc.poll(c) && same(b,c) &&
         nfc.mifareclassic_AuthenticateBlock(c.uid,c.length,block,0,key);
}
bool show(const char *step, bool pass) {
  Serial.printf("%s %s (%s, RF=%02X)\n",step,pass?"PASS":"FAIL",nfc.errorName(),nfc.lastRfError());
  return pass;
}
bool inspect() {
  uint8_t v, len, uid[10], sector[48];
  if (!show("reset / FIFO",nfc.reset() && nfc.selfTest())) return false;
  if (!nfc.setRFField(true) || !nfc.readRegister(0x14,v)) return false;
  Serial.printf("field on=%02X\n",v);
  bool fieldOK=(v&3)==3;
  if (!nfc.setRFField(false) || !nfc.readRegister(0x14,v)) return false;
  Serial.printf("field off=%02X\n",v);
  fieldOK=fieldOK && !(v&3);
  if (!nfc.setReceiveGain(3) || !nfc.readRegister(0x26,v)) return false;
  Serial.printf("gain 3=%02X\n",v);
  bool gainOK=(v&0x70)==0x30;
  if (!nfc.setReceiveGain(4) || !nfc.readRegister(0x26,v)) return false;
  Serial.printf("gain 4=%02X\n",v);
  gainOK=gainOK && (v&0x70)==0x40;
  show("field",fieldOK); show("gain",gainOK);
  nfc.setPassiveActivationRetries(1);
  if (!show("UID",nfc.readPassiveTargetID(0,uid,&len,1000) && nfc.card().isS50())) return false;
  Serial.printf("chip=%02X ATQA=%02X%02X SAK=%02X UID=",nfc.getChipVersion(),
                nfc.card().atqa[0],nfc.card().atqa[1],nfc.card().sak);
  NfcLite::PrintHex(Serial,uid,len); Serial.println();
  if (!nfc.startPassiveTargetIDDetection()) return false;
  NfcLite::Poll result;
  uint32_t steps=0;
  do {
    result=nfc.pollStep();
    ++steps;
    delay(1); // other application work
  } while (result==NfcLite::Poll::Pending);
  Serial.printf("steps=%lu\n",(unsigned long)steps);
  if (!show("cooperative",result==NfcLite::Poll::Found && nfc.card().length==len &&
            !memcmp(uid,nfc.card().uid,len))) return false;
  Card cards[2];
  uint8_t count=nfc.listCards(cards,2);
  Serial.printf("listed=%u\n",count);
  if (!show("list/HLTA/REQA", count==1 && nfc.lastError()==NfcLite::Error::None &&
            cards[0].length==len && !memcmp(uid,cards[0].uid,len))) return false;
  NfcLite::Target t;
  if (!show("auto A",nfc.poll(t) && t.protocol==NfcLite::Protocol::A &&
       t.a.length==len && !memcmp(uid,t.a.uid,len))) return false;
  if (!show("Key A / sector", nfc.authenticate(4,NfcLite::Key::A,key) &&
            nfc.readSector(1,sector))) return false;
  uint8_t tx[]={0x30,4}, rx[16], size;
  if (!show("raw read",nfc.transceive(tx,2,rx,16,size) && size==16 &&
            !memcmp(rx,sector,16))) return false;
  return show("release",nfc.inRelease()) && fieldOK && gainOK;
}

bool snapshot() {
  Backup b;
  if (!ndef.backup(b)) return false;
  const uint8_t *p=reinterpret_cast<const uint8_t *>(&b);
  Serial.print("SNAP=");
  for (size_t i=0;i<sizeof(b);++i) Serial.printf("%02X",p[i]);
  Serial.println();
  return true;
}
bool roundtrip(const Backup &b) {
  uint8_t data[16];
  esp_fill_random(data,sizeof(data));
  if (!selectSector(b,4)) return false;
  // Never send a real write to a protected block even in a negative test.
  bool pass = show("block 4 random / verify", nfc.writeVerified(4,data));
  bool restored = show("block 4 restore",selectSector(b,4) && nfc.writeVerified(4,b.blocks[3]));
  return pass && restored;
}
bool records(const Backup &b) {
  Card c = {};
  c.length=b.length; c.sak=8; memcpy(c.uid,b.uid,b.length);
  NfcLiteNdef::Record r;
  using Kind=NfcLiteNdef::Kind;
  if (!show("MAD1 / Key B / empty",ndef.format(b) && ndef.read(c,r) && r.kind==Kind::Empty)) return false;
  const char text[]="ELECHOUSE 测试 S50 NFC Lite";
  if (!show("UTF-8",ndef.writeText(c,text,"zh") && ndef.read(c,r) && r.kind==Kind::Text &&
            !strcmp(r.language,"zh") && !strcmp(r.value,text))) return false;
  const char url[]="www.elechouse.com/";
  return show("URI",ndef.writeURI(c,4,url) && ndef.read(c,r) && r.kind==Kind::URI &&
              r.prefix==4 && !strcmp(r.value,url));
}
bool powerTest() {
  uint8_t com, div, adc;
  Card c;
  if (!show("IRQ mask/status",nfc.setIRQ(true) && nfc.poll(c) &&
            nfc.irqStatus(com,div) && (com&0x20) && nfc.setIRQ(false))) return false;
  bool sent=nfc.powerDown();
  delay(100);
  if (!show("soft sleep / wake / poll",nfc.wakeup() && nfc.poll(c) && sent)) return false;
  bool armed=nfc.startLPCD();
  Serial.printf("LPCD armed=%d baseline=%u (%s)\n",armed,nfc.baseline(),nfc.errorName());
  delay(200);
  if (!armed) { nfc.wakeup(); return false; }
  if (!show("LPCD exit",nfc.stopLPCD(adc,div))) return false;
  Serial.printf("ADC=%u DivIrq=%02X\n",adc,div);
  return show("poll after LPCD",nfc.poll(c) && c.isS50());
}
bool runBench(int cmd) {
  if (!nfc.begin()) return false;
  if (cmd=='p') return powerTest();
  if (cmd=='i') return inspect();
  if (cmd=='b') return snapshot();
  Backup b, live;
  if (Serial.readBytes((uint8_t*)&b,sizeof(b))!=sizeof(b)) return false;
  if (cmd=='r') return show("restore",ndef.restore(b));
  if (!show("saved snapshot matches",ndef.backup(live) && !memcmp(&b,&live,sizeof(b)))) return false;
  if (cmd=='t') return roundtrip(b) && ndef.backup(live) && !memcmp(&b,&live,sizeof(b));
  if (cmd!='n') return false;
  const bool pass=records(b);
  // Always attempt recovery, including after an error during formatting.
  const bool restored=show("restore and compare all 7 blocks",ndef.restore(b));
  return pass && restored;
}
void setup() {
  Serial.begin(115200); Serial.setTimeout(3000);
  Serial1.begin(9600,SERIAL_8N1,13,10);
  rgbLedWrite(48,0,0,0);
}
void loop() {
  int cmd=Serial.read();
  if (cmd>=0 && strchr("ipbtnr",cmd) && cmd!=0) {
    rgbLedWrite(48,0,0,0);
    bool pass=runBench(cmd);
    if (!pass) show("bench",false);
    if (!nfc.inRelease()) pass=false;
    rgbLedWrite(48,0,pass?20:0,0);
    Serial.printf("DONE=%d\n",pass);
  }
  delay(5);
}
