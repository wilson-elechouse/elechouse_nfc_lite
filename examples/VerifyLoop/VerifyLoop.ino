// ESP32-S3. Read-only until 'w'. Test card only. 's' stops the loop.
// A power loss during a write can leave random bytes in block 4.
#include <NfcLite.h>
#include <esp_random.h>

NfcLiteUART uart(Serial1);
NfcLite reader(uart);
const uint8_t key[6]={255,255,255,255,255,255};
constexpr uint8_t block=4;
bool writing=false;
NfcLite::Target bound;
uint32_t attempts=0;

bool same(const NfcLite::Target &a, const NfcLite::Target &b) {
  if (a.protocol != b.protocol) return false;
  if (a.protocol==NfcLite::Protocol::V) return !memcmp(a.v.uid,b.v.uid,8);
  return a.a.isS50() && a.a.length==b.a.length && !memcmp(a.a.uid,b.a.uid,a.a.length);
}

bool readBlock(const NfcLite::Target &t, uint8_t *buf, uint8_t &size) {
  if (t.protocol==NfcLite::Protocol::V)
    return reader.iso15693_ReadSingleBlock(t.v,block,buf,32,size);
  size=16;
  return t.a.isS50() && reader.authenticate(block,NfcLite::Key::A,key) &&
         reader.mifareclassic_ReadDataBlock(block,buf);
}

bool verify(const NfcLite::Target &t, const uint8_t *data, uint8_t size) {
  if (t.protocol==NfcLite::Protocol::A) return reader.writeVerified(block,data);
  uint8_t result[32], length;
  return reader.iso15693_WriteSingleBlock(t.v,block,data,size) &&
         reader.iso15693_ReadSingleBlock(t.v,block,result,32,length) &&
         length==size && !memcmp(result,data,size);
}

bool cycle(bool arm) {
  NfcLite::Target t;
  if (!reader.poll(t)) return false;
  if (writing && !same(bound,t)) return false;
  if (t.protocol==NfcLite::Protocol::A) NfcLite::PrintHex(Serial,t.a.uid,t.a.length);
  else NfcLite::PrintHex(Serial,t.v.uid,8);
  uint8_t old[32],data[32],size;
  if (!readBlock(t,old,size)) return false;
  if (arm && !writing) { bound=t; writing=true; attempts=0; }
  if (!writing) { Serial.println(" read only"); return true; }

  esp_fill_random(data,size);
  Serial.printf(" #%lu block 4 random ",(unsigned long)++attempts);
  NfcLite::PrintHex(Serial,data,size);
  bool pass=verify(t,data,size);
  // Reselect even if the last ACK was lost. Never restore to a different UID.
  NfcLite::Target again;
  bool restored=reader.poll(again) && same(bound,again) &&
      (again.protocol==NfcLite::Protocol::V || reader.authenticate(block,NfcLite::Key::A,key)) &&
      verify(again,old,size);
  Serial.printf(" compare=%d restored=%d\n",pass,restored);
  return pass && restored;
}

void setup() {
  Serial.begin(115200);
  Serial1.begin(9600,SERIAL_8N1,13,10);
  rgbLedWrite(48,0,0,0);
  if (!reader.begin()) {
    Serial.println(reader.errorName());
    while (true) delay(1000);
  }
  Serial.println("w: repeat random writes to test card block 4, s: stop");
}
void loop() {
  int cmd=Serial.read();
  if (cmd=='s') writing=false;
  bool pass=cycle(cmd=='w');
  if (!pass) Serial.printf(" FAIL (%s)\n",reader.errorName());
  if (!reader.inRelease() || !pass) writing=false;
  rgbLedWrite(48,0,writing?20:0,0);
  delay(1500);
}
