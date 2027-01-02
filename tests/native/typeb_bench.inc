// Run TypeBBench.ino against the same register model and a simulated USB port.
namespace typeb_bench_test {
constexpr int INPUT=0, OUTPUT_OPEN_DRAIN=2, INPUT_PULLUP=3, SERIAL_8N1=4;
int green=0;
void rgbLedWrite(int,int,int value,int) { green=value; }
struct Usb : Print {
  V pending;
  void begin(int) {}
  void setTimeout(int) {}
  int read() {
    if(pending.empty()) return -1;
    int v=pending.front();
    pending.erase(pending.begin());
    return v;
  }
  size_t readBytes(U *p,size_t n) {
    auto count=std::min(n,pending.size());
    std::copy_n(pending.begin(),count,p);
    pending.erase(pending.begin(),pending.begin()+count);
    return count;
  }
  void println(const char *s="") { output+=s; output+='\n'; }
  template<typename... Args> void printf(const char *fmt,Args... args) {
    char buf[200]; std::snprintf(buf,sizeof(buf),fmt,args...); output+=buf;
  }
} Serial;

struct ReaderPort : Stream {
  Device chip;
  V packet;
  int reply=-1;
  void begin(int,int,int,int) {chip.regs[0][31]=0xEB;chip.srMemory[20]=0xFE;}
  int available() override {return reply!=-1;}
  int read() override {int n=reply;reply=-1;return n;}
  size_t write(U value) override {packet.push_back(value);return 1;}
  void flush() override {
    U address=packet.at(0);
    if(address&0x80) {
      U value;
      if(chip.read(address&0x7F,value)) reply=value;
    } else if(chip.write(address,packet.at(1))) reply=address;
    packet.clear();
  }
} Serial1;

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable:4127) // Arduino pin numbers are compile-time settings.
#endif
#include "../../examples/TypeBBench/TypeBBench.ino"
#ifdef _MSC_VER
#pragma warning(pop)
#endif

void send(V bytes,bool success) {
  Serial.output.clear();
  Serial.pending=bytes;
  loop();
  assert(Serial.pending.empty());
  assert(Serial.output.find(success?"DONE=1":"DONE=0")!=std::string::npos);
  assert((green!=0)==success);
}

void test() {
  setup();
  auto &chip=Serial1.chip;
  const V memory=chip.srMemory;
  send({'s'},true);
  assert(Serial.output.find("GAIN=7 ok=1")!=std::string::npos && chip.writes==0);
  send({'b'},true);
  assert(Serial.output.find("BLANK=1")!=std::string::npos);
  V packet={'T','E','S','T',':'};
  packet.insert(packet.end(),chip.srUid.rbegin(),chip.srUid.rend());
  packet.insert(packet.end(),memory.begin(),memory.end());
  for(U i=1;i<=12;++i) packet.push_back(i);
  send(packet,true);
  assert(Serial.output.find("RESTORED=3")!=std::string::npos);
  assert(chip.writes==6 && chip.srMemory==memory);
  packet[5]^=1;
  send(packet,false);
  packet[5]^=1;
  chip.srMemory[28]=0;
  send(packet,false);
  assert(chip.writes==6);
  packet[0]='R';
  packet.resize(85);
  send(packet,false);
  assert(chip.writes==6);
  std::copy_n(packet.begin()+81,4,chip.srMemory.begin()+28);
  send(packet,true);
  assert(chip.writes==7 && chip.srMemory==memory);
  puts("PASS TypeBBench.ino / UART / USB / RGB / 3 writes and restores / recovery");
}
}
