#include "NfcLite.h"
#include <string.h>

namespace {
enum Reg : uint8_t {
  Cmd=1, IEn=2, DivEn=3, Irq=4, DivIrq=5, Err=6, Status2=8, Fifo=9,
  FifoLevel=10, Control=12, Framing=13, Coll=14, Mode=0x11, Tx=0x12, Rx=0x13,
  Field=0x14, Ask=0x15, RxSel=0x17, RfCfg=0x26, Driver=0x28,
  Timer=0x2A, Prescale=0x2B, ReloadH=0x2C, ReloadL=0x2D, Version=0x37, Page=0x3F
};
}

const char *NfcLite::errorName() const {
  static const char *const names[] = {
    "ok","bus","self test","timeout","no card","frame","collision","NAK",
    "authentication","argument","wrong card","not selected","protected","busy",
    "verify","calibration"
  };
  return names[uint8_t(error_)];
}

bool NfcLite::rd(uint8_t reg, uint8_t &value) {
  return bus_.read(reg & 0x3F, value) || fail(Error::Bus);
}
bool NfcLite::wr(uint8_t reg, uint8_t value) {
  return bus_.write(reg & 0x3F, value) || fail(Error::Bus);
}
bool NfcLite::access(uint8_t reg, uint8_t &value, bool writing) {
  if (polling_) return fail(Error::Busy);
  if (reg >= 0xBF || (reg & 0x3F) == Page) return fail(Error::Argument);
  const uint8_t bank = reg >> 6;
  if (bank && !wr(Page, bank)) return false;
  bool result = writing ? wr(reg, value) : rd(reg, value);
  if (bank && !wr(Page, 0)) return false;
  return result && ok();
}
bool NfcLite::readRegister(uint8_t reg, uint8_t &value) {
  return access(reg, value, false);
}
bool NfcLite::writeRegister(uint8_t reg, uint8_t value) {
  return access(reg, value, true);
}
void NfcLite::invalidate() {
  ++selectionId_;
  selected_ = Card{};
  authSector_ = 0xFF;
  polling_ = false;
  frame_.stage = Stage::Idle;
}
bool NfcLite::begin() {
  delay(5);
  if (reset() && selfTest()) return true;
  if (error_ != Error::Bus) return false;
  // Only retry initialization. Never replay an RF data write on a lost ACK.
  delay(10);
  return reset() && selfTest();
}
bool NfcLite::reset() {
  invalidate();
  active_ = false;
  rfError_ = 0;
  // The interface may still be asleep or on an extension page.
  wr(Page, 0);
  wr(Cmd, 0);
  delay(2);
  // Reset may interrupt the UART echo. Require a working link after reset
  // (page ACK, version, setup writes and, in begin(), the FIFO test).
  wr(Cmd, 0x0F);
  delay(15);
  if (!wr(Page, 0) || !rd(Version, version_)) return false;
  if (!version_ || version_ == 0xFF) return fail(Error::SelfTest);
  uint8_t ext;
  if (!readRegister(0x43, ext) || !writeRegister(0x43, ext | 0x80) ||
      !writeRegister(0x5F, 0x84) || !wr(Status2, 0) ||
      !wr(RxSel, 0x88) || !wr(Control, 0x10) ||
      !wr(Mode, 0x3D) || !wr(Ask, 0x40) ||
      !wr(Prescale, 0) || !wr(Timer, 0x88) || !wr(ReloadH, 0) ||
      !wr(IEn, irqMask_) || !wr(DivEn, 0x80) || !rd(Field, fieldOff_)) return false;
  fieldOff_ &= 0xFC;
  return wr(Field, fieldOff_) && configure(false);
}
bool NfcLite::selfTest() {
  if (polling_ || active_) return fail(Error::Busy);
  uint8_t a, b;
  if (!wr(FifoLevel, 0x80) || !wr(Fifo, 0xA5) || !wr(Fifo, 0x5A) ||
      !rd(Fifo, a) || !rd(Fifo, b)) return false;
  return (a == 0xA5 && b == 0x5A) ? ok() : fail(Error::SelfTest);
}
bool NfcLite::configure(bool typeV) {
  if (!writeRegister(0x50, typeV ? 0x22 : 0) ||
      !writeRegister(0x45, typeV ? 0x34 : 0x24) ||
      !writeRegister(0x61, typeV ? 0x16 : 0x1E) ||
      !wr(Driver, typeV ? 0x06 : 0x24) ||
      !wr(RfCfg, typeV ? 0x74 : uint8_t((gain_ << 4) | 4))) return false;
  vMode_ = typeV;
  bMode_ = false;
  fMode_ = false;
  return ok();
}
bool NfcLite::setReceiveGain(uint8_t level) {
  if (level > 7 || vMode_ || bMode_ || fMode_) return fail(Error::Argument);
  if (polling_) return fail(Error::Busy);
  if (!wr(RfCfg, uint8_t((level << 4) | 4))) return false;
  gain_ = level;
  return ok();
}
bool NfcLite::setRFField(bool on) {
  if (!on) return inRelease();
  if (polling_) return fail(Error::Busy);
  if (!wr(Field, fieldOff_ | 3)) return false;
  active_ = true;
  return ok();
}
bool NfcLite::inRelease() {
  invalidate();
  const bool stopped = wr(Cmd, 0);
  const bool off = wr(Field, fieldOff_);
  if (off) active_ = false;
  const bool cleared = wr(Status2, 0);
  if ((bMode_ || fMode_) && !reset()) return false; // Restore Type A framing and analog settings.
  if (!stopped || !off || !cleared) return fail(Error::Bus);
  return ok();
}

// One shared transaction engine for blocking commands and cooperative polling.
void NfcLite::startFrame(Op op, const uint8_t *data, uint8_t len, uint8_t framing) {
  Frame &f = frame_;
  f.op = op;
  f.size = len;
  f.index = f.bits = f.count = f.irq = f.collision = 0;
  f.framing = framing;
  memcpy(f.data, data, len);
  f.stage = Stage::Configure;
  rfError_ = 0;
  ok();
}
void NfcLite::finish(Error error) {
  error_ = error;
  frame_.stage = Stage::Done;
}
void NfcLite::advance() {
  Frame &f = frame_;
  const bool auth = f.op == Op::Auth;
  const bool typeV = f.op == Op::V;
  uint8_t value;
  switch (f.stage) {
    case Stage::Configure: {
      const bool noCrc = f.op == Op::Anti || f.op == Op::Wake || f.op == Op::Raw;
      const bool typeF=f.op==Op::F212 || f.op==Op::F424;
      const uint8_t tx = typeF ? (f.op==Op::F212 ? 0x91 : 0xA1) :
                         f.op == Op::B ? 0x83 : typeV ? 0x82 : noCrc ? 0 : 0x80;
      const uint8_t rx = (f.op == Op::Write || f.op == Op::Halt || f.op == Op::Counter) ? 0 : tx;
      // Counts of 302 us. EEPROM programming requires a longer response window.
      const uint8_t ticks = typeF ? 100 : f.op == Op::B ? 64 : typeV ? (f.data[1] == 0x01 ? 32 : 100)
                                 : f.op == Op::Dep ? uint8_t(f.depTicks) : (f.op == Op::Write ? 32 : 16);
      const uint8_t regs[] = {Cmd,Control,Tx,Rx,ReloadL,Framing,Irq,FifoLevel};
      const uint8_t vals[] = {0,0x90,tx,rx,ticks,f.framing,0x7F,0x80};
      if (!wr(regs[f.index], vals[f.index])) break;
      if (++f.index == sizeof(regs)) { f.index = 0; f.stage = Stage::Push; }
      return;
    }
    case Stage::Push:
      if (!wr(Fifo, f.data[f.index])) break;
      if (++f.index == f.size) f.stage = Stage::Command;
      return;
    case Stage::Command:
      if (!wr(Cmd, auth ? 0x0E : 0x0C)) break;
      f.started = millis();
      f.stage = auth ? Stage::Wait : Stage::Trigger;
      return;
    case Stage::Trigger:
      if (!wr(Framing, 0x80 | f.framing)) break;
      f.started = millis();
      f.stage = Stage::Wait;
      return;
    case Stage::Wait:
      if (!rd(Irq, f.irq)) break;
      if (!(f.irq & (auth ? 0x13 : 0x23))) {
        const uint32_t guard = f.op == Op::Dep ? 65 + 303UL * f.depTicks / 1000 : 65;
        if (millis() - f.started >= guard) finish(Error::Timeout);
        return;
      }
      if (!auth && (f.irq & 1) && !(f.irq & 0x20)) {
        finish(Error::NoCard);
      } else f.stage = Stage::ErrorBits;
      return;
    case Stage::ErrorBits:
      if (!rd(Err, rfError_)) break;
      if (auth) { f.stage = Stage::AuthStatus; return; }
      if ((rfError_ & 8) && f.op == Op::Anti) {
        f.stage = Stage::CollisionPos;
      } else if ((rfError_ & 8) && f.op == Op::Wake) {
        finish(Error::Collision); // ATQA collision still permits anticollision
      } else if (!(f.irq & 0x20) || (rfError_ & 0x7F)) {
        finish(Error::Frame);
      } else f.stage = Stage::Level;
      return;
    case Stage::AuthStatus:
      if (!rd(Status2, value)) break;
      finish((f.irq & 0x13) == 0x10 && !(rfError_ & 0x7F) && (value & 8)
             ? Error::None : Error::Auth);
      return;
    case Stage::CollisionPos:
      if (!rd(Coll, value)) break;
      if (value & 0x20) { finish(Error::Collision); return; }
      f.collision = value & 31;
      if (!f.collision) f.collision = 32;
      f.stage = Stage::Level;
      return;
    case Stage::Level:
      if (!rd(FifoLevel, value)) break;
      f.count = value & 0x7F;
      if (f.count > sizeof(f.data) || (!f.count && !f.collision)) {
        finish(Error::Frame); return;
      }
      f.stage = Stage::Bits;
      return;
    case Stage::Bits:
      if (!rd(Control, value)) break;
      f.bits = value & 7;
      f.index = 0;
      if (f.count) f.stage = Stage::Pop;
      else finish(Error::Collision);
      return;
    case Stage::Pop:
      if (!rd(Fifo, f.data[f.index])) break;
      if (++f.index == f.count) finish(f.collision ? Error::Collision : Error::None);
      return;
    default: finish(Error::Argument); return;
  }
  finish(Error::Bus);
}

bool NfcLite::run(Op op, const uint8_t *tx, uint8_t len, uint8_t expected, uint16_t depTicks) {
  if (polling_) return fail(Error::Busy);
  if (!tx || !len || len > sizeof(frame_.data)) return fail(Error::Argument);
  if (op == Op::Dep && !wr(ReloadH, uint8_t(depTicks >> 8))) return false;
  frame_.depTicks = depTicks;
  startFrame(op, tx, len);
  while (frame_.stage != Stage::Done) {
    advance();
    if (frame_.stage == Stage::Wait) yield();
  }
  // Restore the short timer for polling, Classic and NFC-V, even on RF timeout.
  if (op == Op::Dep && !wr(ReloadH, 0)) return false;
  if (op == Op::Auth) memset(frame_.data, 0, 12);
  if (error_ != Error::None) {
    authSector_ = 0xFF;
    return false;
  }
  if (op == Op::Auth) return true;
  if (op == Op::Counter && frame_.bits==4 && frame_.count==1) {
    tagError_=frame_.data[0]&15;
    return fail(Error::Nack);
  }
  if (frame_.bits != (op == Op::Write ? 4 : 0) ||
      (expected && frame_.count != expected)) {
    authSector_ = 0xFF;
    return fail(Error::Frame);
  }
  if (op == Op::Write && (frame_.data[0] & 15) != 10) {
    authSector_ = 0xFF;
    return fail(Error::Nack);
  }
  return true;
}

void NfcLite::PrintHex(Print &out, const uint8_t *data, size_t length) {
  if (!data) return;
  for (size_t i=0; i<length; ++i) {
    if (i) out.print(' ');
    if (data[i] < 16) out.print('0');
    out.print(data[i], HEX);
  }
}
void NfcLite::PrintHexChar(Print &out, const uint8_t *data, size_t length) {
  if (!data) return;
  PrintHex(out, data, length);
  out.print("  ");
  for (size_t i=0; i<length; ++i) out.print(char(data[i]>=32 && data[i]<127 ? data[i] : '.'));
}
