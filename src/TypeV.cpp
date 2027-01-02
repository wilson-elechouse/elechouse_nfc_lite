#include "NfcLite.h"
#include <string.h>

bool NfcLite::poll(Target &t) {
  t = Target{};
  if (poll(t.a)) t.protocol = Protocol::A;
  else if (error_ == Error::NoCard && iso15693_Inventory(t.v)) t.protocol = Protocol::V;
  return t.protocol != Protocol::None;
}

bool NfcLite::exchangeV(const uint8_t *cmd, uint8_t length) {
  tagError_ = 0;
  if (!active_ || !vMode_) return fail(Error::NotSelected);
  if (!run(Op::V, cmd, length, 0)) return false;
  if (frame_.data[0] & 1) {
    if (frame_.count != 2) return fail(Error::Frame);
    tagError_ = frame_.data[1];
    return fail(Error::Nack);
  }
  // ISO 15693 Authenticate can set response flags in addition to Error_flag.
  // Observed SL2S6002 TAM1 06 A7, MAM1 04 A7. Validate length, Barker
  // and the AES transcript in NfcLiteDna, never relax ordinary commands.
  if (length>=4 && cmd[1]==0x35) {
    if (cmd[3]==0 && frame_.data[0]==6) return true;
    if (cmd[3]==2 && frame_.data[0]==4) return true;
  }
  return frame_.data[0] == 0 || fail(Error::Frame);
}

bool NfcLite::iso15693_Inventory(TagV &tag) { return inventoryV(tag,false,0); }
bool NfcLite::iso15693_InventoryAFI(TagV &tag, uint8_t afi) { return inventoryV(tag,true,afi); }

bool NfcLite::inventoryV(TagV &tag, bool filter, uint8_t afi) {
  tag = TagV{};
  if (polling_) return fail(Error::Busy);
  if (!inRelease() || !configure(true)) return false;
  delay(6);
  if (!setRFField(true)) return false;
  delay(8);
  const uint8_t inventory[] = {uint8_t(filter ? 0x36 : 0x26), 1, afi, 0};
  if (!exchangeV(inventory, filter ? 4 : 3)) return false;
  if (frame_.count != 10 || frame_.data[9] != 0xE0) return fail(Error::Frame);
  tag.dsfid = frame_.data[1];
  for (uint8_t i = 0; i < 8; ++i) tag.uid[i] = frame_.data[9-i];
  return true;
}

bool NfcLite::iso15693_InventoryMask(TagV &tag, const TagV &match, uint8_t bits) {
  if (!bits || bits>64) return fail(Error::Argument);
  if (polling_) return fail(Error::Busy);
  const uint8_t bytes=(bits+7)/8;
  uint8_t cmd[11]={0x26,1,bits};
  for (uint8_t i=0;i<bytes;i++) cmd[3+i]=match.uid[7-i];
  if (bits%8) cmd[2+bytes]&=(1u<<(bits%8))-1;
  tag=TagV{};
  if (!inRelease() || !configure(true)) return false;
  delay(6);
  if (!setRFField(true)) return false;
  delay(8);
  if (!exchangeV(cmd,3+bytes)) return false;
  if (frame_.count!=10 || frame_.data[9]!=0xE0) return fail(Error::Frame);
  for (uint8_t i=0;i<bits;i++)
    if ((frame_.data[2+i/8]^cmd[3+i/8]) & (1u<<(i%8))) return fail(Error::WrongCard);
  tag.dsfid=frame_.data[1];
  for (uint8_t i=0;i<8;i++) tag.uid[i]=frame_.data[9-i];
  return true;
}

// nullptr is reserved for a previously selected card in a DNA session.
bool NfcLite::commandV(const TagV *tag, uint8_t op, const uint8_t *payload,
                       uint8_t bytes, uint8_t expected, bool option) {
  uint8_t cmd[64] = {uint8_t(tag ? 0x22 : 0x12),op};
  if (option) cmd[0] |= 0x40;
  uint8_t pos = 2;
  if (op >= 0xA0) cmd[pos++] = 4; // NXP manufacturer code
  if (tag) {
    if (tag->uid[0] != 0xE0) return fail(Error::Argument);
    for (uint8_t i=0; i<8; ++i) cmd[pos++] = tag->uid[7-i];
  }
  if (bytes > sizeof(cmd)-pos || (bytes && !payload)) return fail(Error::Argument);
  if (bytes) memcpy(cmd+pos,payload,bytes);
  if (op==0x25 || op==0x26 || op==2 || op==0xBC) ++selectionId_;
  const bool received=exchangeV(cmd,pos+bytes);
  if (op==0xC1 || op==0x35 || op==0xB3) {
    volatile uint8_t *sensitive=cmd;
    for (size_t i=0;i<sizeof(cmd);++i) sensitive[i]=0;
  }
  if (!received) return false;
  return expected==0xFF || frame_.count==expected+1 || fail(Error::Frame);
}

bool NfcLite::iso15693_GetSystemInformation(const TagV &tag, VSystemInfo &info) {
  info = VSystemInfo{};
  if (!commandV(&tag,0x2B,nullptr,0)) return false;
  const uint8_t *p=frame_.data;
  if (frame_.count<10) return fail(Error::Frame);
  for (uint8_t i=0; i<8; ++i)
    if (tag.uid[i]!=p[9-i]) return fail(Error::WrongCard);
  const uint8_t flags=p[1];
  if (flags>15 || frame_.count!=10+bool(flags&1)+bool(flags&2)+2*bool(flags&4)+bool(flags&8))
    return fail(Error::Frame);
  info.flags=flags;
  p+=10;
  if (flags&1) info.dsfid=*p++;
  if (flags&2) info.afi=*p++;
  if (flags&4) {
    info.blockCount=uint16_t(*p++)+1;
    info.blockSize=(*p++ & 31)+1;
  }
  if (flags&8) info.icReference=*p;
  return true;
}

bool NfcLite::iso15693_ReadSingleBlock(const TagV &tag, uint8_t block,
                                      uint8_t *data, uint8_t capacity, uint8_t &length) {
  length=0;
  if (!data || !capacity) return fail(Error::Argument);
  if (!commandV(&tag,0x20,&block,1)) return false;
  if (frame_.count<2 || frame_.count>33) return fail(Error::Frame);
  if (frame_.count-1>capacity) return fail(Error::Argument);
  length=frame_.count-1;
  memcpy(data,frame_.data+1,length);
  return true;
}

bool NfcLite::iso15693_WriteSingleBlock(const TagV &tag, uint8_t block,
                                       const uint8_t *data, uint8_t length) {
  if (!data || !length || length>32) return fail(Error::Argument);
  if (tag.isIcodeDna() && (block>=63 || length!=4)) return fail(Error::Protected);
  if (tag.isIcodeSlix() && (block>=28 || length!=4)) return fail(Error::Protected);
  uint8_t payload[33]={block};
  memcpy(payload+1,data,length);
  return commandV(&tag,0x21,payload,length+1,0);
}
bool NfcLite::iso15693_WriteVerified(const TagV &tag, uint8_t block,
                                     const uint8_t *data, uint8_t size) {
  uint8_t check[32], len;
  if (!iso15693_WriteSingleBlock(tag,block,data,size) ||
      !iso15693_ReadSingleBlock(tag,block,check,sizeof(check),len)) return false;
  return (len==size && !memcmp(data,check,len)) || fail(Error::Verify);
}

bool NfcLite::bulkV(const TagV *tag, uint8_t op, uint8_t first, uint16_t count,
                    uint8_t stride, uint8_t *out, size_t capacity) {
  if (!out || !count || count>256u-first || !stride || stride>32 ||
      size_t(count)*stride>capacity) return fail(Error::Argument);
  // Allow room in the FIFO for status and CRC. Count is encoded as N-1.
  const uint8_t maxBatch=48/stride;
  while (count) {
    const uint8_t batch = count>maxBatch ? maxBatch : uint8_t(count);
    const uint8_t args[]={first,uint8_t(batch-1)};
    const uint8_t bytes=batch*stride;
    const bool single=(op==0x23 && batch==1);
    if (!commandV(tag,single?0x20:op,args,single?1:2,bytes)) return false;
    memcpy(out,frame_.data+1,bytes);
    out+=bytes;
    count-=batch;
    first+=batch;
  }
  return true;
}
bool NfcLite::iso15693_ReadMultipleBlocks(const TagV &tag, uint8_t first, uint16_t count,
                                          uint8_t size, uint8_t *data, size_t capacity) {
  return bulkV(&tag,0x23,first,count,size,data,capacity);
}
bool NfcLite::iso15693_GetMultipleBlockSecurityStatus(const TagV &tag, uint8_t first,
                                                     uint16_t count, uint8_t *out, size_t capacity) {
  return bulkV(&tag,0x2C,first,count,1,out,capacity);
}
bool NfcLite::iso15693_Select(const TagV &tag) { return commandV(&tag,0x25,nullptr,0,0); }
bool NfcLite::iso15693_ResetToReady(const TagV &tag) { return commandV(&tag,0x26,nullptr,0,0); }
bool NfcLite::iso15693_StayQuiet(const TagV &tag) {
  if (commandV(&tag,2,nullptr,0)) return fail(Error::Frame);
  return error_==Error::NoCard && ok(); // no response is defined for Stay Quiet
}
bool NfcLite::iso15693_WriteAFI(const TagV &tag, uint8_t afi) {
  return commandV(&tag,0x27,&afi,1,0);
}
bool NfcLite::iso15693_WriteDSFID(const TagV &tag, uint8_t dsfid) {
  return commandV(&tag,0x29,&dsfid,1,0);
}
