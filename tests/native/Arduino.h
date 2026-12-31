#pragma once
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <string>

constexpr int OUTPUT=1, HIGH=1, LOW=0, HEX=16;
extern uint32_t testTime;
extern int testCS;
inline uint32_t millis() { return testTime; }
inline void delay(uint32_t t) { testTime+=t; }
inline void yield() { ++testTime; }
inline void pinMode(int, int) {}
inline void digitalWrite(int, int v) { testCS=v; }
struct Print {
  std::string output;
  void print(char c) { output+=c; }
  void print(const char *s) { output+=s; }
  void print(unsigned int b, int) {
    char s[12];
    std::snprintf(s,sizeof(s),"%X",b);
    output+=s;
  }
};
struct Stream : Print {
  virtual int available()=0;
  virtual int read()=0;
  virtual size_t write(uint8_t)=0;
  virtual void flush()=0;
};
