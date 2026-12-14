// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of IOKit's registry and property tables (kernel/iokit.cpp): a registry made
// from a small tree answers the registry MIG routines as XNU's IOUserClient does.
//   scripts/test-host.sh
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "../../kernel/acm.h"
#include "../../kernel/aks.h"
#include "../../kernel/battery.h"
#include "../../kernel/commpage.h"
#include "../../kernel/gpu.h"
#include "../../kernel/hostlink.h"
#include "../../kernel/identity.h"
#include "../../kernel/iokit.h"
#include "../../kernel/ipc.h"
#include "../../kernel/iosurface.h"
#include "../../kernel/log.h"
#include "../../kernel/mig.h"
#include "../../kernel/path.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

// The rest of the kernel is not part of this unit: the host hooks iokit.cpp links against
// are stubbed here; the shared arena and its lock are the real ones (kernel/shm.cpp), and
// so is path resolution (kernel/path.cpp), which finds the registry.
namespace idroid {

int create_host_thread(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*) { return 0; }

namespace vm {
int map_anon(uint64_t* addr, uint64_t size, uint64_t, uint32_t, int) {
  static uint32_t queues[2][0x10000 / sizeof(uint32_t)];
  static unsigned used;
  if (size != sizeof queues[0] || used == 2) return 1;
  *addr = reinterpret_cast<uint64_t>(queues[used++]);
  return 0;
}
int deallocate(uint64_t, uint64_t) { return 0; }
}  // namespace vm

namespace identity {
unsigned display_scale() { return 2; }
bool mac() { return false; }
const Identity& get() {
  static Identity i;
  return i;
}
}  // namespace identity

namespace proc {
Transfers& transfers() {
  static Transfers t{};
  return t;
}
}  // namespace proc

namespace commpage {
static int time_reads;
uint64_t absolute_time() { ++time_reads; return 0; }
}  // namespace commpage

namespace gpu {
bool available = false, excluded = false;
bool present() { return available; }
bool kept_from(const char* name) { return excluded && !strcmp(name, "cameracaptured"); }
bool kept_from_here() { return false; }
int32_t open(uint32_t) { return 0; }
void close(uint32_t) {}
int32_t method(uint32_t, uint32_t, const std::vector<uint64_t>&, const std::string&, uint64_t,
               std::vector<uint64_t>&, std::vector<uint8_t>&) { return 0; }
uint64_t event_port_open() { return 0; }
int32_t event_method(uint64_t, uint32_t, const std::vector<uint64_t>&, std::vector<uint64_t>&) { return 0; }
bool event_wait(uint64_t, uint64_t, uint32_t) { return true; }
void event_signal(uint64_t, uint64_t) {}
bool present_surface(uint32_t, bool*, uint64_t, uint64_t) { return false; }
}  // namespace gpu

namespace hostlink {
int g_refresh_hz = 60;
static InputSink deliver_input;
void start() {}
void set_input_sink(InputSink sink) { deliver_input = sink; }
void power(bool) {}
void sensor_interval(Sensor, uint32_t) {}
void set_scanout(bool (*)(Picture*), void (*)()) {}
void changed(bool) {}
}  // namespace hostlink

namespace battery {
bool current(Report*, int64_t*) { return false; }
uint64_t add_interest(uint32_t, const uint64_t[8], uint64_t) { return 0; }
}  // namespace battery

namespace wifi {
bool enabled() { return false; }
}  // namespace wifi

namespace iosurface {
bool hold(uint32_t, Props*, void**) { return false; }
void unhold(uint32_t) {}
void cpu_reads(uint32_t) {}
int32_t method(uint32_t, const std::vector<uint64_t>&, const std::string&, const Props*,
               std::vector<uint64_t>&, std::vector<uint8_t>&) { return -1; }
uint64_t trap(uint32_t, const uint64_t*) { return 0; }
}  // namespace iosurface

namespace ipc {
mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  if (name >= 0x4000) {
    if (data) *data = name - 0x4000;
    return mig::Kobj::kIoObject;
  }
  return mig::Kobj::kNone;
}
uint32_t kobject_port(mig::Kobj, uint64_t data) { return 0x4000 + static_cast<uint32_t>(data); }
uint32_t io_object_port(uint32_t node) { return 0x4000 + node; }
uint64_t kernel_send(uint32_t, uint32_t, const uint8_t*, uint32_t, uint64_t) { return 0; }
}  // namespace ipc

}  // namespace idroid

using namespace idroid;

// ---- a small OSSerializeBinary writer, for the registry file ------------------------------
// The format kernel/iokit.cpp reads (tools/fwprep/registry.go writes it): a 0xd3
// signature, then objects whose tag word is the type, the length and, on the last object
// of a collection, the end bit. A number's payload is always 8 bytes (XNU's
// OSSerializeBinary), a symbol's length counts its NUL, and payloads pad to 4.

struct Val {
  enum Kind { kStr, kNum, kBool, kData, kDict, kArr } kind = kStr;
  std::string s;
  uint64_t n = 0;
  bool b = false;
  std::vector<std::pair<std::string, Val>> dict;
  std::vector<Val> arr;
  Val() = default;
  explicit Val(const char* x) : kind(kStr), s(x) {}
  Val(std::string x) : kind(kStr), s(std::move(x)) {}
  Val(uint64_t x) : kind(kNum), n(x) {}
  Val(int x) : kind(kNum), n(static_cast<uint64_t>(x)) {}
  Val(bool x) : kind(kBool), b(x) {}
  static Val data(std::string x) { Val v; v.kind = kData; v.s = std::move(x); return v; }
  static Val dictOf(std::vector<std::pair<std::string, Val>> x) { Val v; v.kind = kDict; v.dict = std::move(x); return v; }
  static Val arrOf(std::vector<Val> x) { Val v; v.kind = kArr; v.arr = std::move(x); return v; }
};

static void put32(std::string& o, uint32_t w) { o.append(reinterpret_cast<const char*>(&w), 4); }
static void putBytes(std::string& o, const char* p, size_t n) {
  o.append(p, n);
  while (o.size() & 3) o.push_back(0);
}

static void encode(const Val& v, bool last, std::string& o) {
  const uint32_t end = last ? 0x80000000u : 0;
  switch (v.kind) {
    case Val::kStr:
      put32(o, 0x09000000u | end | static_cast<uint32_t>(v.s.size()));
      putBytes(o, v.s.data(), v.s.size());
      break;
    case Val::kData:
      put32(o, 0x0a000000u | end | static_cast<uint32_t>(v.s.size()));
      putBytes(o, v.s.data(), v.s.size());
      break;
    case Val::kNum:
      put32(o, 0x04000000u | end | 64);
      o.append(reinterpret_cast<const char*>(&v.n), 8);
      break;
    case Val::kBool:
      put32(o, 0x0b000000u | end | (v.b ? 1u : 0u));
      break;
    case Val::kDict:
      // The last value of a collection carries the end bit, and so does a collection
      // that is itself the last object of its parent (XNU OSSerializeBinary).
      put32(o, 0x01000000u | end | static_cast<uint32_t>(v.dict.size()));
      for (size_t i = 0; i < v.dict.size(); ++i) {
        put32(o, 0x08000000u | static_cast<uint32_t>(v.dict[i].first.size() + 1));
        putBytes(o, v.dict[i].first.c_str(), v.dict[i].first.size() + 1);
        encode(v.dict[i].second, i + 1 == v.dict.size(), o);
      }
      break;
    case Val::kArr:
      put32(o, 0x02000000u | end | static_cast<uint32_t>(v.arr.size()));
      for (size_t i = 0; i < v.arr.size(); ++i) encode(v.arr[i], i + 1 == v.arr.size(), o);
      break;
  }
}

// ---- requests -----------------------------------------------------------------------------

static void putCStr(std::string& o, const char* x) {
  put32(o, 0);
  put32(o, static_cast<uint32_t>(strlen(x) + 1));
  o.append(x, strlen(x) + 1);
  while (o.size() & 3) o.push_back(0);
}

static int32_t ask(uint32_t id, uint32_t kobj_data, const std::string& data, std::string* payload = nullptr,
                   mig::Kobj kind = mig::Kobj::kIoObject) {
  mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.data = reinterpret_cast<const uint8_t*>(data.data());
  rq.data_size = static_cast<uint32_t>(data.size());
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out)) return 0x7fffffff;
  if (payload) payload->assign(out.payload.begin(), out.payload.end());
  return out.ret;
}

static uint32_t u32At(const std::string& s, size_t at) {
  uint32_t v = 0;
  memcpy(&v, s.data() + at, 4);
  return v;
}

static int failures;

static void expect(const char* what, int32_t got, int32_t want) {
  if (got != want) {
    printf("FAIL %s: %#x, want %#x\n", what, static_cast<uint32_t>(got), static_cast<uint32_t>(want));
    ++failures;
  } else {
    printf("ok   %s: %#x\n", what, static_cast<uint32_t>(got));
  }
}

static constexpr int32_t kIOReturnIPCError = static_cast<int32_t>(0xe00002bf);
static constexpr int32_t kIOReturnNoResources = static_cast<int32_t>(0xe00002be);

static Val hid_node(const char* name, int id, int page, int usage) {
  return Val::dictOf({
      {"name", Val(name)},
      {"class", Val("IOHIDEventDriver")},
      {"chain", Val::arrOf({Val("IOHIDEventDriver"), Val("IOHIDEventService"), Val("IOService")})},
      {"id", Val(id)},
      {"planes", Val(1)},
      {"props", Val::dictOf({{"PrimaryUsagePage", Val(page)}, {"PrimaryUsage", Val(usage)}})},
  });
}

static mig::ReplySpec hid_request(uint32_t routine, mig::Kobj kind, uint64_t obj, uint32_t arg = 0) {
  mig::Request rq{};
  rq.id = routine;
  rq.kobj_data = obj;
  rq.data = reinterpret_cast<const uint8_t*>(&arg);
  rq.data_size = sizeof arg;
  if (routine == 2818) {
    rq.nports = 1;
    rq.ports[0] = 42;
  }
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out)) out.ret = 0x7fffffff;
  return out;
}

static uint32_t* open_hid_queue(uint64_t node, uint64_t& conn) {
  auto opened = hid_request(2862, mig::Kobj::kIoObject, node, 0x65737563 /* esuc */);
  if (opened.ret || opened.ports.size() != 1) return nullptr;
  if (ipc::kobject_of(opened.ports[0], &conn) == mig::Kobj::kNone) return nullptr;
  auto mapped = hid_request(2863, mig::Kobj::kIoConnect, conn);
  if (mapped.ret || mapped.payload.size() < 16) return nullptr;
  uint64_t addr;
  memcpy(&addr, mapped.payload.data(), sizeof addr);
  return reinterpret_cast<uint32_t*>(addr);
}

static void test_touch_startup() {
  using Input = hostlink::Input;
  uint64_t pointer_conn, touch_conn;
  const auto* pointer = open_hid_queue(2, pointer_conn);
  if (!pointer || !hostlink::deliver_input || hid_request(2818, mig::Kobj::kIoConnect, pointer_conn).ret) {
    expect("open and arm pointer queue", 0, 1);
    return;
  }
  auto send = [](Input::Kind kind, int source, uint32_t finger, uint32_t phase, uint64_t time_ns = 0) {
    hostlink::deliver_input({.kind = kind, .source = source, .a = finger, .b = phase,
                             .x = .5f, .y = .5f, .time_ns = time_ns});
  };
  auto tap_trackpad = [&](uint64_t down_ns) {
    uint32_t offset = pointer[2];
    send(Input::kTrackpad, 2, 0, 0, down_ns);
    const bool quiet_on_down = pointer[2] == offset;
    send(Input::kTrackpad, 2, 0, 2, down_ns + 50'000'000);
    if (!quiet_on_down) return false;

    // A queue entry has a size word, a 28-byte event header and a 48-byte pointer report.
    // Use the entry size to skip the button child when advancing to the next report.
    constexpr uint32_t kMinReportBytes = 28 + 48;
    constexpr uint32_t kButtonMaskWord = (28 + 40) / sizeof(uint32_t);
    const uint32_t end = pointer[2];
    for (uint32_t mask : {1u, 0u}) {
      if (end - offset < sizeof(uint32_t) + kMinReportBytes) return false;
      const uint32_t* entry = pointer + 3 + offset / sizeof(uint32_t);
      const uint32_t size = entry[0];
      if (size < kMinReportBytes || size % sizeof(uint32_t) || size > end - offset - sizeof(uint32_t))
        return false;
      if (entry[1 + kButtonMaskWord] != mask) return false;
      offset += sizeof(uint32_t) + size;
    }
    return offset == end;
  };

  // Keep the taps a second apart so the second cannot start a tap-and-drag.
  send(Input::kTouch, 1, 1, 0);  // touchscreen exists but isn't open yet
  expect("explicit trackpad tap works before touchscreen opens", tap_trackpad(1'000'000'000), 1);
  const auto* touch = open_hid_queue(3, touch_conn);
  if (!touch) {
    expect("open touchscreen queue", 0, 1);
    return;
  }
  send(Input::kTouch, 1, 0, 0);  // even an open queue is not ready before its notification port
  expect("arm touchscreen queue", hid_request(2818, mig::Kobj::kIoConnect, touch_conn).ret, 0);
  send(Input::kTouch, 1, 0, 1);
  send(Input::kTouch, 1, 0, 2);
  send(Input::kTouch, 1, 1, 3);
  expect("discarded direct downs produce no orphan moves, ups or cancels", touch[2], 0);
  expect("trackpad still emits a left-click after the early touch ends", tap_trackpad(2'000'000'000), 1);
  uint32_t pointer_tail = pointer[2];
  send(Input::kTouch, 1, 0, 0);
  uint32_t touch_down_tail = touch[2];
  send(Input::kTouch, 1, 0, 2);
  expect("ready touchscreen receives both down and up", touch_down_tail != 0 && touch[2] > touch_down_tail, 1);
  expect("ready direct touch does not move the trackpad queue", pointer[2], pointer_tail);

  const uint32_t saved = g_log_mask;
  for (bool trace : {false, true}) {
    g_log_mask = trace ? static_cast<uint32_t>(Log::kFrames) : 0;
    commpage::time_reads = 0;
    for (uint32_t phase : {0u, 1u, 2u}) send(Input::kTouch, 1, 0, phase);
    expect(trace ? "only a move samples arrival time" : "one timestamp per touch event",
           commpage::time_reads, trace ? 4 : 3);
  }
  g_log_mask = saved;
}

// A request that answers with one port: what it names.
static uint64_t ask_port(uint32_t id, mig::Kobj kind, uint64_t kobj_data, const std::string& data = {}) {
  mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.data = reinterpret_cast<const uint8_t*>(data.data());
  rq.data_size = static_cast<uint32_t>(data.size());
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out) || out.ret || out.ports.size() != 1 || out.ports[0] < 0x4000) return ~0ull;
  return out.ports[0] - 0x4000;
}

static void put64(std::string& o, uint64_t w) { o.append(reinterpret_cast<const char*>(&w), 8); }
static void putInband(std::string& o, const void* p, size_t n) {
  put32(o, static_cast<uint32_t>(n));
  if (n) o.append(reinterpret_cast<const char*>(p), n);
  while (o.size() & 3) o.push_back(0);
}

static mig::ReplySpec call_method(uint64_t conn, uint32_t selector, const std::vector<uint64_t>& scalars,
                                  const void* in_data, size_t in_size, uint32_t inband_out,
                                  uint32_t scalar_out = 0, uint64_t ool_addr = 0, uint64_t ool_out = 0) {
  std::string body;
  put32(body, selector);
  put32(body, static_cast<uint32_t>(scalars.size()));
  for (uint64_t s : scalars) put64(body, s);
  putInband(body, in_data, in_size);
  put64(body, 0);  // ool_in
  put64(body, 0);  // ool_in_size
  put32(body, inband_out);
  put32(body, scalar_out);
  put64(body, ool_addr);
  put64(body, ool_out);

  mig::Request rq{};
  rq.id = 2865;
  rq.kobj_data = conn;
  rq.body = reinterpret_cast<const uint8_t*>(body.data());
  rq.size = static_cast<uint32_t>(24 + body.size());
  rq.data = reinterpret_cast<const uint8_t*>(body.data());
  rq.data_size = static_cast<uint32_t>(body.size());
  mig::ReplySpec out;
  if (!iokit::serve(mig::Kobj::kIoConnect, rq, out)) out.ret = 0x7fffffff;
  return out;
}

static void test_acm_and_aks_dispatch() {
  constexpr int32_t kNoSpace = static_cast<int32_t>(0xe00002db);
  constexpr int32_t kUnsupported = static_cast<int32_t>(0xe00002c7);

  auto find_and_open = [](const char* cls) -> uint64_t {
    std::string match, type;
    putCStr(match, (std::string("<dict><key>IOProviderClass</key><string>") + cls + "</string></dict>").c_str());
    put32(type, 0);
    const uint64_t svc = ask_port(2873, mig::Kobj::kIoObject, 0, match);  // io_service_get_matching_service
    if (svc == ~0ull) return ~0ull;
    return ask_port(2862, mig::Kobj::kIoObject, svc, type);  // io_service_open_extended
  };

  // 1. AppleCredentialManager auto-published under IOResources
  const uint64_t acm_conn = find_and_open("AppleCredentialManager");
  expect("AppleCredentialManager published and opened", acm_conn != ~0ull, 1);
  if (acm_conn == ~0ull) return;

  // Selector 2: kext log level = 0
  auto log_rep = call_method(acm_conn, 2, {}, nullptr, 0, 0, 1);
  expect("ACM selector 2 log level succeeds", log_rep.ret, 0);

  // Command 0x24: ContextCreate (21 bytes) + undersized capacity rejection
  const uint8_t create_cmd[8] = {'D', 'R', 'C', 'S', 0x24, 0, 0, 2};
  expect("ACM 0x24 short output returns kIOReturnNoSpace",
         call_method(acm_conn, 0, {}, create_cmd, sizeof create_cmd, 20).ret, kNoSpace);
  auto ctx_rep = call_method(acm_conn, 0, {}, create_cmd, sizeof create_cmd, 64);
  expect("ACM 0x24 succeeds", ctx_rep.ret, 0);
  uint32_t ctx_len = 0;
  if (ctx_rep.payload.size() >= 4) memcpy(&ctx_len, ctx_rep.payload.data(), 4);
  expect("ACM 0x24 returns 21 bytes", static_cast<int32_t>(ctx_len), 21);

  // Commands 0x12 and 0x25: CreateWithExternalForm
  uint8_t ext_cmd[24] = {'D', 'R', 'C', 'S', 0x25, 0, 0, 2};
  if (ctx_len == 21 && ctx_rep.payload.size() >= 25) memcpy(ext_cmd + 8, ctx_rep.payload.data() + 4, 16);
  expect("ACM 0x25 short output returns kIOReturnNoSpace",
         call_method(acm_conn, 0, {}, ext_cmd, sizeof ext_cmd, 8).ret, kNoSpace);
  auto ext25 = call_method(acm_conn, 0, {}, ext_cmd, sizeof ext_cmd, 32);
  uint32_t ext25_len = 0, ext25_valid = 0;
  if (ext25.payload.size() >= 8) {
    memcpy(&ext25_len, ext25.payload.data(), 4);
    memcpy(&ext25_valid, ext25.payload.data() + 4, 4);
  }
  expect("ACM 0x25 returns 9 bytes with valid=1", ext25.ret == 0 && ext25_len == 9 && ext25_valid == 1, 1);

  ext_cmd[4] = 0x12;
  auto ext12 = call_method(acm_conn, 0, {}, ext_cmd, sizeof ext_cmd, 16);
  uint32_t ext12_len = 0, ext12_valid = 0;
  if (ext12.payload.size() >= 8) {
    memcpy(&ext12_len, ext12.payload.data(), 4);
    memcpy(&ext12_valid, ext12.payload.data() + 4, 4);
  }
  expect("ACM 0x12 returns 5 bytes with valid=1", ext12.ret == 0 && ext12_len == 5 && ext12_valid == 1, 1);

  // Commands 0x19 / 0x29: undersized capacity (<4) returns kIOReturnNoSpace; >=4 returns 4 zero bytes
  const uint8_t var_cmd[12] = {'D', 'R', 'C', 'S', 0x19, 0, 0, 2, 0, 0, 0, 0};
  expect("ACM 0x19 with 3-byte output returns kIOReturnNoSpace",
         call_method(acm_conn, 0, {}, var_cmd, sizeof var_cmd, 3).ret, kNoSpace);
  auto var_ok = call_method(acm_conn, 0, {}, var_cmd, sizeof var_cmd, 4);
  uint32_t var_len = 0;
  if (var_ok.payload.size() >= 4) memcpy(&var_len, var_ok.payload.data(), 4);
  expect("ACM 0x19 with 4-byte output returns 4 bytes", var_ok.ret == 0 && var_len == 4, 1);

  // Command 0x20: VerifyAclConstraintForOperation (DER true -> satisfied; passcode dict -> unsatisfied)
  auto make_acl_cmd = [](const std::vector<uint8_t>& c) {
    std::vector<uint8_t> v = {'D', 'R', 'C', 'S', 0x20, 0, 0, 2};
    v.resize(24, 0x11);
    auto u32 = [&](uint32_t w) {
      const uint8_t* p = reinterpret_cast<const uint8_t*>(&w);
      v.insert(v.end(), p, p + 4);
    };
    u32(static_cast<uint32_t>(c.size()));
    v.insert(v.end(), c.begin(), c.end());
    u32(2);
    v.push_back('o');
    v.push_back('e');
    v.push_back(1);  // preflight
    u32(0);          // max_age
    u32(0);          // params
    return v;
  };
  const auto acl_true_cmd = make_acl_cmd({0x01, 0x01, 0xff});
  auto acl_sat = call_method(acm_conn, 0, {}, acl_true_cmd.data(), acl_true_cmd.size(), 64);
  uint32_t sat_len = 0, sat_verdict = 0;
  if (acl_sat.payload.size() >= 8) {
    memcpy(&sat_len, acl_sat.payload.data(), 4);
    memcpy(&sat_verdict, acl_sat.payload.data() + 4, 4);
  }
  expect("ACM 0x20 DER true returns 24-byte satisfied reply",
         acl_sat.ret == 0 && sat_len == 24 && sat_verdict == 1, 1);

  const auto acl_cup_cmd = make_acl_cmd({0x31, 0x0a, 0x30, 0x08, 0x0c, 0x03, 'c', 'u', 'p', 0x01, 0x01, 0xff});
  auto acl_unsat = call_method(acm_conn, 0, {}, acl_cup_cmd.data(), acl_cup_cmd.size(), 64);
  uint32_t unsat_len = 0, unsat_verdict = 1, unsat_type = 0;
  if (acl_unsat.payload.size() >= 12) {
    memcpy(&unsat_len, acl_unsat.payload.data(), 4);
    memcpy(&unsat_verdict, acl_unsat.payload.data() + 4, 4);
    memcpy(&unsat_type, acl_unsat.payload.data() + 8, 4);
  }
  expect("ACM 0x20 passcode constraint returns 24-byte unsatisfied passcode reply",
         acl_unsat.ret == 0 && unsat_len == 24 && unsat_verdict == 0 && unsat_type == 1, 1);

  // Verify credential privacy: ACM 0x05 payload must never appear in --log missing output.
  {
    int pfd[2] = {-1, -1};
    if (pipe(pfd) == 0 && dup2(pfd[1], kLogFd) >= 0) {
      close(pfd[1]);
      const uint32_t saved_mask = g_log_mask;
      g_log_mask = static_cast<uint32_t>(Log::kMissing);
      std::vector<uint8_t> cred_cmd = {'D', 'R', 'C', 'S', 0x05, 0, 0, 2};
      cred_cmd.resize(24, 0x22);
      const char marker[] = "SECRET_CRED_MARKER";
      cred_cmd.insert(cred_cmd.end(), marker, marker + sizeof marker - 1);
      auto cred_rep = call_method(acm_conn, 0, {}, cred_cmd.data(), cred_cmd.size(), 0);
      g_log_mask = saved_mask;
      close(kLogFd);
      char logbuf[4096] = {};
      ssize_t n = read(pfd[0], logbuf, sizeof logbuf - 1);
      close(pfd[0]);
      std::string logged(logbuf, n > 0 ? static_cast<size_t>(n) : 0);
      expect("ACM 0x05 succeeds", cred_rep.ret, 0);
      expect("ACM 0x05 raw credential bytes excluded from --log missing",
             logged.find("SECRET_CRED_MARKER") == std::string::npos &&
                 logged.find("53 45 43 52 45 54") == std::string::npos &&
                 logged.find("ACM command 0x5") != std::string::npos,
             1);
    }
  }

  // 2. AppleKeyStore selector 43 dispatch (inband + OOL guest buffer)
  const uint64_t aks_conn = find_and_open("AppleKeyStore");
  expect("AppleKeyStore opened", aks_conn != ~0ull, 1);
  if (aks_conn == ~0ull) return;

  using namespace aks;
  auto der_s = [](const char* s) { std::vector<uint8_t> v; write_utf8(v, s); return v; };
  auto der_i = [](int64_t n) { std::vector<uint8_t> v; write_int(v, n); return v; };
  auto der_o = [](const uint8_t* p, size_t n) { std::vector<uint8_t> v; write_octet(v, p, n); return v; };
  auto der_d = [](std::vector<std::pair<const char*, std::vector<uint8_t>>> kvs) {
    std::vector<std::vector<uint8_t>> es;
    for (const auto& kv : kvs) es.push_back(make_dict_entry(kv.first, kv.second.data(), kv.second.size()));
    std::vector<uint8_t> out;
    write_dict(out, std::move(es));
    return out;
  };
  const auto ed = der_d({{"acl", der_d({{"dacl", {0x01, 0x01, 0xff}}})}});
  const auto create_in = der_d({{"o", der_s("oc")}, {"bc", der_i(10)}, {"kt", der_i(0)}, {"ed", ed}});

  // Undersized inband output returns kIOReturnNoSpace
  expect("AKS selector 43 short inband returns kIOReturnNoSpace",
         call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 8).ret, kNoSpace);

  // Inband create + OOL encrypt + OOL decrypt round-trip (libaks uses 32 KiB OOL output)
  auto c_rep = call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024);
  expect("AKS selector 43 inband create succeeds", c_rep.ret, 0);
  uint32_t blob_len = 0;
  if (c_rep.payload.size() >= 4) memcpy(&blob_len, c_rep.payload.data(), 4);
  if (c_rep.ret != 0 || 4 + blob_len > c_rep.payload.size()) {
    expect("AKS selector 43 create payload well-formed", 0, 1);
    return;
  }
  std::vector<uint8_t> blob(c_rep.payload.begin() + 4, c_rep.payload.begin() + 4 + blob_len);

  void* ool = mmap(reinterpret_cast<void*>(0x200000000ull), 0x8000, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (ool != MAP_FAILED && vm::range_in_guest(reinterpret_cast<uint64_t>(ool), 0x8000)) {
    const uint8_t secret[] = "BITWARDEN_BULK_KEY_32BYTES_TEST!";
    const auto enc_in = der_d({{"o", der_s("oe")}, {"rk", blob}, {"d", der_o(secret, 32)}});
    auto e_rep = call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 0, 0,
                             reinterpret_cast<uint64_t>(ool), 0x8000);
    uint64_t e_ool_len = 0;
    if (e_rep.payload.size() >= 16) memcpy(&e_ool_len, e_rep.payload.data() + e_rep.payload.size() - 8, 8);
    expect("AKS selector 43 OOL encrypt succeeds", e_rep.ret == 0 && e_ool_len > 32, 1);

    std::vector<uint8_t> cipher(static_cast<uint8_t*>(ool), static_cast<uint8_t*>(ool) + e_ool_len);
    const auto dec_in = der_d({{"o", der_s("od")}, {"rk", blob}, {"d", cipher}});
    auto d_rep = call_method(aks_conn, 43, {0}, dec_in.data(), dec_in.size(), 0, 0,
                             reinterpret_cast<uint64_t>(ool), 0x8000);
    uint64_t d_ool_len = 0;
    if (d_rep.payload.size() >= 16) memcpy(&d_ool_len, d_rep.payload.data() + d_rep.payload.size() - 8, 8);
    DerView plain;
    expect("AKS selector 43 OOL decrypt recovers exact plaintext",
           d_rep.ret == 0 &&
               read_exact_tlv({static_cast<uint8_t*>(ool), static_cast<size_t>(d_ool_len)}, kTagOctet, plain) &&
               plain.len == 32 && memcmp(plain.data, secret, 32) == 0,
           1);
    munmap(ool, 0x8000);
  }

  // Unknown AKS selector 43 op returns kIOReturnUnsupported
  const auto bad_op = der_d({{"o", der_s("osgn")}});
  expect("AKS selector 43 unknown op returns kIOReturnUnsupported",
         call_method(aks_conn, 43, {0}, bad_op.data(), bad_op.size(), 256).ret, kUnsupported);
}

// Threads that look services up and open them all at once, from the process's first call on, which
// loads the registry: each gets its own iterator and its own connection, to the service it asked for.
static constexpr int kThreads = 8, kRounds = 4000;
static std::atomic<int> g_ready{0}, g_wrong_match{0}, g_wrong_connection{0};
static void* use_services(void* arg) {
  const uint64_t node = reinterpret_cast<uintptr_t>(arg) & 1;  // the root or the service
  std::string match, type;
  putCStr(match, "<dict><key>IOProviderClass</key><string>TestService</string></dict>");
  put32(type, 0);
  g_ready.fetch_add(1);
  while (g_ready.load() < kThreads) {}
  for (int i = 0; i < kRounds; ++i) {
    const uint64_t iter = ask_port(2804, mig::Kobj::kIoObject, 0, match);  // io_service_get_matching_services
    if (ask_port(2802, mig::Kobj::kIoIterator, iter) != 1) ++g_wrong_match;  // io_iterator_next
    const uint64_t conn = ask_port(2862, mig::Kobj::kIoObject, node, type);  // io_service_open_extended
    if (ask_port(2817, mig::Kobj::kIoConnect, conn) != node) ++g_wrong_connection;  // io_connect_get_service
  }
  return nullptr;
}

int main() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root[path::kMax];
  snprintf(root, sizeof root, "%s/iokittest.XXXXXX", tmp);
  if (!mkdtemp(root)) {
    perror("mkdtemp");
    return 2;
  }
  char dir[path::kMax], file[path::kMax];
  snprintf(dir, sizeof dir, "%s/System/Library/Caches/idroid", root);
  std::string mk = std::string("mkdir -p ") + dir;
  if (system(mk.c_str()) != 0) {
    fprintf(stderr, "mkdir -p failed\n");
    return 2;
  }
  snprintf(file, sizeof file, "%s/registry.bin", dir);

  // A property fixture, the two desktop HID services and the Camera2 bridge, in registry iterator order.
  Val service = Val::dictOf({
      {"name", Val("chosen")},
      {"class", Val("TestService")},
      {"chain", Val::arrOf({Val("TestService"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(2)},
      {"planes", Val(1)},
      {"props", Val::dictOf({
          {"display-scale", Val::data(std::string("\x03\0\0\0", 4))},
          {"Numeric", Val(100)},
          {"Flag", Val(true)},
          {"Text", Val("hello")},
          {"Blob", Val::data(std::string("\x01\x02", 2))},
      })},
      {"children", Val::arrOf({})},
  });
  Val camera = Val::dictOf({
      {"name", Val("iDroidCamera")}, {"class", Val("AppleCamera")}, {"id", Val(5)},
      {"chain", Val::arrOf({Val("AppleCamera"), Val("IOService")})},
  });
  Val resources = Val::dictOf({
      {"name", Val("IOResources")}, {"class", Val("IOResources")}, {"id", Val(6)},
      {"planes", Val(1)},
      {"chain", Val::arrOf({Val("IOResources"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
  });
  Val keystore = Val::dictOf({
      {"name", Val("AppleKeyStore")}, {"class", Val("AppleKeyStore")}, {"id", Val(7)},
      {"planes", Val(1)},
      {"chain", Val::arrOf({Val("AppleKeyStore"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
  });
  Val rootVal = Val::dictOf({
      {"name", Val("Root")},
      {"class", Val("IORegistryEntry")},
      {"chain", Val::arrOf({Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(1)},
      {"planes", Val(3)},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({service, hid_node("pointer", 3, 1, 2), hid_node("touchscreen", 4, 0xD, 4), camera, resources, keystore})},
  });
  std::string registry = std::string("\xd3\x00\x00\x00", 4);
  encode(rootVal, true, registry);
  if (FILE* f = fopen(file, "wb")) {
    fwrite(registry.data(), 1, registry.size(), f);
    fclose(f);
  } else {
    fprintf(stderr, "cannot write %s\n", file);
    return 2;
  }

  shm::init();
  iokit::init();
  path::set_root(root);

  // The registry loads once per process. Check the camera's class chain on
  // separate boots, including a GPU available only to wallpaper providers.
  std::string cameraClass;
  putCStr(cameraClass, "AppleCamera");
  constexpr int32_t notFound = static_cast<int32_t>(0xe00002f0);
  for (bool excluded : {false, true}) {
    pid_t child = fork();
    if (child == 0) {
      gpu::available = true;
      gpu::excluded = excluded;
      _exit(ask(2860, 0, cameraClass) == (excluded ? notFound : 0) ? 0 : 1);
    }
    int status = 0;
    expect(excluded ? "camera excluded" : "camera accelerated",
           child > 0 && waitpid(child, &status, 0) == child && status == 0, 1);
  }

  // Run before the parent's first IOKit call so these threads race on load().
  pthread_t threads[kThreads];
  for (int i = 0; i < kThreads; ++i)
    pthread_create(&threads[i], nullptr, use_services, reinterpret_cast<void*>(static_cast<uintptr_t>(i)));
  for (pthread_t t : threads) pthread_join(t, nullptr);
  expect("threads at once: matches of another's iterator", g_wrong_match.load(), 0);
  expect("threads at once: connections to another's service", g_wrong_connection.load(), 0);

  expect("camera without GPU", ask(2860, 0, cameraClass), notFound);

  std::string payload;
  // io_registry_entry_get_property_bytes (2812): a bool is "Yes"/"No", as XNU's
  // is_io_registry_entry_get_property_bytes makes it; a missing property is
  // kIOReturnNoResources; a buffer too small is kIOReturnIPCError, with nothing copied.
  std::string flag;
  putCStr(flag, "Flag");
  put32(flag, 16);
  expect("get_property_bytes bool", ask(2812, 1, flag, &payload), 0);
  if (payload.size() < 4 || u32At(payload, 0) != 4 || payload.substr(4, 4) != std::string("Yes\0", 4)) {
    printf("FAIL get_property_bytes bool: the payload is not Yes\\0\n");
    ++failures;
  }
  std::string scale;
  putCStr(scale, "display-scale");
  put32(scale, 4);
  expect("chosen display-scale", ask(2812, 1, scale, &payload), 0);
  if (payload.size() < 8 || u32At(payload, 0) != 4 || u32At(payload, 4) != 2) {
    printf("FAIL chosen display-scale: expected 2x\n");
    ++failures;
  }
  std::string miss;
  putCStr(miss, "Missing");
  put32(miss, 16);
  expect("get_property_bytes missing", ask(2812, 1, miss), kIOReturnNoResources);
  std::string text;
  putCStr(text, "Text");
  put32(text, 2);
  expect("get_property_bytes short buffer", ask(2812, 1, text), kIOReturnIPCError);

  test_touch_startup();
  test_acm_and_aks_dispatch();

  std::string rm = std::string("rm -rf ") + root;
  system(rm.c_str());

  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
