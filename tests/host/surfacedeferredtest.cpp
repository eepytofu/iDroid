// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of gpu-host's deferred IOSurface cache helpers: feature negotiation,
// memfd SEEK_DATA hole detection, Dekker write-lock state flag, explicit Metal blit
// synchronize scanning, surface_lock planning, release/park invariants, and LRU accounting.
//   scripts/test-host.sh
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/memfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../../gpu/host/surface_deferred.hpp"
#include "../../kernel/gpu_link.h"

namespace {

using namespace idroid;

constexpr uint64_t kDeferredBit = uint64_t{1} << 19;
constexpr uint64_t kDeferredAskBit = uint64_t{1} << 30;
constexpr uint64_t kPage = 0x4000;

int failures;

void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

void test_negotiation() {
  check(!surface_deferred_can_negotiate(false, kDeferredBit, kDeferredBit, kDeferredAskBit), "off if not in-place");
  check(!surface_deferred_can_negotiate(true, 0, kDeferredBit, kDeferredAskBit), "off if not offered");
  check(surface_deferred_can_negotiate(true, kDeferredBit, kDeferredBit, kDeferredAskBit), "on without ASK");
  check(!surface_deferred_can_negotiate(true, kDeferredBit | kDeferredAskBit, kDeferredBit, kDeferredAskBit), "off with ASK");
  check(surface_deferred_enabled(true, kDeferredBit, kDeferredBit, kDeferredBit, kDeferredAskBit), "enabled when taken");
  check(!surface_deferred_enabled(true, kDeferredBit, 0, kDeferredBit, kDeferredAskBit), "off if not taken");
  check(!surface_deferred_enabled(true, kDeferredBit | kDeferredAskBit, kDeferredBit, kDeferredBit, kDeferredAskBit),
        "off if host offered ASK");
}

void test_memfd_fresh_detection() {
  const uint64_t ram_size = 16 * kPage;
  int fd = static_cast<int>(syscall(SYS_memfd_create, "idroid-surf-test", MFD_CLOEXEC));
  check(fd >= 0 && ftruncate(fd, static_cast<off_t>(ram_size)) == 0, "memfd_create + ftruncate");
  if (fd < 0) return;

  check(!surface_ram_range_fresh(-1, kPage, kPage, ram_size) && !surface_ram_range_fresh(fd, kPage, 0, ram_size) &&
            !surface_ram_range_fresh(fd, ram_size, kPage, ram_size) &&
            !surface_ram_range_fresh(fd, ram_size - kPage, 2 * kPage, ram_size),
        "invalid/out-of-bounds ranges are never fresh");

  const uint64_t surf_state = 2 * kPage, surf_pixels = 3 * kPage, surf_len = 4 * kPage;
  check(surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size), "fresh memfd pixel range is untouched");

  void* map = mmap(nullptr, ram_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  check(map != MAP_FAILED, "mmap of surface RAM succeeds");
  if (map == MAP_FAILED) { close(fd); return; }
  auto* bytes = static_cast<uint8_t*>(map);
  auto punch = [&](uint64_t off, uint64_t len) {
    return fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, static_cast<off_t>(off), static_cast<off_t>(len)) == 0;
  };
  bytes[surf_state] = 1;
  bytes[surf_state + kPage - 1] = 2;
  bytes[surf_pixels + surf_len] = 3;
  check(surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size), "adjacent pages leave pixel range fresh");

  // Dekker write-lock flag (kStatePage - 16) blocks deferral even before pixels are touched.
  const uint64_t back = gpulink::kSurfaceWriteLockedBackOffset;
  check(surface_ram_write_locked(nullptr, surf_pixels, ram_size, back) &&
            surface_ram_write_locked(bytes, 0, ram_size, back) &&
            surface_ram_write_locked(bytes, surf_pixels, surf_pixels - 1, back),
        "invalid write-lock bounds fail safe");
  check(!surface_ram_write_locked(bytes, surf_pixels, ram_size, back), "fresh surface not write-locked");
  __atomic_store_n(reinterpret_cast<uint32_t*>(bytes + surf_pixels - back), 1u, __ATOMIC_SEQ_CST);
  check(surface_ram_write_locked(bytes, surf_pixels, ram_size, back) &&
            surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "write lock before pixel write sets flag while pixels stay hole-filled");
  check(punch(surf_state, kPage + surf_len) && !surface_ram_write_locked(bytes, surf_pixels, ram_size, back),
        "hole punch clears write-lock flag on recycle");

  bytes[surf_pixels] = 0x5a;
  check(!surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size), "start byte taints range");
  check(punch(surf_state, kPage + surf_len) && surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "hole punch makes recycled range fresh even with trailing data");
  bytes[surf_pixels + surf_len - 1] = 0x7f;
  check(!surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size), "last byte taints range");
  check(punch(surf_pixels, surf_len), "hole punch clears pixel range");
  bytes[surf_pixels + 2 * kPage + 123] = 0x11;
  check(!surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size), "middle byte taints range");

  munmap(map, ram_size);
  close(fd);
}

void test_lock_plan_truth_table() {
  struct Case {
    bool unattached, written, pending, ro;
    bool fast, attach, wait, dl, gen;
    const char* name;
  };
  const Case cases[] = {
      {false, false, false, true,  true,  false, false, false, false, "attached clean ro fast"},
      {false, false, false, false, true,  false, false, false, true,  "attached clean rw fast+gen"},
      {false, true,  true,  true,  false, false, true,  true,  false, "attached dirty ro wait+dl"},
      {false, true,  false, false, false, false, false, true,  true,  "attached dirty rw dl+gen"},
      {true,  false, false, true,  true,  false, false, false, false, "unattached unwritten ro fast"},
      {true,  false, false, false, false, true,  false, false, true,  "unattached unwritten rw attach+gen"},
      {true,  true,  false, true,  false, true,  false, true,  false, "unattached written ro attach+dl"},
      {true,  true,  true,  false, false, true,  true,  true,  true,  "unattached written rw full"},
      {true,  false, true,  true,  false, true,  true,  false, false, "unattached pending ro wait+attach"},
  };
  for (const auto& c : cases) {
    const auto p = plan_surface_lock(c.unattached, c.written, c.pending, c.ro);
    check(p.fast_path == c.fast && p.need_attach == c.attach && p.need_wait_writes == c.wait &&
              p.need_download == c.dl && p.bump_gen == c.gen,
          c.name);
  }
}

void test_release_and_park_policy() {
  using P = SurfaceReleasePlan;
  check(plan_surface_release(false, true, false, false, true, false) == P::kAttachAndRelease &&
            plan_surface_release(false, true, false, false, false, true) == P::kAttachAndRelease,
        "live unattached GPU-written or pending-writes block attaches before release");
  check(plan_surface_release(true, true, false, false, true, true) == P::kReleaseUnheld &&
            plan_surface_release(true, false, false, false, true, false) == P::kReleaseUnheld,
        "gone blocks release unheld without attach");
  check(plan_surface_release(false, true, false, false, false, false) == P::kReleaseNormal &&
            plan_surface_release(false, true, true, false, true, false) == P::kReleaseNormal &&
            plan_surface_release(false, true, false, true, true, false) == P::kReleaseNormal,
        "unwritten, attached, or unanswered-ATTACH blocks release directly");

  check(should_park_surface_on_drop(false, true, false, false, false, true, false, 4ull << 20),
        "live GPU-written unattached block within cap parks");
  check(!should_park_surface_on_drop(true, true, false, false, false, true, false, 4ull << 20) &&
            !should_park_surface_on_drop(false, true, false, false, false, false, false, 4ull << 20) &&
            !should_park_surface_on_drop(false, true, true, false, false, true, false, 4ull << 20) &&
            !should_park_surface_on_drop(false, true, false, false, true, true, false, 4ull << 20) &&
            !should_park_surface_on_drop(false, true, false, false, false, true, false, kSurfaceMaxParkedBytes + kPage),
        "gone, unwritten, attached, syncing, or oversized blocks do not park");
}

void test_sync_op_detection() {
  auto add = [](std::vector<uint8_t>& buf, uint16_t tag, uint64_t w0, uint32_t w2, size_t body_len) {
    const size_t at = buf.size();
    const uint32_t total = static_cast<uint32_t>(kSurfOpHdr + body_len);
    buf.resize(at + total, 0);
    memcpy(buf.data() + at, &tag, 2);
    memcpy(buf.data() + at + 4, &total, 4);
    if (body_len >= 8) memcpy(buf.data() + at + kSurfOpHdr, &w0, 8);
    if (body_len == kSurfOpUseLen) memcpy(buf.data() + at + kSurfOpHdr + 16, &w2, 4);
    else if (body_len == kSurfOpSyncResLen) memcpy(buf.data() + at + kSurfOpHdr + 8, &w2, 4);
  };
  std::vector<uint8_t> ops;
  std::vector<std::pair<uint64_t, bool>> out;
  add(ops, kSurfOpSurfaceUse, 0x40000, kSurfUseWrites, kSurfOpUseLen);
  add(ops, kSurfOpSurfaceUse, 0x40000, kSurfUseWrites, kSurfOpUseLen);
  add(ops, kSurfOpSurfaceUse, 0x50000, 0, kSurfOpUseLen);
  add(ops, kSurfOpSurfaceUse, 0x60000, 0, kSurfOpUseLen);
  add(ops, kSurfOpSurfaceUse, 0x60000, kSurfUseWrites, kSurfOpUseLen);
  add(ops, kSurfOpBeginBlit, 0, 0, 0);
  add(ops, kSurfOpBlitSyncResource, 0x101, kSurfBlitResourceTexture, kSurfOpSyncResLen);
  check(collect_cb_sync_surface_blocks(ops.data(), ops.size(), out) && out.size() == 3 &&
            out[0] == std::pair<uint64_t, bool>{0x40000, true} &&
            out[1] == std::pair<uint64_t, bool>{0x50000, false} &&
            out[2] == std::pair<uint64_t, bool>{0x60000, true},
        "synchronizeResource(texture) collects unique surface blocks and merges writes flags");

  ops.clear();
  add(ops, kSurfOpSurfaceUse, 0x70000, kSurfUseWrites, kSurfOpUseLen);
  add(ops, kSurfOpBeginBlit, 0, 0, 0);
  add(ops, kSurfOpBlitSyncTexture, 0x202, 0, kSurfOpSyncTexLen);
  check(collect_cb_sync_surface_blocks(ops.data(), ops.size(), out) && out.size() == 1 &&
            out[0] == std::pair<uint64_t, bool>{0x70000, true},
        "synchronizeTexture collects written surface blocks");

  ops.clear();
  add(ops, kSurfOpSurfaceUse, 0x90000, 0, kSurfOpUseLen);
  add(ops, kSurfOpBeginBlit, 0, 0, 0);
  add(ops, kSurfOpBlitSyncResource, 0x404, kSurfBlitResourceTexture, kSurfOpSyncResLen);
  check(collect_cb_sync_surface_blocks(ops.data(), ops.size(), out) && out.size() == 1 &&
            out[0] == std::pair<uint64_t, bool>{0x90000, false},
        "standalone CB2 synchronizeResource with flags == 0 returns (block_offset, false)");
  ops.clear();
  add(ops, kSurfOpSurfaceUse, 0x98000, 0, kSurfOpUseLen);
  add(ops, kSurfOpBeginBlit, 0, 0, 0);
  add(ops, kSurfOpBlitSyncTexture, 0x505, 0, kSurfOpSyncTexLen);
  check(collect_cb_sync_surface_blocks(ops.data(), ops.size(), out) && out.size() == 1 &&
            out[0] == std::pair<uint64_t, bool>{0x98000, false},
        "standalone CB2 synchronizeTexture with flags == 0 returns (block_offset, false)");

  ops.clear();
  add(ops, kSurfOpSurfaceUse, 0x80000, kSurfUseWrites, kSurfOpUseLen);
  add(ops, kSurfOpBeginBlit, 0, 0, 0);
  add(ops, kSurfOpBlitSyncResource, 0x303, 1, kSurfOpSyncResLen);
  add(ops, kSurfOpBlitSyncResource, 0, kSurfBlitResourceTexture, kSurfOpSyncResLen);
  check(!collect_cb_sync_surface_blocks(ops.data(), ops.size(), out) && out.empty(),
        "buffer or nil synchronizeResource is ignored");
  ops.clear();
  add(ops, kSurfOpBeginBlit, 0, 0, 0);
  add(ops, kSurfOpBlitSyncTexture, 0x606, 0, kSurfOpSyncTexLen);
  check(!collect_cb_sync_surface_blocks(ops.data(), ops.size(), out) && out.empty(),
        "CB without surface use exits before encoder");

  // Bounds safety: sub-header/truncated op_bytes, unaligned from, split header, UINT64_MAX wraparound.
  std::vector<uint8_t> short_hdr(kSurfOpHdr - 1, 0), truncated;
  add(truncated, kSurfOpSurfaceUse, 0xa0000, 0, kSurfOpUseLen);
  add(truncated, kSurfOpBeginBlit, 0, 0, 0);
  add(truncated, kSurfOpBlitSyncTexture, 0x707, 0, kSurfOpSyncTexLen);
  truncated.resize(truncated.size() - 4);
  check(!collect_cb_sync_surface_blocks(nullptr, 16, out) &&
            !collect_cb_sync_surface_blocks(short_hdr.data(), short_hdr.size(), out) &&
            !collect_cb_sync_surface_blocks(short_hdr.data(), 0, out) &&
            !collect_cb_sync_surface_blocks(truncated.data(), truncated.size(), out) && out.empty(),
        "null, sub-header, or truncated op_bytes stop safely");

  std::vector<uint8_t> ring(64, 0), split_ring(60, 0);
  const uint32_t hdr[2] = {100u, 16u}, hi_hdr[2] = {77u, 8u};
  memcpy(ring.data(), hdr, sizeof hdr);
  const uint64_t hi_from = UINT64_MAX - 15, hi_to = hi_from + 8;  // 0xfffffffffffffff0..f8
  memcpy(ring.data() + (hi_from % ring.size()), hi_hdr, sizeof hi_hdr);
  uint32_t words[2] = {};
  check(read_sync_ring_words(ring.data(), ring.size(), 0, 16, words) && words[0] == 100u && words[1] == 16u,
        "aligned ring record within bounds succeeds");
  check(!read_sync_ring_words(ring.data(), ring.size(), 4, 20, words) &&
            !read_sync_ring_words(ring.data(), ring.size(), 1, 24, words),
        "unaligned from offset is rejected");
  check(!read_sync_ring_words(ring.data(), ring.size(), UINT64_MAX - 3, UINT64_MAX, words) &&
            !read_sync_ring_words(ring.data(), ring.size(), UINT64_MAX - 7, UINT64_MAX, words),
        "near-UINT64_MAX range smaller than header does not wrap around");
  check(read_sync_ring_words(ring.data(), ring.size(), hi_from, hi_to, words) && words[1] == 8u &&
            !read_sync_ring_words(ring.data(), ring.size(), hi_from + words[1], hi_to, words),
        "8-byte record right below UINT64_MAX advances and terminates without wraparound");
  check(!read_sync_ring_words(split_ring.data(), split_ring.size(), 56, 72, words),
        "split header at end of ring buffer stops before out-of-bounds memcpy");
}

void test_park_budget_lru() {
  SurfaceParkBudget b;
  check(!b.over_cap(), "empty park is within cap");
  uint64_t prev = 0;
  bool mono = true;
  for (size_t i = 0; i < kSurfaceMaxParkedBlocks; ++i) {
    const uint64_t order = b.park(1ull << 20);
    mono &= (order > prev);
    prev = order;
  }
  check(mono && b.count == kSurfaceMaxParkedBlocks && b.bytes == (kSurfaceMaxParkedBlocks << 20) && !b.over_cap(),
        "monotonic park order up to kSurfaceMaxParkedBlocks stays within cap");
  b.park(1ull << 20);
  check(b.over_cap(), "exceeding block count triggers over_cap");
  b.unpark(1ull << 20);
  check(!b.over_cap(), "evicting one block restores count cap");

  SurfaceParkBudget bb;
  bb.park(kSurfaceMaxParkedBytes);
  check(!bb.over_cap(), "exactly kSurfaceMaxParkedBytes stays within cap");
  bb.park(kPage);
  check(bb.over_cap(), "exceeding byte cap triggers over_cap");
  bb.unpark(kSurfaceMaxParkedBytes);
  check(!bb.over_cap() && bb.count == 1 && bb.bytes == kPage, "evicting oldest large block restores byte cap");
}

}  // namespace

int main() {
  test_negotiation();
  test_memfd_fresh_detection();
  test_lock_plan_truth_table();
  test_release_and_park_policy();
  test_sync_op_detection();
  test_park_budget_lru();
  if (failures) { fprintf(stderr, "%d failed\n", failures); return 1; }
  printf("all passed\n");
  return 0;
}
