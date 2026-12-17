// SPDX-License-Identifier: GPL-3.0-or-later

// Policy and hole-detection helpers for deferred IOSurface device caches
// (RGFX_FEATURE_SURFACE_DEFERRED).
#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <unistd.h>
#include <utility>
#include <vector>

namespace idroid {

// Bounded LRU park for GPU-written deferred blocks dropped before surface_gone.
constexpr size_t kSurfaceMaxParkedBlocks = 16;
constexpr uint64_t kSurfaceMaxParkedBytes = 64ull << 20;

// Negotiate SURFACE_DEFERRED only when the device does not offer SURFACE_DEFERRED_ASK
// (reims-vgpu validates `ask != caches.deferred_asks()` against the offered feature bit).
inline constexpr bool surface_deferred_can_negotiate(bool in_place, uint64_t offered,
                                                     uint64_t deferred_bit, uint64_t ask_bit) {
  return in_place && (offered & deferred_bit) != 0 && (offered & ask_bit) == 0;
}

inline constexpr bool surface_deferred_enabled(bool in_place, uint64_t offered, uint64_t taken,
                                               uint64_t deferred_bit, uint64_t ask_bit) {
  return surface_deferred_can_negotiate(in_place, offered, deferred_bit, ask_bit) &&
         (taken & deferred_bit) != 0;
}

// Returns true if the state page before `ram_offset` took a CPU write lock (or bounds are invalid).
// Paired seq_cst with ikernel's kStWriteLocked store and pages_for_gpu's kStOnGpu store.
inline bool surface_ram_write_locked(const volatile uint8_t* ram, uint64_t ram_offset,
                                     uint64_t ram_size, uint64_t back_offset) {
  if (!ram || back_offset < sizeof(uint32_t) || (back_offset & 3u) != 0 ||
      ram_offset < back_offset || ram_offset > ram_size || (ram_offset & 3u) != 0)
    return true;
  const auto* flag = reinterpret_cast<const volatile uint32_t*>(ram + ram_offset - back_offset);
  return __atomic_load_n(flag, __ATOMIC_SEQ_CST) != 0;
}

// Wire op constants for detecting explicit Metal synchronization on deferred surfaces
// (static_assert-checked against reims_graphics_wire.h in gpu-host.cpp).
constexpr uint16_t kSurfOpBeginRender = 1, kSurfOpBeginCompute = 2, kSurfOpBeginBlit = 3,
                   kSurfOpSurfaceUse = 7, kSurfOpBeginVideo = 9,
                   kSurfOpBlitSyncResource = 12310, kSurfOpBlitSyncTexture = 12311;
constexpr uint32_t kSurfBlitResourceTexture = 2, kSurfUseWrites = 1;
constexpr size_t kSurfOpHdr = 8, kSurfOpUseLen = 24, kSurfOpSyncResLen = 16, kSurfOpSyncTexLen = 24;

// Validates a ring record header at `at` within `[from, to)` on an untrusted guest ring
// without `uint64_t` wraparound or split-header overreads.
inline bool read_sync_ring_words(const uint8_t* ring_data, uint64_t submit_size, uint64_t at,
                                 uint64_t to, uint32_t (&words)[2]) {
  if (!ring_data || submit_size < sizeof words || (at & 7u) != 0 || to < at ||
      to - at < sizeof words)
    return false;
  const uint64_t off = at % submit_size;
  if (submit_size - off < sizeof words) return false;
  memcpy(words, ring_data + off, sizeof words);
  return words[1] >= sizeof words && (words[1] & 7u) == 0 && words[1] <= submit_size - off &&
         words[1] <= to - at;
}

// Scans a command buffer op stream for synchronizeResource:(texture) or synchronizeTexture:.
// On match, fills `out_blocks` with unique (block_offset, writes) RGFX_OP_SURFACE_USE pairs
// and returns true. Standalone synchronize encoders emit RGFX_OP_SURFACE_USE with flags == 0.
inline bool collect_cb_sync_surface_blocks(const uint8_t* ops, size_t op_bytes,
                                           std::vector<std::pair<uint64_t, bool>>& out_blocks) {
  out_blocks.clear();
  if (!ops || op_bytes < kSurfOpHdr) return false;
  for (size_t o = 0; o <= op_bytes - kSurfOpHdr;) {
    uint16_t tag = 0;
    uint32_t len = 0;
    memcpy(&tag, ops + o, sizeof tag);
    memcpy(&len, ops + o + 4, sizeof len);
    if (len < kSurfOpHdr || (len & 7u) != 0 || len > op_bytes - o) break;
    if (tag == kSurfOpSurfaceUse && len >= kSurfOpHdr + kSurfOpUseLen) {
      uint64_t block_offset = 0;
      uint32_t flags = 0;
      memcpy(&block_offset, ops + o + kSurfOpHdr, sizeof block_offset);
      memcpy(&flags, ops + o + kSurfOpHdr + 16, sizeof flags);
      const bool writes = (flags & kSurfUseWrites) != 0;
      bool seen = false;
      for (auto& b : out_blocks) {
        if (b.first == block_offset) {
          b.second |= writes;
          seen = true;
          break;
        }
      }
      if (!seen) out_blocks.emplace_back(block_offset, writes);
    } else if ((tag == kSurfOpBeginRender || tag == kSurfOpBeginCompute ||
                tag == kSurfOpBeginBlit || tag == kSurfOpBeginVideo) &&
               out_blocks.empty()) {
      return false;
    } else if (tag == kSurfOpBlitSyncResource && len >= kSurfOpHdr + kSurfOpSyncResLen) {
      uint64_t id = 0;
      uint32_t kind = 0;
      memcpy(&id, ops + o + kSurfOpHdr, sizeof id);
      memcpy(&kind, ops + o + kSurfOpHdr + 8, sizeof kind);
      if (id != 0 && kind == kSurfBlitResourceTexture) return !out_blocks.empty();
    } else if (tag == kSurfOpBlitSyncTexture && len >= kSurfOpHdr + kSurfOpSyncTexLen) {
      uint64_t id = 0;
      memcpy(&id, ops + o + kSurfOpHdr, sizeof id);
      if (id != 0) return !out_blocks.empty();
    }
    o += len;
  }
  out_blocks.clear();
  return false;
}

// True only when [ram_offset, ram_offset + length) in `ram_fd` has no allocated data pages
// (all holes). Caller must serialize `ram_fd` access because lseek updates the file offset.
inline bool surface_ram_range_fresh(int ram_fd, uint64_t ram_offset, uint64_t length, uint64_t ram_size) {
  if (ram_fd < 0 || length == 0 || ram_offset > ram_size || length > ram_size - ram_offset ||
      ram_offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max()))
    return false;
#ifdef SEEK_DATA
  const off_t data = lseek(ram_fd, static_cast<off_t>(ram_offset), SEEK_DATA);
  if (data == static_cast<off_t>(-1)) return errno == ENXIO;
  return data >= 0 && static_cast<uint64_t>(data) >= ram_offset + length;
#else
  return false;
#endif
}

struct SurfaceLockPlan {
  bool fast_path, need_attach, need_wait_writes, need_download, bump_gen;
};

// An unattached deferred block skips attach on read-only locks while unwritten (pages are zeros).
inline constexpr SurfaceLockPlan plan_surface_lock(bool unattached_deferred, bool written,
                                                   bool has_pending_writes, bool read_only) {
  const bool need_sync = written || has_pending_writes;
  const bool need_attach = unattached_deferred && (!read_only || need_sync);
  if (!need_sync && !need_attach) return {true, false, false, false, !read_only};
  return {false, need_attach, has_pending_writes, written, !read_only};
}

enum class SurfaceReleasePlan : uint8_t { kReleaseNormal, kAttachAndRelease, kReleaseUnheld };

// Never releases an unattached GPU-written block without attaching unless the surface is gone.
inline constexpr SurfaceReleasePlan plan_surface_release(bool gone, bool deferred, bool attached,
                                                         bool attach_unanswered, bool written,
                                                         bool has_pending_writes) {
  if (gone) return SurfaceReleasePlan::kReleaseUnheld;
  if (deferred && !attached && !attach_unanswered && (written || has_pending_writes))
    return SurfaceReleasePlan::kAttachAndRelease;
  return SurfaceReleasePlan::kReleaseNormal;
}

inline constexpr bool should_park_surface_on_drop(bool gone, bool deferred, bool attached,
                                                  bool attach_unanswered, bool syncing,
                                                  bool written, bool has_pending_writes,
                                                  uint64_t length) {
  return !gone && deferred && !attached && !attach_unanswered && !syncing &&
         (written || has_pending_writes) && length <= kSurfaceMaxParkedBytes;
}

// Tracks bounded LRU park occupancy (guarded by Host::surface_lock_).
struct SurfaceParkBudget {
  size_t count = 0;
  uint64_t bytes = 0, seq = 0;
  uint64_t park(uint64_t len) { ++count; bytes += len; return ++seq; }
  void unpark(uint64_t len) { if (count) --count; bytes = bytes >= len ? bytes - len : 0; }
  bool over_cap() const { return count > kSurfaceMaxParkedBlocks || bytes > kSurfaceMaxParkedBytes; }
};

}  // namespace idroid
