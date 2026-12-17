// SPDX-License-Identifier: GPL-3.0-or-later

// Policy and hole-detection helpers for deferred IOSurface device caches
// (RGFX_FEATURE_SURFACE_DEFERRED).
#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <unistd.h>

namespace idroid {

// Bounded LRU park for GPU-written deferred blocks whose last Metal holder dropped them
// before IOSurfaceRelease (surface_gone). Parking avoids downloading pixels that are about
// to be hole-punched while still preserving them for a later CPU lock or GPU reuse.
constexpr size_t kSurfaceMaxParkedBlocks = 16;
constexpr uint64_t kSurfaceMaxParkedBytes = 64ull << 20;

// Negotiate SURFACE_DEFERRED only when the device does not offer SURFACE_DEFERRED_ASK:
// reims-vgpu validates `ask != caches.deferred_asks()` against the offered feature bit, not
// the driver-taken bit.
inline constexpr bool surface_deferred_can_negotiate(bool surfaces_in_place, uint64_t offered,
                                                     uint64_t deferred_bit,
                                                     uint64_t deferred_ask_bit) {
  return surfaces_in_place && (offered & deferred_bit) != 0 && (offered & deferred_ask_bit) == 0;
}

inline constexpr bool surface_deferred_enabled(bool surfaces_in_place, uint64_t offered,
                                               uint64_t taken, uint64_t deferred_bit,
                                               uint64_t deferred_ask_bit) {
  return surface_deferred_can_negotiate(surfaces_in_place, offered, deferred_bit,
                                        deferred_ask_bit) &&
         (taken & deferred_bit) != 0;
}

// Returns true only when [ram_offset, ram_offset + length) in `ram_fd` has no allocated data
// pages (all holes, so zero-filled). Caller must serialize access to `ram_fd` because lseek
// updates the file offset. Any unexpected error falls back to false (non-deferred).
inline bool surface_ram_range_fresh(int ram_fd, uint64_t ram_offset, uint64_t length,
                                    uint64_t ram_size) {
  if (ram_fd < 0 || length == 0 || ram_offset > ram_size || length > ram_size - ram_offset)
    return false;
  if (ram_offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) return false;
#ifdef SEEK_DATA
  const off_t data = lseek(ram_fd, static_cast<off_t>(ram_offset), SEEK_DATA);
  if (data == static_cast<off_t>(-1)) return errno == ENXIO;
  return data >= 0 && static_cast<uint64_t>(data) >= ram_offset + length;
#else
  return false;
#endif
}

struct SurfaceLockPlan {
  bool fast_path;         // finish under surface_lock_ without unlocking or posting
  bool need_attach;       // send RGFX_SURFACE_PAGES_ATTACH before download or cpu_gen bump
  bool need_wait_writes;  // wait for pending command buffers writing this surface
  bool need_download;     // send RGFX_CMD_SURFACE_DOWNLOAD
  bool bump_gen;          // advance cpu_gen for a read-write CPU lock
};

// Decides what surface_lock must do for a surface block. An unattached deferred block needs
// no attach on a read-only lock when the GPU never wrote it (ram_fd_ is already zeros); a
// read-write lock or a GPU-written block must attach its pages first.
inline constexpr SurfaceLockPlan plan_surface_lock(bool unattached_deferred, bool written,
                                                   bool has_pending_writes, bool read_only) {
  const bool need_sync_writes = written || has_pending_writes;
  const bool need_attach = unattached_deferred && (!read_only || need_sync_writes);
  if (!need_sync_writes && !need_attach) {
    return {/*fast_path=*/true, /*need_attach=*/false, /*need_wait_writes=*/false,
            /*need_download=*/false, /*bump_gen=*/!read_only};
  }
  return {/*fast_path=*/false, /*need_attach=*/need_attach,
          /*need_wait_writes=*/has_pending_writes, /*need_download=*/written,
          /*bump_gen=*/!read_only};
}

enum class SurfaceReleasePlan : uint8_t {
  kReleaseNormal,     // BLOCK_RELEASE with flags=0 (attached or unwritten)
  kAttachAndRelease,  // RGFX_SURFACE_PAGES_ATTACH then BLOCK_RELEASE with flags=0
  kReleaseUnheld,     // surface is gone: BLOCK_RELEASE with NO_CLIENT | UNHELD (no attach, no copy)
};

// Decides whether a block being released needs its deferred pages attached first or can be
// dropped unheld. Never releases an unattached GPU-written block without attaching unless the
// surface is already gone from every guest process.
inline constexpr SurfaceReleasePlan plan_surface_release(bool gone, bool deferred, bool attached,
                                                         bool attach_unanswered, bool written,
                                                         bool has_pending_writes) {
  if (gone) return SurfaceReleasePlan::kReleaseUnheld;
  if (deferred && !attached && !attach_unanswered && (written || has_pending_writes))
    return SurfaceReleasePlan::kAttachAndRelease;
  return SurfaceReleasePlan::kReleaseNormal;
}

// Whether surface_drop on the last holder should park the block instead of releasing it now.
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
  uint64_t bytes = 0;
  uint64_t seq = 0;

  uint64_t park(uint64_t length) {
    ++count;
    bytes += length;
    return ++seq;
  }

  void unpark(uint64_t length) {
    if (count > 0) --count;
    bytes = bytes >= length ? bytes - length : 0;
  }

  bool over_cap() const {
    return count > kSurfaceMaxParkedBlocks || bytes > kSurfaceMaxParkedBytes;
  }
};

}  // namespace idroid
