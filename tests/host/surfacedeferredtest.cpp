// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of gpu-host's deferred IOSurface cache helpers: feature negotiation,
// memfd SEEK_DATA hole detection (including FALLOC_FL_PUNCH_HOLE recycling),
// surface_lock planning, release/park invariants, and bounded LRU park accounting.
//   scripts/test-host.sh
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/memfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../../gpu/host/surface_deferred.hpp"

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
  check(!surface_deferred_can_negotiate(false, kDeferredBit, kDeferredBit, kDeferredAskBit),
        "disabled when surfaces are not in place");
  check(!surface_deferred_can_negotiate(true, 0, kDeferredBit, kDeferredAskBit),
        "disabled when host does not offer SURFACE_DEFERRED");
  check(surface_deferred_can_negotiate(true, kDeferredBit, kDeferredBit, kDeferredAskBit),
        "negotiated when in-place and offered without SURFACE_DEFERRED_ASK");
  check(!surface_deferred_can_negotiate(true, kDeferredBit | kDeferredAskBit, kDeferredBit,
                                        kDeferredAskBit),
        "skipped when host offers SURFACE_DEFERRED_ASK");

  check(surface_deferred_enabled(true, kDeferredBit, kDeferredBit, kDeferredBit, kDeferredAskBit),
        "enabled once driver takes SURFACE_DEFERRED without ASK");
  check(!surface_deferred_enabled(true, kDeferredBit, 0, kDeferredBit, kDeferredAskBit),
        "disabled if device did not confirm SURFACE_DEFERRED in taken");
  check(!surface_deferred_enabled(true, kDeferredBit | kDeferredAskBit, kDeferredBit, kDeferredBit,
                                  kDeferredAskBit),
        "disabled if host offered SURFACE_DEFERRED_ASK even when taken lacks ASK");
}

void test_memfd_fresh_detection() {
  const uint64_t ram_size = 16 * kPage;
  int fd = static_cast<int>(syscall(SYS_memfd_create, "idroid-surf-test", MFD_CLOEXEC));
  check(fd >= 0, "memfd_create succeeds");
  if (fd < 0) return;
  check(ftruncate(fd, static_cast<off_t>(ram_size)) == 0, "ftruncate sets surface RAM size");

  // Bounds and invalid argument guards.
  check(!surface_ram_range_fresh(-1, kPage, kPage, ram_size), "negative fd is never fresh");
  check(!surface_ram_range_fresh(fd, kPage, 0, ram_size), "zero length is never fresh");
  check(!surface_ram_range_fresh(fd, ram_size, kPage, ram_size), "range past ram_size is never fresh");
  check(!surface_ram_range_fresh(fd, ram_size - kPage, 2 * kPage, ram_size),
        "range crossing ram_size is never fresh");

  // Brand-new memfd has no allocated pages (SEEK_DATA -> ENXIO).
  const uint64_t surf_state = 2 * kPage;
  const uint64_t surf_pixels = 3 * kPage;
  const uint64_t surf_len = 4 * kPage;
  check(surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "fresh memfd pixel range is detected as untouched");

  // Writing the preceding state page (like IOSurface create) must NOT taint the pixel range.
  void* map = mmap(nullptr, ram_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  check(map != MAP_FAILED, "mmap of surface RAM succeeds");
  if (map == MAP_FAILED) {
    close(fd);
    return;
  }
  auto* bytes = static_cast<uint8_t*>(map);
  bytes[surf_state] = 1;
  bytes[surf_state + kPage - 1] = 2;
  check(surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "writes in preceding kStatePage leave pixel range fresh");

  // Writing a byte strictly after the pixel range (the next surface's state page) must keep it fresh.
  bytes[surf_pixels + surf_len] = 3;
  check(surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "data starting at ram_offset + length leaves pixel range fresh");

  // Touching the first, middle, or last byte inside [ram_offset, ram_offset + length) taints it.
  bytes[surf_pixels] = 0x5a;
  check(!surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "data at start of pixel range is detected as non-fresh");

  // Hole-punching the surface (like iosurface.cpp drop_global) makes the range fresh again.
  check(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, static_cast<off_t>(surf_state),
                  static_cast<off_t>(kPage + surf_len)) == 0,
        "FALLOC_FL_PUNCH_HOLE reclaims surface range");
  check(surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "hole-punched recycled range is fresh again even with data after it");

  // Touching the very last byte of the pixel range is also detected.
  bytes[surf_pixels + surf_len - 1] = 0x7f;
  check(!surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "data at last byte of pixel range is detected as non-fresh");

  // Touching a middle page is detected and cleared by hole punch.
  check(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, static_cast<off_t>(surf_pixels),
                  static_cast<off_t>(surf_len)) == 0,
        "FALLOC_FL_PUNCH_HOLE clears pixel range");
  bytes[surf_pixels + 2 * kPage + 123] = 0x11;
  check(!surface_ram_range_fresh(fd, surf_pixels, surf_len, ram_size),
        "data in middle of pixel range is detected as non-fresh");

  munmap(map, ram_size);
  close(fd);
}

void test_lock_plan_truth_table() {
  // Non-deferred (or already-attached) combinations.
  {
    const auto p = plan_surface_lock(/*unattached=*/false, false, false, /*read_only=*/true);
    check(p.fast_path && !p.need_attach && !p.need_download && !p.bump_gen,
          "attached clean read-only lock takes fast path without bumping gen");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/false, false, false, /*read_only=*/false);
    check(p.fast_path && !p.need_attach && !p.need_download && p.bump_gen,
          "attached clean read-write lock takes fast path and bumps gen");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/false, true, true, /*read_only=*/true);
    check(!p.fast_path && !p.need_attach && p.need_wait_writes && p.need_download && !p.bump_gen,
          "attached dirty read-only lock waits and downloads without attach");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/false, true, false, /*read_only=*/false);
    check(!p.fast_path && !p.need_attach && !p.need_wait_writes && p.need_download && p.bump_gen,
          "attached dirty read-write lock downloads and bumps gen");
  }

  // Deferred unattached combinations.
  {
    const auto p = plan_surface_lock(/*unattached=*/true, false, false, /*read_only=*/true);
    check(p.fast_path && !p.need_attach && !p.need_wait_writes && !p.need_download && !p.bump_gen,
          "unattached unwritten read-only lock takes fast path (ram_fd is already zeros)");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/true, false, false, /*read_only=*/false);
    check(!p.fast_path && p.need_attach && !p.need_wait_writes && !p.need_download && p.bump_gen,
          "unattached unwritten read-write lock attaches first and bumps gen without download");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/true, true, false, /*read_only=*/true);
    check(!p.fast_path && p.need_attach && !p.need_wait_writes && p.need_download && !p.bump_gen,
          "unattached GPU-written read-only lock attaches before downloading");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/true, true, true, /*read_only=*/false);
    check(!p.fast_path && p.need_attach && p.need_wait_writes && p.need_download && p.bump_gen,
          "unattached GPU-written read-write lock waits, attaches, downloads, and bumps gen");
  }
  {
    const auto p = plan_surface_lock(/*unattached=*/true, false, true, /*read_only=*/true);
    check(!p.fast_path && p.need_attach && p.need_wait_writes && !p.need_download && !p.bump_gen,
          "unattached pending-writes read-only lock waits and attaches");
  }
}

void test_release_and_park_policy() {
  using P = SurfaceReleasePlan;

  // Golden invariant: never release an unattached GPU-written block without attaching unless gone.
  check(plan_surface_release(/*gone=*/false, /*deferred=*/true, /*attached=*/false,
                             /*attach_unanswered=*/false, /*written=*/true, false) ==
            P::kAttachAndRelease,
        "live unattached GPU-written block attaches before release");
  check(plan_surface_release(/*gone=*/false, /*deferred=*/true, /*attached=*/false,
                             /*attach_unanswered=*/false, /*written=*/false, true) ==
            P::kAttachAndRelease,
        "live unattached pending-writes block attaches before release");
  check(plan_surface_release(/*gone=*/true, /*deferred=*/true, /*attached=*/false,
                             /*attach_unanswered=*/false, /*written=*/true, true) ==
            P::kReleaseUnheld,
        "gone unattached GPU-written block releases unheld without attach or download");
  check(plan_surface_release(/*gone=*/true, /*deferred=*/false, /*attached=*/false,
                             /*attach_unanswered=*/false, /*written=*/true, false) ==
            P::kReleaseUnheld,
        "gone non-deferred block releases unheld without download");
  check(plan_surface_release(/*gone=*/false, /*deferred=*/true, /*attached=*/false,
                             /*attach_unanswered=*/false, /*written=*/false, false) ==
            P::kReleaseNormal,
        "live unattached unwritten block releases directly without attach");
  check(plan_surface_release(/*gone=*/false, /*deferred=*/true, /*attached=*/true,
                             /*attach_unanswered=*/false, /*written=*/true, false) ==
            P::kReleaseNormal,
        "live already-attached block releases normally");
  check(plan_surface_release(/*gone=*/false, /*deferred=*/true, /*attached=*/false,
                             /*attach_unanswered=*/true, /*written=*/true, false) ==
            P::kReleaseNormal,
        "block with unanswered ATTACH on ring 0 does not post a duplicate ATTACH");

  // Drop parking rules.
  check(should_park_surface_on_drop(/*gone=*/false, /*deferred=*/true, /*attached=*/false,
                                    /*attach_unanswered=*/false, /*syncing=*/false,
                                    /*written=*/true, false, 4ull << 20),
        "live GPU-written unattached deferred block within byte cap parks on drop");
  check(!should_park_surface_on_drop(/*gone=*/true, true, false, false, false, true, false,
                                     4ull << 20),
        "gone block does not park on drop");
  check(!should_park_surface_on_drop(false, true, false, false, false, false, false, 4ull << 20),
        "unwritten deferred block does not park on drop");
  check(!should_park_surface_on_drop(false, true, true, false, false, true, false, 4ull << 20),
        "already-attached block does not park on drop");
  check(!should_park_surface_on_drop(false, true, false, false, true, true, false, 4ull << 20),
        "syncing block does not park on drop");
  check(!should_park_surface_on_drop(false, true, false, false, false, true, false,
                                     kSurfaceMaxParkedBytes + kPage),
        "oversized block skips park and falls through to attach-and-release");
}

void test_park_budget_lru() {
  SurfaceParkBudget budget;
  check(!budget.over_cap(), "empty park is within cap");

  uint64_t prev_order = 0;
  for (size_t i = 0; i < kSurfaceMaxParkedBlocks; ++i) {
    const uint64_t order = budget.park(1ull << 20);
    check(order > prev_order, "park order is strictly monotonic");
    prev_order = order;
  }
  check(budget.count == kSurfaceMaxParkedBlocks && budget.bytes == (kSurfaceMaxParkedBlocks << 20) &&
            !budget.over_cap(),
        "exactly kSurfaceMaxParkedBlocks stays within cap");

  budget.park(1ull << 20);
  check(budget.over_cap(), "exceeding block count triggers over_cap");
  budget.unpark(1ull << 20);
  check(!budget.over_cap(), "evicting one block restores count cap");

  SurfaceParkBudget byte_budget;
  byte_budget.park(kSurfaceMaxParkedBytes);
  check(!byte_budget.over_cap(), "exactly kSurfaceMaxParkedBytes stays within cap");
  byte_budget.park(kPage);
  check(byte_budget.over_cap(), "exceeding byte cap triggers over_cap");
  byte_budget.unpark(kSurfaceMaxParkedBytes);
  check(!byte_budget.over_cap() && byte_budget.count == 1 && byte_budget.bytes == kPage,
        "evicting oldest large block restores byte cap");
}

}  // namespace

int main() {
  test_negotiation();
  test_memfd_fresh_detection();
  test_lock_plan_truth_table();
  test_release_and_park_policy();
  test_park_budget_lru();
  if (failures) {
    fprintf(stderr, "%d failed\n", failures);
    return 1;
  }
  printf("all passed\n");
  return 0;
}
