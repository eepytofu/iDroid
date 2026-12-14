// SPDX-License-Identifier: GPL-3.0-or-later

// Apple Credential Manager (ACM) command parsing and replies for a device with no passcode
// set. Separated from kernel/iokit.cpp so the wire logic can be unit-tested standalone
// (tests/host/acmtest.cpp).
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace idroid::acm {

// Header (4-byte 'DRCS' magic, command byte, 2 reserved bytes, version byte) + 16-byte context id.
constexpr size_t kHeaderSize = 8;
constexpr size_t kContextIdSize = 16;
constexpr size_t kPrefixSize = kHeaderSize + kContextIdSize;

// Size of the Stolen Device Protection ratchet configuration/status reply: LocalAuthentication
// requires exactly 512 bytes and reads the ratchet state at offset 0x100.
constexpr uint32_t kRatchetStateSize = 0x200;

// Unsatisfied reply for verify-policy (0x03) and verify-ACL-constraint (0x0b / 0x20) when a
// device passcode or biometric constraint is requested on a device without a passcode:
// verdict 0 (not satisfied), followed by a single serialized passcode requirement
// (type 1 = passcode, state 1 = not met, priority 1, 4 bytes of data = 0). coreauthd turns
// this into LAErrorPasscodeNotSet (-5).
constexpr uint32_t kUnsatisfiedPasscode[] = {0, 1, 1, 1, 4, 0};

// Satisfied reply for verify-ACL-constraint (0x0b / 0x20) when the evaluated constraint is
// literally DER BOOLEAN true (an empty-flag SecAccessControl with no passcode or biometric
// requirement): verdict 1 (satisfied), followed by a valid empty AND requirement
// (type 4 = AND, state 2 = satisfied, priority 1, data length 0, subrequirement count 0)
// so ACMLib's requirement deserializer succeeds when the caller requests a requirement.
constexpr uint32_t kSatisfiedEmpty[] = {1, 4, 2, 1, 0, 0};

// Unsatisfied reply with no satisfiable requirement (used for DER BOOLEAN false constraints):
// verdict 0 (not satisfied), empty AND requirement with state 1 (not met).
constexpr uint32_t kUnsatisfiedEmpty[] = {0, 4, 1, 1, 0, 0};

// Validates an external-form lookup request (commands 0x12 and 0x25): 8-byte header followed
// by the 16-byte externalized context identifier. Sets `non_zero` when any id byte is non-zero.
inline bool external_form_request(const void* request, size_t size, bool& non_zero) {
  if (!request || size != kPrefixSize) return false;
  const auto* id = static_cast<const uint8_t*>(request) + kHeaderSize;
  uint8_t acc = 0;
  for (size_t i = 0; i < kContextIdSize; ++i) acc |= id[i];
  non_zero = acc != 0;
  return true;
}

// Verify-policy (0x03) request layout: 8-byte header, 16-byte context id, NUL-terminated
// policy name, then flags and parameters. Matches DeviceOwnerAuthentication* policies; other
// policies remain unsupported.
inline bool device_owner_policy(const void* request, size_t size) {
  constexpr char kPrefix[] = "DeviceOwnerAuthentication";
  if (!request || size <= kPrefixSize) return false;
  const auto* name = static_cast<const char*>(request) + kPrefixSize;
  const size_t avail = size - kPrefixSize;
  const void* nul = memchr(name, 0, avail);
  if (!nul) return false;
  const size_t len = static_cast<const char*>(nul) - name;
  return len >= sizeof kPrefix - 1 && !memcmp(name, kPrefix, sizeof kPrefix - 1);
}

enum class AclVerdict {
  kInvalid,
  kSatisfied,
  kUnsatisfiedPasscode,
  kUnsatisfiedDenied,
};

// Minimal check that [data, data + len) is a single complete DER TLV with expected tag.
inline bool exact_der_tlv(const uint8_t* data, size_t len, uint8_t expected_tag) {
  if (len < 2 || data[0] != expected_tag) return false;
  size_t off = 2;
  size_t body = data[1];
  if (body & 0x80) {
    const size_t n = body & 0x7f;
    if (n == 0 || n > 4 || len < 2 + n) return false;
    if (data[2] == 0) return false;  // non-minimal length encoding
    body = 0;
    for (size_t i = 0; i < n; ++i) body = (body << 8) | data[2 + i];
    if (body < 0x80) return false;  // should have used short form
    off = 2 + n;
  }
  return len - off == body;
}

// Verify-ACL-constraint request layout (commands 0x0b and 0x20):
//   header (8) | context (16) | constraint_len (u32) | constraint[constraint_len]
//   [| op_len (u32) | op[op_len]]   (only for command 0x20, VerifyAclConstraintForOperation)
//   | preflight (u8) | max_global_cred_age (u32)
//   | param_count (u32) | param_count * (type u32, len u32, data[len])
//
// Only an explicit DER BOOLEAN true ({0x01, 0x01, 0xff}) is answered as satisfied. Any
// structured DER dictionary constraint (passcode, biometry, user presence, companion, k-of-n)
// returns kUnsatisfiedPasscode; DER BOOLEAN false returns kUnsatisfiedDenied.
inline AclVerdict verify_acl_constraint(const void* request, size_t size, bool has_operation) {
  if (!request || size < kPrefixSize) return AclVerdict::kInvalid;
  const auto* in = static_cast<const uint8_t*>(request);
  size_t at = kPrefixSize;
  auto word = [&](uint32_t& v) {
    if (size - at < 4) return false;
    memcpy(&v, in + at, 4);
    at += 4;
    return true;
  };

  uint32_t constraint_len = 0;
  if (!word(constraint_len) || constraint_len == 0 || constraint_len > size - at)
    return AclVerdict::kInvalid;
  const uint8_t* constraint = in + at;
  at += constraint_len;

  if (has_operation) {
    uint32_t op_len = 0;
    if (!word(op_len) || op_len > size - at) return AclVerdict::kInvalid;
    at += op_len;
  }

  // preflight (1 byte) + max_global_cred_age (4 bytes)
  if (size - at < 5) return AclVerdict::kInvalid;
  at += 5;

  uint32_t params = 0;
  if (!word(params)) return AclVerdict::kInvalid;
  for (uint32_t i = 0; i < params; ++i) {
    uint32_t type = 0, bytes = 0;
    if (!word(type) || !word(bytes) || bytes > size - at) return AclVerdict::kInvalid;
    at += bytes;
  }
  if (at != size) return AclVerdict::kInvalid;

  if (constraint_len == 3 && constraint[0] == 0x01 && constraint[1] == 0x01) {
    if (constraint[2] == 0xff) return AclVerdict::kSatisfied;
    if (constraint[2] == 0x00) return AclVerdict::kUnsatisfiedDenied;
    return AclVerdict::kInvalid;
  }
  if (exact_der_tlv(constraint, constraint_len, 0x31)) return AclVerdict::kUnsatisfiedPasscode;
  return AclVerdict::kInvalid;
}

// SEPControl (0x33) request layout: header (8), context (16), parameter count (u32),
// parameters (type u32, length u32, data), input length (u32), input bytes.
// Sets `length` to the payload size following the reply's 4-byte length word.
// Input {1, 2, 0} queries the Stolen Device Protection ratchet config/status (512 zero bytes
// for an unstarted ratchet on a device without a passcode); other inputs return empty.
inline bool sep_control(const void* request, size_t size, uint32_t& length) {
  if (!request || size < kPrefixSize) return false;
  const auto* in = static_cast<const uint8_t*>(request);
  size_t at = kPrefixSize;
  auto word = [&](uint32_t& v) {
    if (size - at < 4) return false;
    memcpy(&v, in + at, 4);
    at += 4;
    return true;
  };
  uint32_t parameters = 0, input = 0;
  if (!word(parameters)) return false;
  for (uint32_t i = 0; i < parameters; ++i) {
    uint32_t type = 0, bytes = 0;
    if (!word(type) || !word(bytes) || bytes > size - at) return false;
    at += bytes;
  }
  if (!word(input) || input > size - at) return false;
  length = 0;
  if (input == 12) {
    uint32_t code = 0, operation = 0;
    if (!word(code) || !word(operation)) return false;
    if (code == 1 && operation == 2) length = kRatchetStateSize;
  }
  return true;
}

}  // namespace idroid::acm
