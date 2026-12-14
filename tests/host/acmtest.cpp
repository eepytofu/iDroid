// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the Apple Credential Manager stand-in (kernel/acm.h): device-owner policy
// verification, ACL constraint evaluation, external-form requests, and SEPControl parsing.
//   scripts/test-host.sh
#include <cstdio>
#include <cstring>
#include <vector>

#include "../../kernel/acm.h"

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

namespace {

void add_u32(std::vector<uint8_t>& v, uint32_t word) {
  uint8_t b[4];
  memcpy(b, &word, 4);
  v.insert(v.end(), b, b + 4);
}

std::vector<uint8_t> sep_request(const std::vector<uint32_t>& input,
                                 const std::vector<uint32_t>& parameters = {}) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', 0x33, 0, 0, 2};
  v.resize(8 + 16);
  add_u32(v, static_cast<uint32_t>(parameters.size()));
  for (uint32_t bytes : parameters) {
    add_u32(v, 1);
    add_u32(v, bytes);
    v.resize(v.size() + bytes);
  }
  add_u32(v, static_cast<uint32_t>(4 * input.size()));
  for (uint32_t word : input) add_u32(v, word);
  return v;
}

long sep_answer(const std::vector<uint8_t>& v, size_t size) {
  uint32_t length = 0xffffffff;
  return idroid::acm::sep_control(v.data(), size, length) ? static_cast<long>(length) : -1;
}
long sep_answer(const std::vector<uint8_t>& v) { return sep_answer(v, v.size()); }

std::vector<uint8_t> policy_request(const char* policy) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', 0x03, 0, 0, 2};
  v.resize(8 + 16);
  v.insert(v.end(), policy, policy + strlen(policy) + 1);
  v.push_back(1);
  v.resize(v.size() + 8);
  return v;
}

std::vector<uint8_t> acl_request(uint8_t cmd, const std::vector<uint8_t>& constraint,
                                 const std::vector<uint8_t>* operation = nullptr,
                                 const std::vector<uint32_t>& param_lens = {}) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', cmd, 0, 0, 2};
  v.resize(8 + 16, 0xaa);
  add_u32(v, static_cast<uint32_t>(constraint.size()));
  v.insert(v.end(), constraint.begin(), constraint.end());
  if (operation) {
    add_u32(v, static_cast<uint32_t>(operation->size()));
    v.insert(v.end(), operation->begin(), operation->end());
  }
  v.push_back(1);  // preflight
  add_u32(v, 0);   // max_global_cred_age
  add_u32(v, static_cast<uint32_t>(param_lens.size()));
  for (uint32_t len : param_lens) {
    add_u32(v, 7);
    add_u32(v, len);
    v.resize(v.size() + len, 0x11);
  }
  return v;
}

}  // namespace

int main() {
  using namespace idroid::acm;

  // 1. VerifyPolicy (0x03)
  const auto policy = policy_request("DeviceOwnerAuthentication");
  check(policy.size() == 59, "DeviceOwnerAuthentication request is 59 bytes");
  check(device_owner_policy(policy.data(), policy.size()), "DeviceOwnerAuthentication matched");
  check(device_owner_policy(policy_request("DeviceOwnerAuthenticationWithBiometrics").data(),
                            policy_request("DeviceOwnerAuthenticationWithBiometrics").size()),
        "DeviceOwnerAuthenticationWithBiometrics matched");
  check(!device_owner_policy(policy_request("DeviceRegistration").data(),
                             policy_request("DeviceRegistration").size()),
        "unrelated policy rejected");
  check(!device_owner_policy(policy.data(), 24) && !device_owner_policy(policy.data(), 49),
        "truncated policy name rejected");
  check(sizeof kUnsatisfiedPasscode == 24 && kUnsatisfiedPasscode[0] == 0 &&
            kUnsatisfiedPasscode[1] == 1 && kUnsatisfiedPasscode[4] == 4,
        "kUnsatisfiedPasscode has 24-byte unsatisfied passcode requirement");

  // 2. External form lookup (0x12 / 0x25)
  std::vector<uint8_t> ext = {'D', 'R', 'C', 'S', 0x12, 0, 0, 2};
  ext.resize(24, 0);
  bool non_zero = true;
  check(external_form_request(ext.data(), ext.size(), non_zero) && !non_zero,
        "all-zero external form reported as zero");
  ext[15] = 0x42;
  check(external_form_request(ext.data(), ext.size(), non_zero) && non_zero,
        "non-zero 16-byte external form accepted");
  check(!external_form_request(ext.data(), 23, non_zero) &&
            !external_form_request(ext.data(), 25, non_zero),
        "wrong-length external form rejected");

  // 3. VerifyAclConstraint (0x0b) & VerifyAclConstraintForOperation (0x20)
  const std::vector<uint8_t> der_true = {0x01, 0x01, 0xff};
  const std::vector<uint8_t> der_false = {0x01, 0x01, 0x00};
  // {"cup": true}: 31 0a 30 08 0c 03 'c','u','p' 01 01 ff
  const std::vector<uint8_t> der_passcode = {0x31, 0x0a, 0x30, 0x08, 0x0c, 0x03,
                                             'c',  'u',  'p',  0x01, 0x01, 0xff};
  // {"cbio": {}}: 31 0a 30 08 0c 04 'c','b','i','o' 31 00
  const std::vector<uint8_t> der_bio = {0x31, 0x0a, 0x30, 0x08, 0x0c, 0x04,
                                        'c',  'b',  'i',  'o',  0x31, 0x00};
  const std::vector<uint8_t> op_encrypt = {'o', 'e'};
  const std::vector<uint8_t> op_empty = {};

  auto r_true_b = acl_request(0x0b, der_true);
  auto r_true_20 = acl_request(0x20, der_true, &op_encrypt, {4, 0});
  auto r_true_empty_op = acl_request(0x20, der_true, &op_empty);
  check(verify_acl_constraint(r_true_b.data(), r_true_b.size(), false) == AclVerdict::kSatisfied,
        "0x0b DER true constraint is satisfied");
  check(verify_acl_constraint(r_true_20.data(), r_true_20.size(), true) == AclVerdict::kSatisfied,
        "0x20 DER true constraint with op and params is satisfied");
  check(verify_acl_constraint(r_true_empty_op.data(), r_true_empty_op.size(), true) ==
            AclVerdict::kSatisfied,
        "0x20 DER true constraint with empty op is satisfied");

  auto r_false = acl_request(0x20, der_false, &op_encrypt);
  check(verify_acl_constraint(r_false.data(), r_false.size(), true) ==
            AclVerdict::kUnsatisfiedDenied,
        "DER false constraint is denied");

  auto r_cup = acl_request(0x20, der_passcode, &op_encrypt);
  auto r_bio = acl_request(0x0b, der_bio);
  check(verify_acl_constraint(r_cup.data(), r_cup.size(), true) ==
            AclVerdict::kUnsatisfiedPasscode,
        "passcode dict constraint returns unsatisfied passcode");
  check(verify_acl_constraint(r_bio.data(), r_bio.size(), false) ==
            AclVerdict::kUnsatisfiedPasscode,
        "biometry dict constraint returns unsatisfied passcode");

  // Truncation, trailing garbage, bad boolean byte, non-minimal DER length
  bool all_trunc_bad = true;
  for (size_t sz = 0; sz < r_true_20.size(); ++sz)
    all_trunc_bad =
        all_trunc_bad && verify_acl_constraint(r_true_20.data(), sz, true) == AclVerdict::kInvalid;
  check(all_trunc_bad, "every truncated 0x20 request is rejected");

  auto r_trail = r_true_b;
  r_trail.push_back(0);
  check(verify_acl_constraint(r_trail.data(), r_trail.size(), false) == AclVerdict::kInvalid,
        "trailing bytes on 0x0b request rejected");

  auto r_bad_bool = acl_request(0x0b, {0x01, 0x01, 0x01});
  check(verify_acl_constraint(r_bad_bool.data(), r_bad_bool.size(), false) == AclVerdict::kInvalid,
        "non-canonical DER boolean rejected");

  auto r_bad_der = acl_request(0x0b, {0x31, 0x81, 0x02, 0x00, 0x00});
  check(verify_acl_constraint(r_bad_der.data(), r_bad_der.size(), false) == AclVerdict::kInvalid,
        "non-minimal DER length in constraint rejected");

  auto r_overflow_param = acl_request(0x0b, der_true, nullptr, {4});
  // Overwrite parameter length with 0xffffffff
  memset(r_overflow_param.data() + r_overflow_param.size() - 8, 0xff, 4);
  check(verify_acl_constraint(r_overflow_param.data(), r_overflow_param.size(), false) ==
            AclVerdict::kInvalid,
        "overflowing parameter length rejected");

  check(sizeof kSatisfiedEmpty == 24 && kSatisfiedEmpty[0] == 1 && kSatisfiedEmpty[1] == 4 &&
            kSatisfiedEmpty[2] == 2 && kSatisfiedEmpty[5] == 0,
        "kSatisfiedEmpty carries satisfied empty AND requirement");

  // 4. SEPControl (0x33)
  const auto status = sep_request({1, 2, 0});
  check(status.size() == 44, "ratchet status request is 44 bytes");
  check(sep_answer(status) == 0x200, "ratchet config/status returns 512 bytes");
  check(sep_answer(sep_request({1, 2, 0}, {0, 5})) == 0x200, "parameters before input are skipped");
  check(sep_answer(sep_request({1, 1, 0})) == 0, "ratchet reset returns empty");
  check(sep_answer(sep_request({2, 2, 0})) == 0, "other control code returns empty");
  check(sep_answer(sep_request({})) == 0, "empty input returns empty");
  bool refused = true;
  for (size_t size = 0; size < status.size(); ++size) refused = refused && sep_answer(status, size) == -1;
  check(refused, "every truncated SEPControl request is rejected");
  auto bad_sep = sep_request({1, 2, 0}, {4});
  memset(bad_sep.data() + 32, 0xff, 4);
  check(sep_answer(bad_sep) == -1, "oversized SEPControl parameter is rejected");

  if (failures) {
    fprintf(stderr, "acmtest: %d failed\n", failures);
    return 1;
  }
  printf("acmtest: all ok\n");
}
