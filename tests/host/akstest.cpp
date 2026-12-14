// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of AppleKeyStore selector 43 reference-key operations (kernel/aks.h):
// create, blob structure & external_data preservation, encrypt/decrypt, wrap/unwrap,
// create-and-encrypt/wrap, delete, class/key mismatch rejection, biometric/passcode/akpu
// policy rejection, and malformed DER bounds checks.
//   scripts/test-host.sh
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../../kernel/aks.h"

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

namespace {

using namespace idroid::aks;

static uint8_t g_rng_seed = 0x10;
bool fixed_rng(uint8_t* dst, size_t len) {
  for (size_t i = 0; i < len; ++i) dst[i] = static_cast<uint8_t>(g_rng_seed + i);
  g_rng_seed = static_cast<uint8_t>(g_rng_seed + 0x20);
  return true;
}

bool failing_rng(uint8_t*, size_t) { return false; }

std::vector<uint8_t> der_bool(bool b) { return {kTagBool, 1, static_cast<uint8_t>(b ? 0xff : 0x00)}; }

std::vector<uint8_t> der_str(const char* s) {
  std::vector<uint8_t> v;
  write_utf8(v, s);
  return v;
}

std::vector<uint8_t> der_num(int64_t n) {
  std::vector<uint8_t> v;
  write_int(v, n);
  return v;
}

std::vector<uint8_t> der_data(const std::vector<uint8_t>& raw) {
  std::vector<uint8_t> v;
  write_octet(v, raw.data(), raw.size());
  return v;
}

std::vector<uint8_t> make_dict(std::vector<std::pair<const char*, std::vector<uint8_t>>> kvs) {
  std::vector<std::vector<uint8_t>> entries;
  for (const auto& kv : kvs)
    entries.push_back(make_dict_entry(kv.first, kv.second.data(), kv.second.size()));
  std::vector<uint8_t> out;
  write_dict(out, std::move(entries));
  return out;
}

std::vector<uint8_t> make_ed_with_acl(std::vector<uint8_t> acl_der) {
  auto agrp = der_str("com.8bit.bitwarden");
  return make_dict({{"acl", std::move(acl_der)}, {"agrp", std::move(agrp)}});
}

}  // namespace

int main() {
  // 1. Empty-flag ACL ({"dacl": true}) create -> blob inspection -> encrypt -> decrypt -> delete
  const auto empty_acl = make_dict({{"dacl", der_bool(true)}});
  const auto ed_empty = make_ed_with_acl(empty_acl);

  const auto create_req = make_dict({
      {"o", der_str("oc")},
      {"bc", der_num(10)},  // key_class_cku (AfterFirstUnlockThisDeviceOnly)
      {"kt", der_num(0)},   // key_type_sym
      {"ed", ed_empty},
  });
  std::vector<uint8_t> blob;
  check(ref_key_method(0, create_req.data(), create_req.size(), blob, fixed_rng) == kReturnSuccess,
        "create ref-key with empty-flag ACL succeeds");

  // Verify blob structure matches libaks expectations (rk with bc/kt/kv/id + verbatim ed)
  DerView inner_rk, got_ed, got_bc, got_kt, got_kv;
  int64_t bc = -1, kt = -1, kv = -1;
  check(dict_find({blob.data(), blob.size()}, "rk", inner_rk) &&
            dict_find(inner_rk, "bc", got_bc) && read_int(got_bc, bc) && bc == 10 &&
            dict_find(inner_rk, "kt", got_kt) && read_int(got_kt, kt) && kt == 0 &&
            dict_find(inner_rk, "kv", got_kv) && read_int(got_kv, kv) && kv == 1,
        "ref-key blob contains rk with bc=10, kt=0, kv=1");
  check(dict_find({blob.data(), blob.size()}, "ed", got_ed) && got_ed.len == ed_empty.size() &&
            memcmp(got_ed.data, ed_empty.data(), ed_empty.size()) == 0,
        "ref-key blob preserves external_data verbatim");

  // Encrypt a 32-byte bulk key (including long payload > 128 bytes to exercise multi-byte DER lengths)
  std::vector<uint8_t> plaintext(200);
  for (size_t i = 0; i < plaintext.size(); ++i) plaintext[i] = static_cast<uint8_t>(i ^ 0x5a);
  const auto enc_req = make_dict({
      {"o", der_str("oe")},
      {"rk", blob},
      {"d", der_data(plaintext)},
  });
  std::vector<uint8_t> cipher_der;
  check(ref_key_method(0, enc_req.data(), enc_req.size(), cipher_der) == kReturnSuccess,
        "encrypt with empty-flag ref-key succeeds");

  // Verify ciphertext is a valid single DER element (required by aks_ref_key_decrypt)
  DerView cipher_inner;
  check(read_exact_tlv({cipher_der.data(), cipher_der.size()}, kTagOctet, cipher_inner) &&
            cipher_inner.len == kCipherHeaderSize + plaintext.size(),
        "ciphertext is canonical DER OCTET STRING");

  // Decrypt returns DER OCTET STRING containing exact plaintext (decoded by securityd der_decode_plist)
  const auto dec_req = make_dict({
      {"o", der_str("od")},
      {"rk", blob},
      {"d", cipher_der},
  });
  std::vector<uint8_t> plain_der;
  DerView recovered;
  check(ref_key_method(0, dec_req.data(), dec_req.size(), plain_der) == kReturnSuccess &&
            read_exact_tlv({plain_der.data(), plain_der.size()}, kTagOctet, recovered) &&
            recovered.len == plaintext.size() &&
            memcmp(recovered.data, plaintext.data(), plaintext.size()) == 0,
        "decrypt recovers exact plaintext inside DER OCTET STRING");

  // 2. Wrap / unwrap round-trip (no ed, as in ks_crypt_diversify)
  const auto create_no_ed = make_dict({
      {"o", der_str("oc")},
      {"bc", der_num(9)},  // key_class_aku
      {"kt", der_num(0)},
  });
  std::vector<uint8_t> blob2;
  check(ref_key_method(0, create_no_ed.data(), create_no_ed.size(), blob2, fixed_rng) ==
            kReturnSuccess,
        "create ref-key without external_data succeeds");
  const std::vector<uint8_t> symkey = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  const auto wrap_req = make_dict({{"o", der_str("ow")}, {"rk", blob2}, {"d", der_data(symkey)}});
  std::vector<uint8_t> wrapped_der, unwrapped_der;
  check(ref_key_method(0, wrap_req.data(), wrap_req.size(), wrapped_der) == kReturnSuccess,
        "wrap with ref-key succeeds");
  const auto unwrap_req = make_dict({{"o", der_str("ouw")}, {"rk", blob2}, {"d", wrapped_der}});
  check(ref_key_method(0, unwrap_req.data(), unwrap_req.size(), unwrapped_der) == kReturnSuccess &&
            read_exact_tlv({unwrapped_der.data(), unwrapped_der.size()}, kTagOctet, recovered) &&
            recovered.len == symkey.size() && memcmp(recovered.data, symkey.data(), symkey.size()) == 0,
        "unwrap recovers exact key inside DER OCTET STRING");

  // 3. Cross-key mismatch and class mismatch rejection
  const auto wrong_key_dec = make_dict({{"o", der_str("od")}, {"rk", blob2}, {"d", cipher_der}});
  std::vector<uint8_t> out;
  check(ref_key_method(0, wrong_key_dec.data(), wrong_key_dec.size(), out) == kReturnDecodeError,
        "decrypt with different ref-key is rejected with kReturnDecodeError");

  // Tamper key_class inside ciphertext envelope
  auto tampered_cipher = cipher_der;
  // Envelope starts right after OCTET STRING tag+len; byte +4..+7 of envelope is key_class
  const size_t env_off = static_cast<size_t>(cipher_inner.data - cipher_der.data());
  tampered_cipher[env_off + 4] ^= 0x01;
  const auto class_mismatch_dec =
      make_dict({{"o", der_str("od")}, {"rk", blob}, {"d", tampered_cipher}});
  check(ref_key_method(0, class_mismatch_dec.data(), class_mismatch_dec.size(), out) ==
            kReturnDecodeError,
        "class mismatch in ciphertext envelope is rejected with kReturnDecodeError");

  // Tamper ref-key magic
  auto tampered_blob = blob;
  for (size_t i = 0; i + 4 <= tampered_blob.size(); ++i) {
    uint32_t w = 0;
    memcpy(&w, tampered_blob.data() + i, 4);
    if (w == kRefKeyMagic) {
      tampered_blob[i] ^= 0xff;
      break;
    }
  }
  const auto bad_blob_dec = make_dict({{"o", der_str("od")}, {"rk", tampered_blob}, {"d", cipher_der}});
  check(ref_key_method(0, bad_blob_dec.data(), bad_blob_dec.size(), out) == kReturnDecodeError,
        "tampered ref-key blob magic is rejected");

  // 4. create-and-encrypt (ocwe) and create-and-wrap (ocww): SEQUENCE([OCTET(cipher), OCTET(blob)])
  for (const char* op : {"ocwe", "ocww"}) {
    const auto req = make_dict({
        {"o", der_str(op)},
        {"bc", der_num(10)},
        {"kt", der_num(0)},
        {"ed", ed_empty},
        {"d", der_data(symkey)},
    });
    std::vector<uint8_t> seq_out;
    check(ref_key_method(0, req.data(), req.size(), seq_out, fixed_rng) == kReturnSuccess,
          "combined create-and-crypt succeeds");
    DerView seq_body, c_val, b_val;
    uint8_t t1 = 0, t2 = 0;
    size_t l1 = 0, l2 = 0;
    const bool parsed = read_exact_tlv({seq_out.data(), seq_out.size()}, kTagSeq, seq_body) &&
                        read_tlv(seq_body, t1, c_val, l1) && t1 == kTagOctet &&
                        read_tlv({seq_body.data + l1, seq_body.len - l1}, t2, b_val, l2) &&
                        t2 == kTagOctet && l1 + l2 == seq_body.len;
    check(parsed, "combined output is SEQUENCE(OCTET(cipher), OCTET(blob))");
    if (parsed) {
      std::vector<uint8_t> got_blob(b_val.data, b_val.data + b_val.len);
      std::vector<uint8_t> got_cipher(c_val.data, c_val.data + c_val.len);
      const auto dec = make_dict({{"o", der_str("od")}, {"rk", got_blob}, {"d", got_cipher}});
      check(ref_key_method(0, dec.data(), dec.size(), out) == kReturnSuccess &&
                read_exact_tlv({out.data(), out.size()}, kTagOctet, recovered) &&
                recovered.len == symkey.size() &&
                memcmp(recovered.data, symkey.data(), symkey.size()) == 0,
            "combined output decrypts back to original plaintext");
    }
  }

  // 5. Delete (odel)
  const auto del_req = make_dict({{"o", der_str("odel")}, {"rk", blob}});
  check(ref_key_method(0, del_req.data(), del_req.size(), out) == kReturnSuccess && out.empty(),
        "delete with empty-flag ACL succeeds");

  // 6. Security policy refusals: akpu, passcode (cup), user presence (cpo), biometry (cbio),
  //    companion (cob), app password (prp: true), explicit false
  const auto akpu_req = make_dict({
      {"o", der_str("oc")},
      {"bc", der_num(kKeyClassAkpu)},
      {"kt", der_num(0)},
      {"ed", ed_empty},
  });
  check(ref_key_method(0, akpu_req.data(), akpu_req.size(), out, fixed_rng) == kReturnNotFound,
        "key_class_akpu (WhenPasscodeSetThisDeviceOnly) is refused");

  const auto akpu_gen_req = make_dict({
      {"o", der_str("oc")},
      {"bc", der_num(kKeyClassAkpu | 0x20)},
      {"kt", der_num(0)},
      {"ed", ed_empty},
  });
  check(ref_key_method(0, akpu_gen_req.data(), akpu_gen_req.size(), out, fixed_rng) ==
            kReturnNotFound,
        "key_class_akpu with generation bit is refused");

  const auto cup_acl = make_dict({
      {"oe", der_bool(true)},
      {"od", make_dict({{"cup", der_bool(true)}})},
      {"odel", der_bool(true)},
  });
  const auto cpo_acl = make_dict({
      {"oe", der_bool(true)},
      {"od", make_dict({{"cpo", der_str("DeviceOwnerAuthentication")}})},
      {"odel", der_bool(true)},
  });
  const auto bio_acl = make_dict({
      {"oe", der_bool(true)},
      {"od", make_dict({{"cbio", make_dict({})}})},
      {"odel", der_bool(true)},
  });
  const auto prp_acl = make_dict({
      {"dacl", der_bool(true)},
      {"prp", der_bool(true)},
  });
  const auto false_acl = make_dict({{"dacl", der_bool(false)}});

  for (const auto& [label, acl] : std::vector<std::pair<const char*, std::vector<uint8_t>>>{
           {"passcode (cup)", cup_acl},
           {"user-presence policy (cpo)", cpo_acl},
           {"biometry (cbio)", bio_acl},
           {"application password (prp)", prp_acl},
           {"explicit false ACL", false_acl},
       }) {
    const auto req = make_dict({
        {"o", der_str("oc")},
        {"bc", der_num(10)},
        {"kt", der_num(0)},
        {"ed", make_ed_with_acl(acl)},
    });
    const int32_t r = ref_key_method(0, req.data(), req.size(), out, fixed_rng);
    std::string msg = std::string("refuse create for ") + label;
    check(r == kReturnPolicyError, msg.c_str());
  }

  // Also check decrypt/delete refusal if a pre-existing blob carries a biometric ACL
  {
    uint8_t fake_id[kRefKeyIdFieldSize];
    memcpy(fake_id, &kRefKeyMagic, 4);
    memset(fake_id + 4, 0x33, kRefKeyIdSize);
    auto inner = make_dict({{"bc", der_num(10)},
                            {"kt", der_num(0)},
                            {"kv", der_num(1)},
                            {"id", der_data(std::vector<uint8_t>(fake_id, fake_id + sizeof fake_id))}});
    auto bio_blob = make_dict({{"rk", inner}, {"ed", make_ed_with_acl(bio_acl)}});
    std::vector<uint8_t> c;
    seal_payload(10, fake_id + 4, {symkey.data(), symkey.size()}, c);
    const auto bio_dec = make_dict({{"o", der_str("od")}, {"rk", bio_blob}, {"d", c}});
    check(ref_key_method(0, bio_dec.data(), bio_dec.size(), out) == kReturnPolicyError,
          "decrypt on biometric-ACL blob is refused with kReturnPolicyError");
  }

  // 7. Malformed / truncated DER and unknown operations
  bool all_trunc_bad = true;
  for (size_t sz = 0; sz < create_req.size(); ++sz)
    all_trunc_bad =
        all_trunc_bad && ref_key_method(0, create_req.data(), sz, out, fixed_rng) == kReturnBadArgument;
  check(all_trunc_bad, "every truncated DER request is rejected with kReturnBadArgument");

  const auto unknown_op = make_dict({{"o", der_str("osgn")}});
  check(ref_key_method(0, unknown_op.data(), unknown_op.size(), out) == kReturnUnsupported,
        "unknown ref-key operation returns kReturnUnsupported");

  const auto bad_ed = make_dict({
      {"o", der_str("oc")},
      {"bc", der_num(10)},
      {"kt", der_num(0)},
      {"ed", der_str("not-a-dict")},
  });
  check(ref_key_method(0, bad_ed.data(), bad_ed.size(), out, fixed_rng) == kReturnPolicyInvalid,
        "non-dict external_data returns kReturnPolicyInvalid");

  check(ref_key_method(0, create_req.data(), create_req.size(), out, failing_rng) == kReturnError,
        "RNG failure returns kReturnError");

  if (failures) {
    fprintf(stderr, "akstest: %d failed\n", failures);
    return 1;
  }
  printf("akstest: all ok\n");
}
