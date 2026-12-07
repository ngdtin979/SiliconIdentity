#include <iostream>
#include <cassert>
#include <string>
#include "silicon_identity.hpp"

int main() {
    std::cout << "=== Silicon Identity: Running Unit Tests ===" << std::endl;
    // 1. Test standard SHA-256 with NIST vector "abc"
    // Expected full hash: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    std::string test_vector_abc = "abc";
    std::string hash_full_abc = silicon::detail::compute_sha256_hexadecimal_digest(test_vector_abc, 64);
    std::string hash_16_abc = silicon::detail::compute_sha256_hexadecimal_digest(test_vector_abc, 16);
    std::cout << "[Test 1] 'abc' Full SHA-256: " << hash_full_abc << std::endl;
    std::cout << "[Test 1] 'abc' 16-Hex:       " << hash_16_abc << std::endl;
    assert(hash_full_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert(hash_16_abc == "ba7816bf8f01cfea");
    std::cout << "  -> NIST Test Vector PASS!" << std::endl;

    // 2. Test empty string ""
    // Expected full hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    std::string hash_empty = silicon::detail::compute_sha256_hexadecimal_digest("", 64);
    assert(hash_empty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    std::cout << "  -> Empty String Test Vector PASS!" << std::endl;

    // 3. Test multi-block NIST FIPS 180-4 SHA-256 vector (448 bits)
    std::string multi_block_input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    std::string hash_multi_block = silicon::detail::compute_sha256_hexadecimal_digest(multi_block_input, 64);
    assert(hash_multi_block == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    std::cout << "  -> Multi-Block NIST Test Vector PASS!" << std::endl;

    // 4. Test case-insensitive "unknown" & whitespace property filtering
    assert(silicon::detail::is_ignored_property_value(""));
    assert(silicon::detail::is_ignored_property_value("   "));
    assert(silicon::detail::is_ignored_property_value("unknown"));
    assert(silicon::detail::is_ignored_property_value("UNKNOWN"));
    assert(silicon::detail::is_ignored_property_value("Unknown"));
    assert(silicon::detail::is_ignored_property_value("  uNkNoWn \n"));
    assert(!silicon::detail::is_ignored_property_value("mt6833"));
    assert(silicon::detail::right_rotate_uint32(0x12345678U, 0U) == 0x12345678U);
    std::cout << "  -> Property Sanitization & Rotate Guard PASS!" << std::endl;

    // 5. Test Synthetic Hardware Entropy string & exact bit parity with Java
    std::vector<silicon::HardwarePropertyEntry> mock_properties = {
        {"ro.boot.serialno", "0x51c72051"},
        {"ro.serialno", "0x51c72051"},
        {"ro.product.board", "oppo6833"},
        {"ro.board.platform", "mt6833"},
        {"ro.boot.hardware", "mt6833"},
        {"ro.hardware", "mt6833"},
        {"ro.product.brand", "OPPO"},
        {"ro.product.manufacturer", "OPPO"},
        {"ro.product.model", "CPH2339"},
        {"ro.product.name", "CPH2339"},
        {"ro.product.device", "OP4F77L1"}
    };
    std::string expected_entropy =
        "ro.boot.serialno:0x51c72051;ro.serialno:0x51c72051;ro.product.board:oppo6833;"
        "ro.board.platform:mt6833;ro.boot.hardware:mt6833;ro.hardware:mt6833;"
        "ro.product.brand:OPPO;ro.product.manufacturer:OPPO;ro.product.model:CPH2339;"
        "ro.product.name:CPH2339;ro.product.device:OP4F77L1;";
    std::string entropy = silicon::SiliconIdentity::build_entropy_string(mock_properties);
    std::string key16 = silicon::detail::compute_sha256_hexadecimal_digest(entropy, 16);
    std::string key64 = silicon::detail::compute_sha256_hexadecimal_digest(entropy, 64);
    std::cout << "[Test 2] Mock Hardware Entropy: " << entropy << std::endl;
    std::cout << "  -> 16-Hex Key: " << key16 << std::endl;
    std::cout << "  -> 64-Hex Key: " << key64 << std::endl;
    assert(entropy == expected_entropy);
    assert(key16 == "84d39d687bf12e66");
    assert(key64 == "84d39d687bf12e661e59277143092061546c477c1ecf7bed3cf99432b843ee24");
    std::cout << "=== ALL TESTS PASSED SUCCESSFULLY! ===" << std::endl;
    return 0;
}
