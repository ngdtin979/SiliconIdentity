import android.content.Context;
import android.os.Build;
import android.os.SystemProperties;
import com.silicon.identity.SiliconIdentity;

public final class TestSiliconIdentityParity {
    private static final String EXPECTED_ENTROPY =
        "ro.boot.serialno:0x51c72051;"
        + "ro.serialno:0x51c72051;"
        + "ro.product.board:oppo6833;"
        + "ro.board.platform:mt6833;"
        + "ro.boot.hardware:mt6833;"
        + "ro.hardware:mt6833;"
        + "ro.product.brand:OPPO;"
        + "ro.product.manufacturer:OPPO;"
        + "ro.product.model:CPH2339;"
        + "ro.product.name:CPH2339;"
        + "ro.product.device:OP4F77L1;";

    private static final String EXPECTED_16_HEX = "84d39d687bf12e66";
    private static final String EXPECTED_64_HEX =
        "84d39d687bf12e661e59277143092061546c477c1ecf7bed3cf99432b843ee24";

    private static void requireEquals(String actual, String expected, String label) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(label + " mismatch: expected='" + expected + "', actual='" + actual + "'");
        }
    }

    public static void main(String[] args) {
        System.out.println("=== Silicon Identity: Java Parity & Fallback Tests ===");

        SystemProperties.clear();
        SystemProperties.set("ro.boot.serialno", "0x51c72051");
        SystemProperties.set("ro.serialno", "0x51c72051");
        SystemProperties.set("ro.product.board", "oppo6833");
        SystemProperties.set("ro.board.platform", "  mt6833 \n");
        SystemProperties.set("ro.boot.hardware", "mt6833");
        SystemProperties.set("ro.hardware", "mt6833");
        SystemProperties.set("ro.product.brand", "OPPO");
        SystemProperties.set("ro.product.manufacturer", "OPPO");
        SystemProperties.set("ro.product.model", "CPH2339");
        SystemProperties.set("ro.product.name", "CPH2339");
        SystemProperties.set("ro.product.device", "OP4F77L1");

        String entropy = SiliconIdentity.build_entropy_string();
        String key16 = SiliconIdentity.get_unique_identifier_16_hex(new Context());
        String key64 = SiliconIdentity.get_unique_identifier_full_sha256(new Context());

        System.out.println("  -> Entropy:    " + entropy);
        System.out.println("  -> 16-Hex Key: " + key16);
        System.out.println("  -> 64-Hex Key: " + key64);

        requireEquals(entropy, EXPECTED_ENTROPY, "build_entropy_string");
        requireEquals(key16, EXPECTED_16_HEX, "get_unique_identifier_16_hex");
        requireEquals(key64, EXPECTED_64_HEX, "get_unique_identifier_full_sha256");

        // Verify case-insensitive "unknown" and blank property filtering
        SystemProperties.set("ro.hardware", "UNKNOWN");
        SystemProperties.set("ro.product.device", " Unknown ");
        SystemProperties.set("ro.product.name", "   ");
        if (SiliconIdentity.retrieve_raw_hardware_properties().size() != 8) {
            throw new AssertionError("Expected 8 filtered properties when 3 are blank/unknown");
        }

        // Verify null / punctuation-only Build.MODEL fallback safety
        SystemProperties.clear();
        Build.MODEL = null;
        requireEquals(SiliconIdentity.get_unique_identifier_16_hex(), "device_unknown", "null model 16-hex");
        requireEquals(SiliconIdentity.get_unique_identifier_full_sha256(), "device_unknown", "null model 64-hex");

        Build.MODEL = "---";
        requireEquals(SiliconIdentity.get_unique_identifier_16_hex(), "device_unknown", "punctuation model 16-hex");

        Build.MODEL = "CPH-2339";
        requireEquals(SiliconIdentity.get_unique_identifier_16_hex(), "device_cph2339", "sanitized model 16-hex");
        requireEquals(SiliconIdentity.get_unique_identifier_full_sha256(), "device_cph2339", "sanitized model 64-hex");

        System.out.println("ALL JAVA PARITY TESTS PASSED!");
    }
}
