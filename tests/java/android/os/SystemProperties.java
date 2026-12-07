package android.os;

import java.util.HashMap;
import java.util.Map;

public final class SystemProperties {
    private static final Map<String, String> PROPERTIES = new HashMap<String, String>();

    private SystemProperties() {
    }

    public static void clear() {
        PROPERTIES.clear();
    }

    public static void set(String key, String value) {
        if (value == null) {
            PROPERTIES.remove(key);
        } else {
            PROPERTIES.put(key, value);
        }
    }

    public static String get(String key, String defaultValue) {
        String value = PROPERTIES.get(key);
        return (value != null) ? value : defaultValue;
    }
}
