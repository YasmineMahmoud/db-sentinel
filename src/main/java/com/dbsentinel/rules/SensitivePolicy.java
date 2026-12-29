package com.dbsentinel.rules;

import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("dbsentinel")
public record SensitivePolicy(Set<String> passwordColumns, Set<String> sensitiveColumns,
                              Set<String> sensitiveTables, Set<String> tokenColumns) {
    public SensitivePolicy {
        passwordColumns = normalize(passwordColumns);
        sensitiveColumns = normalize(sensitiveColumns);
        sensitiveTables = normalize(sensitiveTables);
        tokenColumns = normalize(tokenColumns);
    }

    private static Set<String> normalize(Set<String> names) {
        return names.stream().map(SensitivePolicy::name).collect(Collectors.toUnmodifiableSet());
    }

    static String name(String value) {
        return value.trim().replace("\"", "").replace("`", "").replace("[", "")
            .replace("]", "").toLowerCase(Locale.ROOT);
    }

    boolean sensitive(String column) {
        String key = name(column);
        return passwordColumns.contains(key) || sensitiveColumns.contains(key) || tokenColumns.contains(key);
    }
}
