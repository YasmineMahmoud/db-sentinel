package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class PrivateKeyRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.tokens().stream().anyMatch(PrivateKeyRule::keyBlock)) {
            return Optional.of(new Finding(RuleId.PRIVATE_KEY, p.line(),
                "Remove the key from the script and rotate it if real. Use a managed key store."));
        }
        return Optional.empty();
    }

    private static boolean keyBlock(String token) {
        if (!token.startsWith("'") && !token.startsWith("$$")) return false;
        for (String prefix : new String[]{"", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "}) {
            String marker = prefix + "PRIVATE KEY-----";
            int begin = token.indexOf("-----BEGIN " + marker);
            if (begin >= 0 && token.indexOf("-----END " + marker) > begin + 11 + marker.length()) return true;
        }
        return false;
    }
}
