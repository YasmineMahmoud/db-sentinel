package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class PasswordExpirationRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.accountStatement() && (p.contains("PASSWORD", "EXPIRE", "NEVER")
                || p.contains("VALID", "UNTIL", "'infinity'") || p.contains("CHECK_EXPIRATION", "=", "OFF"))) {
            return Optional.of(new Finding(RuleId.PASSWORD_EXPIRATION, p.line(),
                "Check this exception against your account lifecycle policy."));
        }
        return Optional.empty();
    }
}
