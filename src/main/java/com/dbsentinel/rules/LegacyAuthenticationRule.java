package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class LegacyAuthenticationRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.accountStatement() && (p.contains("WITH", "mysql_native_password")
                || p.contains("WITH", "mysql_old_password") || p.contains("VIA", "mysql_old_password"))) {
            return Optional.of(new Finding(RuleId.LEGACY_AUTHENTICATION, p.line(),
                "Review the plugin against your database version and authentication policy."));
        }
        return Optional.empty();
    }
}
