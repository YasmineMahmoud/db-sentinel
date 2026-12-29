package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class ConnectionPasswordRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.tokens().stream().anyMatch(ConnectionLiteral::matches)) {
            return Optional.of(new Finding(RuleId.CONNECTION_PASSWORD, p.line(),
                "Remove embedded secrets and rotate any exposed credentials."));
        }
        return Optional.empty();
    }
}
