package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DropUserRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "DROP", "USER") && p.tokens().size() > 2) {
            return Optional.of(new Finding(RuleId.DROP_USER, p.line(),
                "Review ownership and service dependencies first."));
        }
        return Optional.empty();
    }
}
