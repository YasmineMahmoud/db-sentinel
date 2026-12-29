package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DropConstraintRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "ALTER", "TABLE") && p.contains("DROP", "CONSTRAINT")) {
            return Optional.of(new Finding(RuleId.DROP_CONSTRAINT, p.line(),
                "Confirm how the integrity requirement will be enforced."));
        }
        return Optional.empty();
    }
}
