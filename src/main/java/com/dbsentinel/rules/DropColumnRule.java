package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DropColumnRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "ALTER", "TABLE") && p.contains("DROP", "COLUMN")) {
            return Optional.of(new Finding(RuleId.DROP_COLUMN, p.line(),
                "Check for data loss and dependent code."));
        }
        return Optional.empty();
    }
}
