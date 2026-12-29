package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DisableConstraintRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "ALTER", "TABLE") && (p.contains("DISABLE", "CONSTRAINT")
                || p.contains("NOCHECK", "CONSTRAINT") || p.contains("WITH", "NOCHECK", "ADD")
                || p.contains("NOT", "VALID") || p.find("NOVALIDATE") >= 3)) {
            return Optional.of(new Finding(RuleId.DISABLE_CONSTRAINT, p.line(),
                "Validate existing rows and restore enforcement."));
        }
        return Optional.empty();
    }
}
