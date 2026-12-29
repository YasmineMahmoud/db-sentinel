package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class AdminOptionRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "GRANT") && p.contains("WITH", "ADMIN", "OPTION")) {
            return Optional.of(new Finding(RuleId.ADMIN_OPTION, p.line(),
                "Restrict role delegation to approved administrators."));
        }
        return Optional.empty();
    }
}
