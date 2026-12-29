package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class GrantOptionRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "GRANT") && p.contains("WITH", "GRANT", "OPTION")) {
            return Optional.of(new Finding(RuleId.GRANT_OPTION, p.line(),
                "Remove onward delegation unless explicitly approved."));
        }
        return Optional.empty();
    }
}
