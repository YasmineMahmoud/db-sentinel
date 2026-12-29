package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class GrantAllRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "GRANT", "ALL") && p.find("TO") > 1) {
            return Optional.of(new Finding(RuleId.GRANT_ALL, p.line(),
                "Review the grant scope and allow only the operations the account needs."));
        }
        return Optional.empty();
    }
}
