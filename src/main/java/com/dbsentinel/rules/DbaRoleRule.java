package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DbaRoleRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.grants("DBA", "DB_OWNER", "SYSADMIN")) {
            return Optional.of(new Finding(RuleId.DBA_ROLE, p.line(),
                "Use a narrower role for routine operations."));
        }
        return Optional.empty();
    }
}
