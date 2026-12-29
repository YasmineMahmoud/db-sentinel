package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DropDatabaseRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "DROP", "DATABASE") && p.tokens().size() > 2) {
            return Optional.of(new Finding(RuleId.DROP_DATABASE, p.line(),
                "Confirm the target environment, approval and recovery plan before dropping a database."));
        }
        return Optional.empty();
    }
}
