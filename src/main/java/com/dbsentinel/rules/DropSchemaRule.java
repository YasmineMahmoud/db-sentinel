package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.drop.Drop;
import org.springframework.stereotype.Component;

@Component
public final class DropSchemaRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.statement() instanceof Drop drop && "SCHEMA".equalsIgnoreCase(drop.getType())) {
            return Optional.of(new Finding(RuleId.DROP_SCHEMA, p.line(),
                "Check dependent objects and confirm the recovery plan."));
        }
        return Optional.empty();
    }
}
