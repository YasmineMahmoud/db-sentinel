package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.drop.Drop;
import org.springframework.stereotype.Component;

@Component
public final class DropIndexRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.statement() instanceof Drop drop && "INDEX".equalsIgnoreCase(drop.getType())) {
            return Optional.of(new Finding(RuleId.DROP_INDEX, p.line(),
                "Review uniqueness requirements and query plans."));
        }
        return Optional.empty();
    }
}
