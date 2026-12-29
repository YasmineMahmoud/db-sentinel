package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.drop.Drop;
import org.springframework.stereotype.Component;

@Component
public final class DropTableRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.statement() instanceof Drop drop && "TABLE".equalsIgnoreCase(drop.getType())) {
            return Optional.of(new Finding(RuleId.DROP_TABLE, p.line(),
                "Confirm the table is obsolete and verify a recovery plan before dropping it."));
        }
        return Optional.empty();
    }
}
