package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.truncate.Truncate;
import org.springframework.stereotype.Component;

@Component
public final class TruncateRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.statement() instanceof Truncate) {
            return Optional.of(new Finding(RuleId.TRUNCATE, p.line(),
                "Verify the target and recovery plan before clearing the table."));
        }
        return Optional.empty();
    }
}
