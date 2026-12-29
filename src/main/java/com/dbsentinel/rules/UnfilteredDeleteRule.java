package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.delete.Delete;
import org.springframework.stereotype.Component;

@Component
public final class UnfilteredDeleteRule implements SecurityRule {
    public Optional<Finding> check(ParsedStatement parsed) {
        if (parsed.statement() instanceof Delete delete && delete.getWhere() == null) {
            int line = parsed.line();
            return Optional.of(new Finding(RuleId.UNFILTERED_DELETE, line,
                "This may delete every row. Verify the intended rows and add a WHERE clause if needed."));
        }
        return Optional.empty();
    }
}
