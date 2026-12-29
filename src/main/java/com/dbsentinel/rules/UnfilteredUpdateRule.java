package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.update.Update;
import org.springframework.stereotype.Component;

@Component
public final class UnfilteredUpdateRule implements SecurityRule {
    public Optional<Finding> check(ParsedStatement parsed) {
        if (parsed.statement() instanceof Update update && update.getWhere() == null) {
            int line = parsed.line();
            return Optional.of(new Finding(RuleId.UNFILTERED_UPDATE, line,
                "This may change every row. Verify the intended rows and add a WHERE clause if needed."));
        }
        return Optional.empty();
    }
}
