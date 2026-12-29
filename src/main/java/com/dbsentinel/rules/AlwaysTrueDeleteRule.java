package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.statement.delete.Delete;
import org.springframework.stereotype.Component;

@Component
public final class AlwaysTrueDeleteRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.statement() instanceof Delete change && ConstantPredicate.alwaysTrue(change.getWhere())) {
            return Optional.of(new Finding(RuleId.ALWAYS_TRUE_DELETE, p.line(),
                "The predicate accepts every row. Replace it with a selective filter."));
        }
        return Optional.empty();
    }
}
