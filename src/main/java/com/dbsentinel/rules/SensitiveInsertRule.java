package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.expression.StringValue;
import net.sf.jsqlparser.expression.LongValue;
import net.sf.jsqlparser.expression.DoubleValue;
import org.springframework.stereotype.Component;

@Component
public final class SensitiveInsertRule implements SecurityRule {
    private final SensitivePolicy policy;

    public SensitiveInsertRule(SensitivePolicy policy) {
        this.policy = policy;
    }

    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (InsertValues.any(p.statement(), (column, value) -> policy.sensitiveColumns().contains(column)
                && !policy.passwordColumns().contains(column) && !policy.tokenColumns().contains(column)
                && (value instanceof LongValue || value instanceof DoubleValue
                    || value instanceof StringValue s && InsertValues.literal(s.getValue())))) {
            return Optional.of(new Finding(RuleId.SENSITIVE_INSERT, p.line(),
                "Confirm the data is synthetic or masked before sharing the script."));
        }
        return Optional.empty();
    }
}
