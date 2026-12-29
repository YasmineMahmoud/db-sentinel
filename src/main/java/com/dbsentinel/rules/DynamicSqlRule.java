package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DynamicSqlRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "PREPARE") && p.find("FROM") > 1
                || p.at(0, "EXECUTE", "IMMEDIATE") || dynamicExecution(p)) {
            return Optional.of(new Finding(RuleId.DYNAMIC_SQL, p.line(),
                "Review the source of the SQL text and bind data values. This indicator alone does not prove injection."));
        }
        return Optional.empty();
    }

    private boolean dynamicExecution(ParsedStatement p) {
        if (!p.at(0, "EXEC") && !p.at(0, "EXECUTE")) return false;
        return p.at(1, "(") || p.at(1, "sp_executesql") || p.at(1, "sys", ".", "sp_executesql")
            || p.token(1).startsWith("@") || p.token(1).startsWith("'");
    }
}
