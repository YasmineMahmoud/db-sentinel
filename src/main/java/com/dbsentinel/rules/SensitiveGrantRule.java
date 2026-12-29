package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class SensitiveGrantRule implements SecurityRule {
    private final SensitivePolicy policy;

    public SensitiveGrantRule(SensitivePolicy policy) {
        this.policy = policy;
    }

    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "GRANT") && targetsSensitiveTable(p)
                && (p.at(1, "ALL") || p.contains("TO", "PUBLIC")
                    || p.contains("WITH", "GRANT", "OPTION") || p.contains("@", "'%'"))) {
            return Optional.of(new Finding(RuleId.SENSITIVE_GRANT, p.line(),
                "Confirm the grantee and restrict sensitive table access to necessary operations."));
        }
        return Optional.empty();
    }

    private boolean targetsSensitiveTable(ParsedStatement p) {
        int on = p.find("ON"), to = p.find("TO");
        if (on < 1 || to <= on + 1) return false;
        int i = on + 1;
        if (p.at(i, "TABLE")) i++;
        for (; i < to; i++) {
            if (!p.at(i + 1, ".") && policy.sensitiveTables().contains(SensitivePolicy.name(p.token(i))))
                return true;
        }
        return false;
    }
}
