package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class DisableTriggerRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "DISABLE", "TRIGGER") || p.at(0, "ALTER", "TRIGGER") && p.find("DISABLE") >= 3
                || p.at(0, "ALTER", "TABLE") && (p.contains("DISABLE", "TRIGGER") || p.contains("DISABLE", "ALL", "TRIGGERS"))) {
            return Optional.of(new Finding(RuleId.DISABLE_TRIGGER, p.line(),
                "Verify audit and integrity effects before disabling triggers."));
        }
        return Optional.empty();
    }
}
