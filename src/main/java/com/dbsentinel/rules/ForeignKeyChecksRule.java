package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class ForeignKeyChecksRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "SET") && (p.contains("FOREIGN_KEY_CHECKS", "=", "0")
                || p.contains("FOREIGN_KEY_CHECKS", "=", "OFF")
                || p.contains("FOREIGN_KEY_CHECKS", "=", "FALSE"))) {
            return Optional.of(new Finding(RuleId.FOREIGN_KEY_CHECKS, p.line(),
                "Keep checks enabled or validate affected relationships after loading."));
        }
        return Optional.empty();
    }
}
