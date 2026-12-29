package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class PublicGrantRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.at(0, "GRANT") && p.find("TO") > 1 && (p.contains("TO", "PUBLIC")
                || p.find("PUBLIC") > p.find("TO") && p.contains(",", "PUBLIC"))) {
            return Optional.of(new Finding(RuleId.PUBLIC_GRANT, p.line(),
                "Grant access to a named role with the required scope."));
        }
        return Optional.empty();
    }
}
