package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class SuperuserRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if ((p.at(0, "CREATE", "USER") || p.at(0, "CREATE", "ROLE")
                || p.at(0, "ALTER", "USER") || p.at(0, "ALTER", "ROLE")) && p.find("SUPERUSER") >= 3) {
            return Optional.of(new Finding(RuleId.SUPERUSER, p.line(),
                "Use explicit privileges instead of unrestricted account access."));
        }
        return Optional.empty();
    }
}
