package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class AdministrativePrivilegeRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.grants("SUPER", "SYSTEM_USER", "CREATEUSER", "CREATEROLE", "SYSDBA", "BYPASSRLS")
                || p.at(0, "GRANT") && (p.contains("ALTER", "SYSTEM") || p.contains("CREATE", "USER")
                || p.contains("CONTROL", "SERVER") || p.contains("GRANT", "ANY", "PRIVILEGE"))) {
            return Optional.of(new Finding(RuleId.ADMINISTRATIVE_PRIVILEGE, p.line(),
                "Scope administrative permissions to dedicated operators."));
        }
        return Optional.empty();
    }
}
