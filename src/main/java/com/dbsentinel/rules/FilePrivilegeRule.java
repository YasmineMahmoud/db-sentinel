package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class FilePrivilegeRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.grants("FILE", "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program")) {
            return Optional.of(new Finding(RuleId.FILE_PRIVILEGE, p.line(),
                "Review server file access and remove unnecessary grants."));
        }
        return Optional.empty();
    }
}
