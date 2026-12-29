package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.schema.Column;
import net.sf.jsqlparser.schema.Table;
import net.sf.jsqlparser.statement.create.view.CreateView;
import net.sf.jsqlparser.statement.select.AllColumns;
import net.sf.jsqlparser.statement.select.PlainSelect;
import org.springframework.stereotype.Component;

@Component
public final class SensitiveViewRule implements SecurityRule {
    private final SensitivePolicy policy;

    public SensitiveViewRule(SensitivePolicy policy) {
        this.policy = policy;
    }

    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.statement() instanceof CreateView view && view.getSelect() instanceof PlainSelect select
                && exposesColumn(select)) {
            return Optional.of(new Finding(RuleId.SENSITIVE_VIEW, p.line(),
                "Check projected fields and view grants. Mask sensitive values or restrict access."));
        }
        return Optional.empty();
    }

    private boolean exposesColumn(PlainSelect select) {
        for (var item : select.getSelectItems()) {
            if (item.getExpression() instanceof Column column && policy.sensitive(column.getColumnName()))
                return true;
            if (item.getExpression() instanceof AllColumns && select.getFromItem() instanceof Table source
                    && policy.sensitiveTables().contains(SensitivePolicy.name(source.getName()))) return true;
        }
        return false;
    }
}
