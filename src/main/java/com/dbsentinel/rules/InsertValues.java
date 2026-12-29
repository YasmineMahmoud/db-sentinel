package com.dbsentinel.rules;

import java.util.function.BiPredicate;
import net.sf.jsqlparser.expression.*;
import net.sf.jsqlparser.expression.operators.relational.*;
import net.sf.jsqlparser.statement.Statement;
import net.sf.jsqlparser.statement.insert.Insert;
import net.sf.jsqlparser.statement.select.Values;

final class InsertValues {
    private InsertValues() {}

    static boolean any(Statement statement, BiPredicate<String, Expression> test) {
        if (!(statement instanceof Insert insert) || insert.getColumns() == null
                || !(insert.getSelect() instanceof Values values)) return false;
        var rows = values.getExpressions();
        if (rows instanceof ParenthesedExpressionList<?>) return row(insert, rows, test);
        for (var entry : rows) {
            if (entry instanceof ParenthesedExpressionList<?> tuple && row(insert, tuple, test)) return true;
        }
        return false;
    }

    private static boolean row(Insert insert, ExpressionList<?> values, BiPredicate<String, Expression> test) {
        var columns = insert.getColumns();
        if (columns.size() != values.size()) return false;
        for (int i = 0; i < columns.size(); i++) {
            String column = SensitivePolicy.name(columns.get(i).getColumnName());
            if (test.test(column, values.get(i))) return true;
        }
        return false;
    }

    static boolean literal(String value) {
        String s = value.trim();
        return !s.isEmpty() && !s.startsWith("${") && !s.startsWith("{{")
            && !s.equals("?") && !s.equalsIgnoreCase("REDACTED") && !s.matches("\\*+");
    }
}
