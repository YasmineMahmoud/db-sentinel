package com.dbsentinel.rules;

import net.sf.jsqlparser.expression.*;
import net.sf.jsqlparser.expression.operators.conditional.AndExpression;
import net.sf.jsqlparser.expression.operators.conditional.OrExpression;
import net.sf.jsqlparser.expression.operators.relational.EqualsTo;
import net.sf.jsqlparser.expression.operators.relational.ParenthesedExpressionList;

// Prove a small set of tautologies without evaluating SQL or assuming non-null columns.
final class ConstantPredicate {
    private ConstantPredicate() {}

    static boolean alwaysTrue(Expression e) {
        if (e instanceof ParenthesedExpressionList<?> list && list.size() == 1)
            return alwaysTrue(list.get(0));
        if (e instanceof BooleanValue value) return value.getValue();
        if (e instanceof OrExpression or)
            return alwaysTrue(or.getLeftExpression()) || alwaysTrue(or.getRightExpression());
        if (e instanceof AndExpression and)
            return alwaysTrue(and.getLeftExpression()) && alwaysTrue(and.getRightExpression());
        if (e instanceof EqualsTo eq) {
            Expression a = eq.getLeftExpression(), b = eq.getRightExpression();
            if (a instanceof LongValue x && b instanceof LongValue y)
                return x.getBigIntegerValue().equals(y.getBigIntegerValue());
            if (a instanceof StringValue x && b instanceof StringValue y)
                return !x.getValue().isEmpty() && x.getValue().equals(y.getValue());
        }
        return false;
    }
}
