// Sample for sf-java-code: must not be caught. A fixed expression given the visitor's value as
// a variable, and a class picked from the app's own list.
package shop.web;

import java.util.Map;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SafeCalcController {
    private final ExpressionParser parser = new SpelExpressionParser();
    private static final Map<String, String> PLUGINS = Map.of("csv", "shop.plugins.Csv");

    @GetMapping("/safe/price")
    public Object price(@RequestParam String amount) {
        StandardEvaluationContext ctx = new StandardEvaluationContext();
        ctx.setVariable("amount", amount);
        return parser.parseExpression("#amount * 1.2").getValue(ctx);
    }

    @GetMapping("/safe/plugin")
    public Object plugin(@RequestParam String type) throws Exception {
        if (!PLUGINS.containsKey(type)) {
            return null;
        }
        return Class.forName(PLUGINS.get(type)).getDeclaredConstructor().newInstance();
    }
}
