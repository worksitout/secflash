// Sample for sf-java-code: request data is run as code. Each marked line must be caught.
package shop.web;

import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.script.ScriptException;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CalcController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/calc")
    public Object calc(@RequestParam String expr) {
        return parser.parseExpression(expr).getValue(); // expect: sf-java-code
    }

    @PostMapping("/script")
    public Object script(@RequestBody String body) throws ScriptException {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        return engine.eval(body); // expect: sf-java-code
    }

    @GetMapping("/plugin")
    public Object plugin(@RequestParam String type) throws Exception {
        return Class.forName("shop.plugins." + type).getDeclaredConstructor().newInstance(); // expect: sf-java-code
    }
}
