// Sample for sf-kt-code: must not be caught. A fixed expression given the visitor's value as a
// variable, and a class picked from the app's own list.
package shop.web

import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.StandardEvaluationContext
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class SafeCalcController {
    private val parser = SpelExpressionParser()
    private val plugins = mapOf("csv" to "shop.plugins.Csv")

    @GetMapping("/safe/price")
    fun price(@RequestParam amount: String): Any? {
        val ctx = StandardEvaluationContext()
        ctx.setVariable("amount", amount)
        return parser.parseExpression("#amount * 1.2").getValue(ctx)
    }

    @GetMapping("/safe/plugin")
    fun plugin(@RequestParam type: String): Any? {
        if (!plugins.containsKey(type)) return null
        return Class.forName(plugins.getValue(type)).getDeclaredConstructor().newInstance()
    }
}
