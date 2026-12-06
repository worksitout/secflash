// Sample for sf-kt-code: request data is run as code. Each marked line must be caught.
package shop.web

import javax.script.ScriptEngineManager
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class CalcController {
    private val parser = SpelExpressionParser()

    @GetMapping("/calc")
    fun calc(@RequestParam expr: String): Any? = parser.parseExpression(expr).value // expect: sf-kt-code

    @PostMapping("/script")
    fun script(@RequestBody body: String): Any? {
        val engine = ScriptEngineManager().getEngineByName("js")
        return engine.eval(body) // expect: sf-kt-code
    }

    @GetMapping("/plugin")
    fun plugin(@RequestParam type: String): Any =
        Class.forName("shop.plugins.$type").getDeclaredConstructor().newInstance() // expect: sf-kt-code
}
