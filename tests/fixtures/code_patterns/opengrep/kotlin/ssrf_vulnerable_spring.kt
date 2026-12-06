// Sample for sf-kt-ssrf: Spring parameters pick where the server connects. Each marked line must
// be caught.
package shop.web

import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestTemplate
import org.springframework.web.reactive.function.client.WebClient

@RestController
class PreviewController(private val restTemplate: RestTemplate, private val webClient: WebClient) {
    @GetMapping("/preview")
    fun preview(@RequestParam url: String): String? = restTemplate.getForObject(url, String::class.java) // expect: sf-kt-ssrf

    @GetMapping("/fetch")
    fun fetch(@RequestParam target: String): String? =
        webClient.get().uri(target).retrieve().bodyToMono(String::class.java).block() // expect: sf-kt-ssrf
}
