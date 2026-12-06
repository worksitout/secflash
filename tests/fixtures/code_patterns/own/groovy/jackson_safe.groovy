// Sample for own-groovy-jackson: must not be caught. A plain mapper reading into a known class.
import com.fasterxml.jackson.databind.ObjectMapper

class Codec {
    static final ObjectMapper MAPPER = new ObjectMapper()

    static Order read(String json) {
        MAPPER.readValue(json, Order)
    }
}
