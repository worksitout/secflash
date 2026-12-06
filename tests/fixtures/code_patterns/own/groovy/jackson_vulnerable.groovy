// Sample for own-groovy-jackson: must be caught on the marked line. Jackson told to build
// whatever class the JSON names.
import com.fasterxml.jackson.databind.ObjectMapper

class LegacyCodec {
    static final ObjectMapper MAPPER = new ObjectMapper()

    static {
        MAPPER.enableDefaultTyping() // expect: own-groovy-jackson
    }

    static Object read(String json) {
        MAPPER.readValue(json, Object)
    }
}
