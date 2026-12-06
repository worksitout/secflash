// Sample for sf-java-deserialize: must not be caught. Plain Jackson into a fixed class, SnakeYAML
// with its safe constructor, and Java serialization of the app's own file.
package shop.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

@Path("/safe/import")
public class SafeImportResource {
    private final ObjectMapper mapper = new ObjectMapper();

    @POST
    @Path("/json")
    public Order json(String body) throws IOException {
        return mapper.readValue(body, Order.class);
    }

    @POST
    @Path("/yaml")
    public Object yaml(String body) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.load(body);
    }

    @POST
    @Path("/cache")
    public Object cache() throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new FileInputStream("/var/cache/shop.bin"))) {
            return in.readObject();
        }
    }

    public static class Order {
        public String sku;
    }
}
