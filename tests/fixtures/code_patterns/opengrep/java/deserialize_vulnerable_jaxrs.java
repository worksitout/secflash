// Sample for sf-java-deserialize: request data goes into a loader that builds any class it names.
// Each marked line must be caught.
package shop.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.thoughtworks.xstream.XStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.util.Base64;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.core.Context;
import org.yaml.snakeyaml.Yaml;

@Path("/import")
public class ImportResource {
    @POST
    @Path("/java")
    public Object java(@Context HttpServletRequest request) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(request.getInputStream())) { // expect: sf-java-deserialize
            return in.readObject();
        }
    }

    @POST
    @Path("/token")
    public Object token(String body) throws Exception {
        byte[] raw = Base64.getDecoder().decode(body);
        return new ObjectInputStream(new ByteArrayInputStream(raw)).readObject(); // expect: sf-java-deserialize
    }

    @POST
    @Path("/xml")
    public Object xml(String body) {
        XStream xstream = new XStream();
        return xstream.fromXML(body); // expect: sf-java-deserialize
    }

    @POST
    @Path("/yaml")
    public Object yaml(String body) {
        Yaml yaml = new Yaml();
        return yaml.load(body); // expect: sf-java-deserialize
    }

    @POST
    @Path("/json")
    public Object json(String body) throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        return mapper.readValue(body, Object.class); // expect: sf-java-deserialize
    }
}
