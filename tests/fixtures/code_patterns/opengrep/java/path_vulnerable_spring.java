// Sample for sf-java-path: request data reaches a file path. Each marked line must be caught.
package shop.web;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class FilesController {
    private final Path uploads = Paths.get("/srv/uploads");

    @GetMapping("/files/{name}")
    public byte[] read(@PathVariable String name) throws IOException {
        return Files.readAllBytes(Paths.get("/srv/files", name)); // expect: sf-java-path
    }

    @GetMapping("/download")
    public Resource download(@RequestParam("file") String file) {
        return new FileSystemResource("/srv/exports/" + file); // expect: sf-java-path
    }

    @GetMapping("/legacy")
    public int legacy(@RequestParam String doc) throws IOException {
        try (FileInputStream in = new FileInputStream(new File("/srv/docs", doc))) { // expect: sf-java-path
            return in.read();
        }
    }

    @PostMapping("/upload")
    public String upload(@RequestParam MultipartFile file) throws IOException {
        Path target = uploads.resolve(file.getOriginalFilename()); // expect: sf-java-path
        file.transferTo(target);
        return "ok";
    }
}
