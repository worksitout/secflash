// Sample for sf-java-path: must not be caught. Only the file's own name is kept, the resolved
// path is checked to stay inside the folder, an upload's content is copied to a name the app
// makes, and a number picks the file.
package shop.web;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.UUID;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class SafeFilesController {
    private final Path base = Paths.get("/srv/files").toAbsolutePath().normalize();

    @GetMapping("/safe/name")
    public byte[] byName(@RequestParam String name) throws IOException {
        String clean = FilenameUtils.getName(name);
        return Files.readAllBytes(Paths.get("/srv/files", clean));
    }

    @GetMapping("/safe/inside")
    public byte[] inside(@RequestParam String name) throws IOException {
        Path wanted = base.resolve(name).normalize();
        if (!wanted.startsWith(base)) {
            throw new IOException("outside");
        }
        return Files.readAllBytes(wanted);
    }

    @PostMapping("/safe/upload")
    public String upload(@RequestParam MultipartFile file) throws IOException {
        Path target = base.resolve(UUID.randomUUID() + ".bin");
        Files.copy(file.getInputStream(), target);
        String shown = new File(file.getOriginalFilename()).getName();
        return shown;
    }

    @GetMapping("/safe/page")
    public byte[] page(@RequestParam String n) throws IOException {
        int number = Integer.parseInt(n);
        return Files.readAllBytes(base.resolve("page-" + number + ".html"));
    }

    @GetMapping("/safe/book")
    public byte[] book(@RequestParam String id) throws IOException {
        Book book = bookRepository.findById(id).orElseThrow();
        return Files.readAllBytes(Paths.get(book.getPath()));
    }

    @GetMapping("/safe/checked")
    public byte[] checked(@RequestParam String name) throws IOException {
        checkDirectoryTraversal(name);
        return Files.readAllBytes(Paths.get("/srv/files", name));
    }

    private static void checkDirectoryTraversal(String name) {
        if (name.contains("..") || name.startsWith("/")) {
            throw new IllegalArgumentException("outside");
        }
    }

    private BookRepository bookRepository;

    interface BookRepository {
        java.util.Optional<Book> findById(String id);
    }

    static class Book {
        private String path;

        String getPath() {
            return path;
        }
    }
}
