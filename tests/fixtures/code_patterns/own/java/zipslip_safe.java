// Careful version: every entry's full path is checked to still be inside the folder.
package shop.imports;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class CarefulUnpack {
  public void unpack(ZipInputStream zip, Path folder) throws Exception {
    ZipEntry entry;
    while ((entry = zip.getNextEntry()) != null) {
      Path out = folder.resolve(entry.getName()).normalize();
      if (!out.startsWith(folder)) {
        throw new IllegalStateException("entry outside the folder");
      }
      Files.copy(zip, out);
    }
  }
}
