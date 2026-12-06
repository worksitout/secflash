// Sample for own-java-zipslip: archive entries written under the names they carry.
package shop.imports;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class Unpack {
  public void unpack(ZipInputStream zip, File folder) throws Exception {
    ZipEntry entry;
    while ((entry = zip.getNextEntry()) != null) {
      File out = new File(folder, entry.getName()); // expect: own-java-zipslip
      Files.copy(zip, out.toPath());
    }
  }

  public void unpackTo(ZipInputStream zip, Path folder) throws Exception {
    ZipEntry entry;
    while ((entry = zip.getNextEntry()) != null) {
      Files.copy(zip, folder.resolve(entry.getName())); // expect: own-java-zipslip
    }
  }
}
