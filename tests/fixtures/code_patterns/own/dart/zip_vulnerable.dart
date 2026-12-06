// Sample for own-dart-zip (package:archive, package:tar): must be caught on the marked lines.
// Each entry is written to the path its own name gives, "../" included, and a link is made to
// point where the archive says.
import 'dart:io';

import 'package:archive/archive.dart';
import 'package:path/path.dart' as p;
import 'package:tar/tar.dart';

Future<void> unpack(List<int> bytes, String dir) async {
  final archive = ZipDecoder().decodeBytes(bytes);
  for (final entry in archive.files) {
    final out = File(p.join(dir, entry.name)); // expect: own-dart-zip
    await out.create(recursive: true);
    await out.writeAsBytes(entry.content as List<int>);
  }
}

Future<void> unpackTar(Stream<List<int>> stream, String dir) async {
  final reader = TarReader(stream);
  while (await reader.moveNext()) {
    final entry = reader.current;
    final path = p.joinAll([dir, ...p.posix.split(entry.name)]); // expect: own-dart-zip
    await entry.contents.pipe(File(path).openWrite());
  }
}

void links(Archive archive, String dir) {
  for (final file in archive.files) {
    final path = p.join(dir, p.normalize(file.name));
    if (!p.isWithin(dir, path)) continue;
    if (file.isSymbolicLink) {
      Link(path).createSync(p.normalize(file.nameOfLinkedFile), recursive: true); // expect: own-dart-zip
    }
  }
}
