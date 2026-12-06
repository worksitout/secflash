// Careful sample for own-dart-zip (package:archive): the joined path is checked to stay inside
// the folder before anything is written; a list of entry names only.
import 'dart:io';

import 'package:archive/archive.dart';
import 'package:path/path.dart' as p;

Future<void> unpack(List<int> bytes, String dir) async {
  final archive = ZipDecoder().decodeBytes(bytes);
  for (final entry in archive.files) {
    final target = p.normalize(p.join(dir, entry.name));
    if (!p.isWithin(dir, target)) {
      throw const FormatException('entry outside the folder');
    }
    await File(target).writeAsBytes(entry.content as List<int>);
  }
}

List<String> names(Archive archive) {
  final out = <String>[];
  for (final entry in archive.files) {
    out.add(entry.name);
  }
  return out;
}
