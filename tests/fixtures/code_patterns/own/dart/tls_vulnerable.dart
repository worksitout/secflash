// Sample for own-dart-tls-off and own-dart-tls-off-option (dart:io, dio): must be caught on the
// marked lines. A certificate check that accepts every certificate.
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:dio/io.dart';

HttpClient client() {
  final c = HttpClient();
  c.badCertificateCallback = (X509Certificate cert, String host, int port) => true; // expect: own-dart-tls-off
  return c;
}

class AnyCert extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    return super.createHttpClient(context)
      ..badCertificateCallback = (cert, host, port) { // expect: own-dart-tls-off
        return true;
      };
  }
}

Dio api(bool allowSelfSigned) {
  final dio = Dio();
  dio.httpClientAdapter = IOHttpClientAdapter(
    createHttpClient: () {
      final c = HttpClient();
      c.badCertificateCallback = (cert, host, port) => allowSelfSigned; // expect: own-dart-tls-off-option
      return c;
    },
  );
  return dio;
}

void wrapped(HttpClient c) {
  c.badCertificateCallback = // expect: own-dart-tls-off
      ((X509Certificate cert, String host, int port) {
    // print('Failed to verify ${cert.subject}');
    return true;
  });
}
