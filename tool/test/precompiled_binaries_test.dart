// Regression tests for hook/src/precompiled_binaries.dart. They live in the
// tool package because it already imports the hook code and has no Flutter
// dependency: `cd tool && dart test`.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:code_assets/code_assets.dart';
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:hooks/hooks.dart';
import 'package:logging/logging.dart';
import 'package:path/path.dart' as path;
import 'package:test/test.dart';

import '../../hook/src/precompiled_binaries.dart';

final _logger = Logger.detached('test');

/// A two-member Cargo workspace with root config files, in a temp dir.
Directory _workspace() {
  final root = Directory.systemTemp.createTempSync('crate_hash_test_');
  void write(String relative, String content) {
    final file = File(path.joinAll([root.path, ...relative.split('/')]));
    file.parent.createSync(recursive: true);
    file.writeAsStringSync(content);
  }

  write('Cargo.toml', '[workspace]\nmembers = ["crates/ffi", "crates/core"]\n');
  write('Cargo.lock', 'version = 4\n');
  write('rust-toolchain.toml', '[toolchain]\nchannel = "1.0.0"\n');
  write('.cargo/config.toml', '[build]\n');
  write(PrecompiledBinariesConfig.fileName, 'url_prefix: x\npublic_key: y\n');
  write(
    'crates/ffi/Cargo.toml',
    '[package]\nname = "ffi"\n\n[lib]\ncrate-type = ["cdylib"]\n',
  );
  write('crates/ffi/src/lib.rs', 'pub fn f() {}\n');
  write('crates/core/Cargo.toml', '[package]\nname = "core"\n');
  write('crates/core/migrations/0001.sql', 'CREATE TABLE t (x);\n');
  addTearDown(() => root.deleteSync(recursive: true));
  return root;
}

CrateHash _hash(Directory root) => CrateHash(
  packageRoot: root.path,
  manifestDir: path.join(root.path, 'crates', 'ffi'),
);

/// A Linux host build input for [packageRoot] with [preference].
BuildInput _input(
  Directory packageRoot,
  LinkModePreference preference,
  Directory scratch,
) {
  final extension = CodeAssetExtension(
    targetOS: OS.linux,
    targetArchitecture: Architecture.x64,
    linkModePreference: preference,
  );
  final builder = BuildInputBuilder()
    ..setupShared(
      packageRoot: packageRoot.uri,
      packageName: 'ffi',
      outputDirectoryShared: scratch.uri.resolve('shared/'),
      outputFile: scratch.uri.resolve('output.json'),
    )
    ..setupBuildInput()
    ..config.setupBuild(linkingEnabled: false);
  extension
    ..setupLogger(_logger)
    ..setupBuildInput(builder);
  return builder.build();
}

void main() {
  group('CrateHash content', () {
    test('a final newline changes the digest', () {
      final withNewline = utf8.encode('SELECT 1;\n');
      final without = utf8.encode('SELECT 1;');
      expect(
        CrateHash.contentDigest(withNewline),
        isNot(CrateHash.contentDigest(without)),
      );
    });

    test('a CRLF checkout digests like an LF checkout', () {
      expect(
        CrateHash.contentDigest(utf8.encode('a\r\nb\r\n')),
        CrateHash.contentDigest(utf8.encode('a\nb\n')),
      );
    });

    test('a lone CR is content, not a line ending', () {
      expect(
        CrateHash.contentDigest(utf8.encode('a\rb')),
        isNot(CrateHash.contentDigest(utf8.encode('a\nb'))),
      );
    });

    test('non-UTF-8 bytes are hashed as they are', () {
      final crlf = Uint8List.fromList([0xff, 0x0d, 0x0a]);
      final lf = Uint8List.fromList([0xff, 0x0a]);
      expect(CrateHash.contentDigest(crlf), isNot(CrateHash.contentDigest(lf)));
    });

    test('removing a migration\'s final newline changes the crate hash', () {
      final root = _workspace();
      final before = _hash(root).compute();
      final sql = File(
        path.join(root.path, 'crates', 'core', 'migrations', '0001.sql'),
      );
      sql.writeAsStringSync('CREATE TABLE t (x);');
      expect(_hash(root).compute(), isNot(before));
    });

    test('converting every text file to CRLF keeps the crate hash', () {
      final root = _workspace();
      final before = _hash(root).compute();
      for (final file in _hash(root).files()) {
        file.writeAsStringSync(
          file.readAsStringSync().replaceAll('\n', '\r\n'),
        );
      }
      expect(_hash(root).compute(), before);
    });
  });

  group('hook dependencies', () {
    test('include every hashed file and directory', () {
      final root = _workspace();
      final deps = _hash(root).dependencies().map((u) => u.toFilePath());
      for (final relative in [
        'Cargo.toml',
        'Cargo.lock',
        'rust-toolchain.toml',
        path.join('.cargo', 'config.toml'),
        PrecompiledBinariesConfig.fileName,
        path.join('crates', 'core', 'Cargo.toml'),
        path.join('crates', 'core', 'migrations', '0001.sql'),
      ]) {
        expect(deps, contains(path.join(root.path, relative)));
      }
      // Directory dependencies end in a separator, as hooks_runner expects.
      expect(
        deps,
        contains('${path.join(root.path, 'crates', 'core', 'migrations')}/'),
      );
    });

    test('are registered before the cargo build runs', () async {
      // Without rust-toolchain.toml in the crate, native_toolchain_rust fails
      // before invoking cargo, which is enough to see what was registered.
      final root = _workspace();
      final scratch = Directory.systemTemp.createTempSync('hook_input_');
      addTearDown(() => scratch.deleteSync(recursive: true));
      final output = BuildOutputBuilder();
      await expectLater(
        const RustLibraryBuilder(
          cratePath: 'crates/ffi',
          libraryName: 'ffi',
          assetName: 'ffi.dart',
        ).run(
          input: _input(root, LinkModePreference.dynamic, scratch),
          output: output,
          logger: _logger,
          usePrecompiled: false,
        ),
        throwsA(anything),
      );
      final deps = output.build().dependencies.map((u) => u.toFilePath());
      expect(deps, contains(path.join(root.path, 'Cargo.toml')));
      expect(deps, contains(path.join(root.path, '.cargo', 'config.toml')));
      expect(
        deps,
        contains(path.join(root.path, 'crates', 'core', 'Cargo.toml')),
      );
    });
  });

  group('link mode', () {
    test('prefer_static becomes dynamic for the cargo build', () {
      final scratch = Directory.systemTemp.createTempSync('hook_input_');
      addTearDown(() => scratch.deleteSync(recursive: true));
      final input = _input(scratch, LinkModePreference.preferStatic, scratch);
      expect(
        dynamicLinkingInput(input).config.code.linkModePreference,
        LinkModePreference.dynamic,
      );
    });

    test('other preferences are left alone', () {
      final scratch = Directory.systemTemp.createTempSync('hook_input_');
      addTearDown(() => scratch.deleteSync(recursive: true));
      for (final preference in [
        LinkModePreference.dynamic,
        LinkModePreference.preferDynamic,
        LinkModePreference.static,
      ]) {
        final input = _input(scratch, preference, scratch);
        expect(identical(dynamicLinkingInput(input), input), isTrue);
      }
    });

    test(
      'a soft static preference does not ask cargo for a staticlib',
      () async {
        final root = _workspace();
        final scratch = Directory.systemTemp.createTempSync('hook_input_');
        addTearDown(() => scratch.deleteSync(recursive: true));
        Object? error;
        try {
          await const RustLibraryBuilder(
            cratePath: 'crates/ffi',
            libraryName: 'ffi',
            assetName: 'ffi.dart',
          ).run(
            input: _input(root, LinkModePreference.preferStatic, scratch),
            output: BuildOutputBuilder(),
            logger: _logger,
            usePrecompiled: false,
          );
        } on Object catch (e) {
          error = e;
        }
        // It still fails (the fixture has no rust-toolchain.toml), but not on
        // the crate type a static build would need.
        expect(error, isNotNull);
        expect('$error', isNot(contains('staticlib')));
      },
    );

    test('a strict static request is rejected', () async {
      final root = _workspace();
      final scratch = Directory.systemTemp.createTempSync('hook_input_');
      addTearDown(() => scratch.deleteSync(recursive: true));
      await expectLater(
        const RustLibraryBuilder(
          cratePath: 'crates/ffi',
          libraryName: 'ffi',
          assetName: 'ffi.dart',
        ).run(
          input: _input(root, LinkModePreference.static, scratch),
          output: BuildOutputBuilder(),
          logger: _logger,
          usePrecompiled: false,
        ),
        throwsA(isA<UnsupportedError>()),
      );
    });
  });

  group('download size limits', () {
    late HttpServer server;
    late Map<String, List<int>> files;
    late List<String> requests;
    late ed.KeyPair key;
    late Directory cache;

    setUp(() async {
      files = {};
      requests = [];
      key = ed.generateKey();
      cache = Directory.systemTemp.createTempSync('precompiled_cache_');
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        requests.add(request.uri.path);
        final body = files[request.uri.path];
        if (body == null) {
          request.response.statusCode = 404;
        } else if (request.uri.path.contains('/chunked/')) {
          request.response.add(body); // no Content-Length
        } else {
          request.response.contentLength = body.length;
          request.response.add(body);
        }
        await request.response.close();
      });
    });

    tearDown(() async {
      await server.close(force: true);
      cache.deleteSync(recursive: true);
    });

    Future<PrecompiledBinary?> download(String hash) => downloadPrecompiled(
      config: PrecompiledBinariesConfig(
        urlPrefix: 'http://127.0.0.1:${server.port}/',
        publicKey: key.publicKey,
      ),
      crateHash: hash,
      rustTriple: 'x86_64-unknown-linux-gnu',
      libraryFile: 'libffi.so',
      cacheDir: cache.path,
      logger: _logger,
      maxAttempts: 1,
    );

    void publish(String hash, List<int> library, List<int> signature) {
      files['/$hash/x86_64-unknown-linux-gnu_libffi.so'] = library;
      files['/$hash/x86_64-unknown-linux-gnu_libffi.so.sig'] = signature;
    }

    test('a signed library within the limits is used', () async {
      final library = Uint8List.fromList(List.filled(1000, 7));
      publish('ok', library, ed.sign(key.privateKey, library));
      final binary = await download('ok');
      expect(binary, isNotNull);
      expect(binary!.file.readAsBytesSync(), library);
    });

    test('an oversized signature is rejected before the library', () async {
      final library = Uint8List.fromList(List.filled(1000, 7));
      publish('bigsig', library, List.filled(maxSignatureBytes + 1, 1));
      expect(await download('bigsig'), isNull);
      expect(requests.where((r) => !r.endsWith('.sig')), isEmpty);
    });

    test('an oversized body without Content-Length is cut off', () async {
      final library = Uint8List.fromList(List.filled(1000, 7));
      publish('chunked', library, List.filled(maxSignatureBytes + 1, 1));
      expect(await download('chunked'), isNull);
    });
  });
}
