part of '../daemon_controller.dart';

/// A failed Windows DACL write with redacted child-process diagnostics.
///
/// The launcher must distinguish ACL failures from token file failures: both
/// happen before UAC, but only the former means the runtime root itself is
/// unsafe. The raw helper output never leaves this object unredacted.
class WindowsAclProtectionException implements Exception {
  WindowsAclProtectionException({
    required this.directory,
    required this.exitCode,
    required String stdout,
    required String stderr,
  }) : stdout = _sanitizeProbeOutput(stdout),
       stderr = _sanitizeProbeOutput(stderr);

  final bool directory;
  final int exitCode;
  final String stdout;
  final String stderr;

  String get diagnostic =>
      'windows_acl target=${directory ? 'directory' : 'file'} '
      'exitCode=$exitCode '
      'stdout=$stdout '
      'stderr=$stderr';

  @override
  String toString() => 'Windows ACL protection failed: $diagnostic';
}

/// Windows launch-token failures are deliberately more specific than the
/// broad pre-UAC failure classifier. A token write remains a token failure;
/// only a DACL write is an ACL failure.
DaemonStartupFailureCode windowsLaunchTokenFailureCodeForError(Object error) {
  return error is WindowsAclProtectionException
      ? DaemonStartupFailureCode.aclFailure
      : DaemonStartupFailureCode.tokenAccessFailed;
}

extension DaemonControllerLaunchToken on DaemonController {
  static final _launchTokenName = RegExp(r'^p2wlan-launch-[0-9a-f]+\.token$');

  /// Create a one-shot launch credential in the user-private runtime dir.
  Future<File> createEphemeralLaunchTokenFile(
    Directory runtimeDir,
    String token,
  ) async {
    await protectRuntimeDirectory(runtimeDir);
    await cleanupStaleLaunchTokenFiles(runtimeDir);

    final file = await writeEphemeralLaunchTokenFile(runtimeDir, token);
    try {
      await protectEphemeralLaunchTokenFile(file);
      return file;
    } catch (_) {
      try {
        if (await file.exists()) await file.delete();
      } catch (_) {}
      rethrow;
    }
  }

  /// Write a token only after its containing runtime directory is protected.
  ///
  /// Windows startup uses this directly after stage 5 so it cannot rewrite the
  /// runtime directory ACL a second time.
  Future<File> writeEphemeralLaunchTokenFile(
    Directory runtimeDir,
    String token,
  ) async {
    final random = math.Random.secure();
    final suffix = List.generate(
      16,
      (_) => random.nextInt(16).toRadixString(16),
    ).join();
    final file = File(
      '${runtimeDir.path}${Platform.pathSeparator}p2wlan-launch-$suffix.token',
    );
    try {
      await file.writeAsString(token, flush: true);
      return file;
    } catch (_) {
      try {
        if (await file.exists()) await file.delete();
      } catch (_) {}
      rethrow;
    }
  }

  /// Protect a token file after it has been written.
  Future<void> protectEphemeralLaunchTokenFile(File file) {
    return _restrictLaunchPath(file.path);
  }

  Future<void> protectRuntimeDirectory(Directory runtimeDir) async {
    final before = await FileSystemEntity.type(
      runtimeDir.path,
      followLinks: false,
    );
    if (before != FileSystemEntityType.notFound &&
        before != FileSystemEntityType.directory) {
      throw const UnsafeLaunchPathException();
    }
    await runtimeDir.create(recursive: true);
    await _restrictLaunchPath(runtimeDir.path, directory: true);
  }

  Future<void> deleteEphemeralLaunchTokenFile(File? file) async {
    if (file == null) return;
    if (await file.exists()) await file.delete();
  }

  Future<void> cleanupStaleLaunchTokenFiles(Directory runtimeDir) async {
    if (!await runtimeDir.exists()) return;
    final now = DateTime.now();
    await for (final entity in runtimeDir.list(followLinks: false)) {
      if (entity is! File) continue;
      final name = entity.uri.pathSegments.last;
      if (!_launchTokenName.hasMatch(name)) continue;
      try {
        final modified = await entity.lastModified();
        if (now.difference(modified) > const Duration(minutes: 10)) {
          await entity.delete();
        }
      } catch (_) {
        // A stale token may have been created by a prior elevated Windows
        // instance. It must not prevent the next launch from reaching UAC;
        // the protected runtime directory will be reused and the new token
        // gets a fresh random name.
      }
    }
  }

  Future<void> _restrictLaunchPath(
    String path, {
    bool directory = false,
  }) async {
    final kind = await FileSystemEntity.type(path, followLinks: false);
    if (kind !=
        (directory
            ? FileSystemEntityType.directory
            : FileSystemEntityType.file)) {
      throw const UnsafeLaunchPathException();
    }
    if (Platform.isWindows) {
      // Use SIDs rather than USERNAME/domain strings: a UAC prompt can be
      // completed with another administrator account, and name resolution is
      // locale/domain dependent. Native SetNamedSecurityInfoW replaces the
      // DACL with exactly three explicit Allow FullControl ACEs (current
      // user, BUILTIN\Administrators, SYSTEM) and marks it protected from
      // inheritance. It avoids spawning PowerShell on this hot startup path:
      // a cold PowerShell start could exceed the helper timeout before any
      // file was prepared.
      final errorCode = windowsProtectPath(path, directory: directory);
      if (errorCode != 0) {
        throw WindowsAclProtectionException(
          directory: directory,
          exitCode: errorCode ?? -1,
          stdout: '',
          stderr: 'SetNamedSecurityInfoW failed (win32_error=$errorCode)',
        );
      }
      return;
    }

    final result = await Process.run('/bin/chmod', [
      directory ? '700' : '600',
      path,
    ]);
    if (result.exitCode != 0) {
      throw PosixLaunchPathProtectionException(
        directory: directory,
        exitCode: result.exitCode,
      );
    }
  }
}
