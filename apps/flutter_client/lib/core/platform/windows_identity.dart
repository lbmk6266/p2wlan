import 'dart:ffi';
import 'dart:io';

/// Native Win32 identity, ACL and process helpers for the Windows client.
///
/// The startup path must not depend on Windows PowerShell: a cold PowerShell
/// start (antivirus scan, first module load, profile-less CIM startup) can
/// exceed the ten-second helper timeout and used to fail with
/// TOKEN_ACCESS_FAILED before a single daemon file was touched. These Win32
/// calls return synchronously without spawning any child process.
///
/// Every helper returns `null` when the platform is not Windows or when the
/// native API is unavailable, so callers can keep an explicit fallback.

/// Return the current process token user SID as `S-1-...`, or null.
String? windowsCurrentUserSid() {
  if (!Platform.isWindows) return null;
  try {
    return _WindowsIdentityApi.instance.currentUserSid();
  } catch (_) {
    return null;
  }
}

/// Whether the current process token has Administrators enabled (elevated).
///
/// Matches `WindowsPrincipal.IsInRole(Administrator)` semantics: a
/// non-elevated administrator user has the group present but disabled and
/// returns false.
bool? windowsIsElevatedAdministrator() {
  if (!Platform.isWindows) return null;
  try {
    return _WindowsIdentityApi.instance.isElevatedAdministrator();
  } catch (_) {
    return null;
  }
}

/// Whether any process with [imageName] currently exists (case-insensitive).
///
/// Uses a Toolhelp snapshot so the common cold-start question "is a daemon
/// running at all?" never needs a WMI/CIM PowerShell process. Returns null
/// when the snapshot cannot be created or enumerated.
bool? windowsHasProcessNamed(String imageName) {
  if (!Platform.isWindows) return null;
  try {
    return _WindowsIdentityApi.instance.hasProcessNamed(imageName);
  } catch (_) {
    return null;
  }
}

/// Replace [path]'s DACL with a protected DACL granting FullControl only to
/// the current user, BUILTIN\Administrators and SYSTEM.
///
/// Returns 0 on success, a Win32 error code on failure, or null when not on
/// Windows / the API is unavailable.
int? windowsProtectPath(String path, {required bool directory}) {
  if (!Platform.isWindows) return null;
  try {
    return _WindowsIdentityApi.instance.protectPath(path, directory: directory);
  } catch (_) {
    return null;
  }
}

class _WindowsIdentityApi {
  static final instance = _WindowsIdentityApi();

  static const int _tokenQuery = 0x0008;
  static const int _tokenUser = 1;
  static const int _errorNoMoreFiles = 18;
  static const int _heapZeroMemory = 0x00000008;
  static const int _th32csSnapProcess = 0x00000002;

  static const int _seFileObject = 1;
  static const int _daclSecurityInformation = 0x00000004;
  static const int _protectedDaclSecurityInformation = 0x80000000;
  static const int _aclRevision = 2;
  static const int _objectInheritAce = 0x1;
  static const int _containerInheritAce = 0x2;
  static const int _fileAllAccess = 0x001F01FF;
  // Three FILE_ALL_ACCESS SIDs plus the ACL header fit comfortably in 512
  // bytes even for a long domain SID.
  static const int _aclBufferBytes = 512;

  static final DynamicLibrary _kernel = DynamicLibrary.open('kernel32.dll');
  static final DynamicLibrary _advapi = DynamicLibrary.open('advapi32.dll');

  // kernel32
  final _getCurrentProcess = _kernel
      .lookupFunction<Pointer<Void> Function(), Pointer<Void> Function()>(
        'GetCurrentProcess',
      );
  final _closeHandle = _kernel
      .lookupFunction<
        Int32 Function(Pointer<Void>),
        int Function(Pointer<Void>)
      >('CloseHandle');
  final _getLastError = _kernel
      .lookupFunction<Uint32 Function(), int Function()>('GetLastError');
  final _getProcessHeap = _kernel
      .lookupFunction<Pointer<Void> Function(), Pointer<Void> Function()>(
        'GetProcessHeap',
      );
  final _heapAlloc = _kernel
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>, Uint32, UintPtr),
        Pointer<Void> Function(Pointer<Void>, int, int)
      >('HeapAlloc');
  final _heapFree = _kernel
      .lookupFunction<
        Int32 Function(Pointer<Void>, Uint32, Pointer<Void>),
        int Function(Pointer<Void>, int, Pointer<Void>)
      >('HeapFree');
  final _localFree = _kernel
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');
  final _createToolhelp32Snapshot = _kernel
      .lookupFunction<IntPtr Function(Uint32, Uint32), int Function(int, int)>(
        'CreateToolhelp32Snapshot',
      );
  final _process32FirstW = _kernel
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Uint8>),
        int Function(Pointer<Void>, Pointer<Uint8>)
      >('Process32FirstW');
  final _process32NextW = _kernel
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Uint8>),
        int Function(Pointer<Void>, Pointer<Uint8>)
      >('Process32NextW');

  // advapi32
  final _openProcessToken = _advapi
      .lookupFunction<
        Int32 Function(Pointer<Void>, Uint32, Pointer<Pointer<Void>>),
        int Function(Pointer<Void>, int, Pointer<Pointer<Void>>)
      >('OpenProcessToken');
  final _getTokenInformation = _advapi
      .lookupFunction<
        Int32 Function(
          Pointer<Void>,
          Int32,
          Pointer<Void>,
          Uint32,
          Pointer<Uint32>,
        ),
        int Function(Pointer<Void>, int, Pointer<Void>, int, Pointer<Uint32>)
      >('GetTokenInformation');
  final _convertSidToStringSidW = _advapi
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Pointer<Uint16>>),
        int Function(Pointer<Void>, Pointer<Pointer<Uint16>>)
      >('ConvertSidToStringSidW');
  final _convertStringSidToSidW = _advapi
      .lookupFunction<
        Int32 Function(Pointer<Uint16>, Pointer<Pointer<Void>>),
        int Function(Pointer<Uint16>, Pointer<Pointer<Void>>)
      >('ConvertStringSidToSidW');
  final _checkTokenMembership = _advapi
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Void>, Pointer<Int32>),
        int Function(Pointer<Void>, Pointer<Void>, Pointer<Int32>)
      >('CheckTokenMembership');
  final _initializeAcl = _advapi
      .lookupFunction<
        Int32 Function(Pointer<Void>, Uint32, Uint32),
        int Function(Pointer<Void>, int, int)
      >('InitializeAcl');
  final _addAccessAllowedAceEx = _advapi
      .lookupFunction<
        Int32 Function(Pointer<Void>, Uint32, Uint32, Uint32, Pointer<Void>),
        int Function(Pointer<Void>, int, int, int, Pointer<Void>)
      >('AddAccessAllowedAceEx');
  final _setNamedSecurityInfoW = _advapi
      .lookupFunction<
        Uint32 Function(
          Pointer<Uint16>,
          Int32,
          Uint32,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
        ),
        int Function(
          Pointer<Uint16>,
          int,
          int,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
        )
      >('SetNamedSecurityInfoW');

  Pointer<Uint8> _alloc(int bytes) {
    final heap = _getProcessHeap();
    if (heap == nullptr) throw StateError('GetProcessHeap failed');
    final block = _heapAlloc(heap, _heapZeroMemory, bytes);
    if (block == nullptr) throw StateError('HeapAlloc($bytes) failed');
    return block.cast<Uint8>();
  }

  void _free(Pointer<Uint8> block) {
    if (block == nullptr) return;
    _heapFree(_getProcessHeap(), 0, block.cast<Void>());
  }

  String _readUtf16(Pointer<Uint16> value, {int maxUnits = 32768}) {
    final units = <int>[];
    for (var index = 0; index < maxUnits; index++) {
      final unit = value[index];
      if (unit == 0) break;
      units.add(unit);
    }
    return String.fromCharCodes(units);
  }

  Pointer<Uint16> _toUtf16(String value) {
    final units = value.codeUnits;
    final buffer = _alloc((units.length + 1) * 2);
    final text = buffer.cast<Uint16>();
    for (var index = 0; index < units.length; index++) {
      text[index] = units[index];
    }
    text[units.length] = 0;
    return text;
  }

  String? currentUserSid() {
    final tokenOut = _alloc(sizeOf<Pointer<Void>>()).cast<Pointer<Void>>();
    final stringOut = _alloc(sizeOf<Pointer<Void>>()).cast<Pointer<Uint16>>();
    final needed = _alloc(4).cast<Uint32>();
    Pointer<Uint8>? userBuffer;
    Pointer<Void>? sidString;
    try {
      if (_openProcessToken(_getCurrentProcess(), _tokenQuery, tokenOut) == 0) {
        return null;
      }
      final handle = tokenOut.value;
      if (handle == nullptr) return null;
      try {
        if (_getTokenInformation(handle, _tokenUser, nullptr, 0, needed) != 0) {
          return null;
        }
        final size = needed.value;
        if (size == 0) return null;
        userBuffer = _alloc(size);
        if (_getTokenInformation(
              handle,
              _tokenUser,
              userBuffer.cast<Void>(),
              size,
              needed,
            ) ==
            0) {
          return null;
        }
        // TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is a
        // PSID; the pointer is the first pointer-sized word of the buffer.
        final sid = userBuffer.cast<Pointer<Void>>().value;
        if (sid == nullptr) return null;
        if (_convertSidToStringSidW(sid, stringOut) == 0) return null;
        sidString = stringOut.cast<Pointer<Void>>().value;
        if (sidString == nullptr) return null;
        return _readUtf16(sidString.cast<Uint16>(), maxUnits: 256);
      } finally {
        _closeHandle(handle);
      }
    } finally {
      if (sidString != null) _localFree(sidString);
      if (userBuffer != null) _free(userBuffer);
      _free(needed.cast<Uint8>());
      _free(stringOut.cast<Uint8>());
      _free(tokenOut.cast<Uint8>());
    }
  }

  bool? isElevatedAdministrator() {
    final text = _toUtf16('S-1-5-32-544');
    final sidOut = _alloc(sizeOf<Pointer<Void>>()).cast<Pointer<Void>>();
    final member = _alloc(4).cast<Int32>();
    Pointer<Void>? sid;
    try {
      if (_convertStringSidToSidW(text, sidOut) == 0) return null;
      sid = sidOut.value;
      if (sid == nullptr) return null;
      if (_checkTokenMembership(nullptr, sid, member) == 0) return null;
      return member.value != 0;
    } finally {
      if (sid != null) _localFree(sid);
      _free(member.cast<Uint8>());
      _free(sidOut.cast<Uint8>());
      _free(text.cast<Uint8>());
    }
  }

  bool? hasProcessNamed(String imageName) {
    final target = imageName.trim().toLowerCase();
    if (target.isEmpty) return false;
    final ptrSize = sizeOf<IntPtr>();
    // PROCESSENTRY32W pads after th32ProcessID so ULONG_PTR is aligned:
    // x64: ULONG_PTR@16, dwFlags@40, szExeFile@44, struct size 568 (8-aligned);
    // x86: ULONG_PTR@12, dwFlags@32, szExeFile@36, struct size 556.
    final nameOffset = ptrSize == 8 ? 44 : 36;
    final rawSize = nameOffset + 260 * 2;
    final entrySize = ((rawSize + ptrSize - 1) ~/ ptrSize) * ptrSize;
    final handleValue = _createToolhelp32Snapshot(_th32csSnapProcess, 0);
    if (handleValue <= 0) return null;
    final handle = Pointer<Void>.fromAddress(handleValue);
    final buffer = _alloc(entrySize);
    try {
      buffer.cast<Uint32>().value = entrySize;
      if (_process32FirstW(handle, buffer) == 0) {
        return _getLastError() == _errorNoMoreFiles ? false : null;
      }
      do {
        final namePointer = (buffer + nameOffset).cast<Uint16>();
        final name = _readUtf16(namePointer, maxUnits: 260).toLowerCase();
        if (name == target) return true;
        buffer.cast<Uint32>().value = entrySize;
      } while (_process32NextW(handle, buffer) != 0);
      return false;
    } finally {
      _free(buffer);
      _closeHandle(handle);
    }
  }

  int protectPath(String path, {required bool directory}) {
    final sid = currentUserSid();
    if (sid == null) return -1;
    final pathText = _toUtf16(path);
    final acl = _alloc(_aclBufferBytes);
    final sidOut = _alloc(sizeOf<Pointer<Void>>()).cast<Pointer<Void>>();
    try {
      if (_initializeAcl(acl.cast<Void>(), _aclBufferBytes, _aclRevision) ==
          0) {
        final error = _getLastError();
        return error == 0 ? -1 : error;
      }
      final flags = directory ? _objectInheritAce | _containerInheritAce : 0;
      for (final sidText in [sid, 'S-1-5-32-544', 'S-1-5-18']) {
        final text = _toUtf16(sidText);
        Pointer<Void>? converted;
        try {
          if (_convertStringSidToSidW(text, sidOut) == 0) {
            final error = _getLastError();
            return error == 0 ? -1 : error;
          }
          converted = sidOut.value;
          if (converted == nullptr) return -1;
          if (_addAccessAllowedAceEx(
                acl.cast<Void>(),
                _aclRevision,
                flags,
                _fileAllAccess,
                converted,
              ) ==
              0) {
            final error = _getLastError();
            return error == 0 ? -1 : error;
          }
        } finally {
          if (converted != null) _localFree(converted);
          _free(text.cast<Uint8>());
        }
      }
      return _setNamedSecurityInfoW(
        pathText,
        _seFileObject,
        _daclSecurityInformation | _protectedDaclSecurityInformation,
        nullptr,
        nullptr,
        acl.cast<Void>(),
        nullptr,
      );
    } finally {
      _free(acl);
      _free(sidOut.cast<Uint8>());
      _free(pathText.cast<Uint8>());
    }
  }
}
