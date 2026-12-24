import 'dart:typed_data';

/// Public identity of the local PeerPipe node (mirrors Rust `VaultIdentityDto`).
class VaultIdentity {
  const VaultIdentity({
    required this.nodeId,
    required this.signPubkeyHex,
    required this.dhPubkeyHex,
    required this.nickname,
    required this.hasPin,
    required this.createdAt,
  });

  final String nodeId;
  final String signPubkeyHex;
  final String dhPubkeyHex;
  final String nickname;
  final bool hasPin;
  final int createdAt;

  String get shortNodeId => formatShortHex(nodeId);
}

/// Paired contact entry (mirrors Rust `ContactDto`).
class ContactItem {
  const ContactItem({
    required this.nodeId,
    required this.label,
    required this.signPubkeyHex,
    required this.dhPubkeyHex,
    this.directAddrs = const <String>[],
    this.relayUrl,
    required this.addedAt,
  });

  final String nodeId;
  final String label;
  final String signPubkeyHex;
  final String dhPubkeyHex;
  final List<String> directAddrs;
  final String? relayUrl;
  final int addedAt;

  String get shortNodeId => formatShortHex(nodeId);
}

/// Member of a group (mirrors Rust `GroupMemberDto`).
class GroupMember {
  const GroupMember({
    required this.nodeId,
    required this.label,
    required this.role,
  });

  final String nodeId;
  final String label;
  final String role;

  bool get isAdmin => role.toLowerCase() == 'admin';
  String get shortNodeId => formatShortHex(nodeId);
}

/// Encrypted group descriptor (mirrors Rust `GroupDto`).
class GroupItem {
  const GroupItem({
    required this.groupIdHex,
    required this.name,
    required this.epoch,
    required this.members,
    required this.isAdmin,
  });

  final String groupIdHex;
  final String name;
  final int epoch;
  final List<GroupMember> members;
  final bool isAdmin;

  String get shortGroupId => formatShortHex(groupIdHex);

  GroupItem copyWith({
    String? name,
    int? epoch,
    List<GroupMember>? members,
    bool? isAdmin,
  }) {
    return GroupItem(
      groupIdHex: groupIdHex,
      name: name ?? this.name,
      epoch: epoch ?? this.epoch,
      members: members ?? this.members,
      isAdmin: isAdmin ?? this.isAdmin,
    );
  }
}

/// Transfer lifecycle status (mirrors Rust `TransferStatusDto`).
enum TransferStatus {
  standby,
  accepted,
  downloading,
  paused,
  seeding,
  rejected,
  cancelled;

  String get label {
    switch (this) {
      case TransferStatus.standby:
        return 'Standby';
      case TransferStatus.accepted:
        return 'Accettato';
      case TransferStatus.downloading:
        return 'In download';
      case TransferStatus.paused:
        return 'In pausa';
      case TransferStatus.seeding:
        return 'Seeding';
      case TransferStatus.rejected:
        return 'Rifiutato';
      case TransferStatus.cancelled:
        return 'Annullato';
    }
  }

  static TransferStatus fromWire(String raw) {
    switch (raw.trim().toLowerCase()) {
      case 'standby':
        return TransferStatus.standby;
      case 'accepted':
        return TransferStatus.accepted;
      case 'downloading':
        return TransferStatus.downloading;
      case 'paused':
        return TransferStatus.paused;
      case 'seeding':
      case 'complete':
        return TransferStatus.seeding;
      case 'rejected':
      case 'failed':
        return TransferStatus.rejected;
      case 'cancelled':
        return TransferStatus.cancelled;
      default:
        return TransferStatus.standby;
    }
  }
}

/// File category used in the Vault Explorer filters.
enum FileCategory {
  all,
  image,
  video,
  document,
  archive,
  other;

  String get label {
    switch (this) {
      case FileCategory.all:
        return 'Tutti';
      case FileCategory.image:
        return 'Immagini';
      case FileCategory.video:
        return 'Video';
      case FileCategory.document:
        return 'Documenti';
      case FileCategory.archive:
        return 'Archivi';
      case FileCategory.other:
        return 'Altro';
    }
  }

  String? get apiValue {
    switch (this) {
      case FileCategory.all:
        return null;
      case FileCategory.image:
        return 'Image';
      case FileCategory.video:
        return 'Video';
      case FileCategory.document:
        return 'Document';
      case FileCategory.archive:
        return 'Archive';
      case FileCategory.other:
        return 'Other';
    }
  }

  static FileCategory fromApi(String raw) {
    switch (raw.trim().toLowerCase()) {
      case 'image':
        return FileCategory.image;
      case 'video':
        return FileCategory.video;
      case 'document':
        return FileCategory.document;
      case 'archive':
        return FileCategory.archive;
      default:
        return FileCategory.other;
    }
  }

  static FileCategory inferFromNameAndMime(String name, String mime) {
    final lowerMime = mime.toLowerCase();
    final lowerName = name.toLowerCase();
    if (lowerMime.startsWith('image/') ||
        _hasAnyExt(lowerName, const ['.png', '.jpg', '.jpeg', '.webp', '.gif', '.bmp', '.heic', '.svg'])) {
      return FileCategory.image;
    }
    if (lowerMime.startsWith('video/') ||
        _hasAnyExt(lowerName, const ['.mp4', '.mkv', '.mov', '.avi', '.webm', '.m4v'])) {
      return FileCategory.video;
    }
    if (lowerMime == 'application/pdf' ||
        lowerMime.startsWith('text/') ||
        lowerMime.contains('word') ||
        lowerMime.contains('sheet') ||
        lowerMime.contains('presentation') ||
        _hasAnyExt(lowerName, const ['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.md', '.csv'])) {
      return FileCategory.document;
    }
    if (lowerMime.contains('zip') ||
        lowerMime.contains('tar') ||
        lowerMime.contains('gzip') ||
        lowerMime.contains('7z') ||
        lowerMime.contains('rar') ||
        _hasAnyExt(lowerName, const ['.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar'])) {
      return FileCategory.archive;
    }
    return FileCategory.other;
  }

  static bool _hasAnyExt(String name, List<String> exts) {
    for (final ext in exts) {
      if (name.endsWith(ext)) return true;
    }
    return false;
  }
}

/// Live transfer item (mirrors Rust `TransferItemDto`).
class TransferItem {
  const TransferItem({
    required this.fileIdHex,
    required this.displayName,
    required this.mimeType,
    required this.category,
    required this.plaintextSize,
    required this.blobSize,
    required this.blobHashHex,
    this.groupIdHex,
    this.senderNodeId,
    this.isIncoming = true,
    required this.status,
    required this.seederCount,
    required this.progressPercent,
    required this.createdAt,
  });

  final String fileIdHex;
  final String displayName;
  final String mimeType;
  final FileCategory category;
  final int plaintextSize;
  final int blobSize;
  final String blobHashHex;
  final String? groupIdHex;
  final String? senderNodeId;
  final bool isIncoming;
  final TransferStatus status;
  final int seederCount;
  final int progressPercent;
  final int createdAt;

  bool get isIncomingStandby => isIncoming && status == TransferStatus.standby;

  TransferItem copyWith({
    TransferStatus? status,
    int? seederCount,
    int? progressPercent,
    bool? isIncoming,
  }) {
    return TransferItem(
      fileIdHex: fileIdHex,
      displayName: displayName,
      mimeType: mimeType,
      category: category,
      plaintextSize: plaintextSize,
      blobSize: blobSize,
      blobHashHex: blobHashHex,
      groupIdHex: groupIdHex,
      senderNodeId: senderNodeId,
      isIncoming: isIncoming ?? this.isIncoming,
      status: status ?? this.status,
      seederCount: seederCount ?? this.seederCount,
      progressPercent: progressPercent ?? this.progressPercent,
      createdAt: createdAt,
    );
  }
}

/// File entry stored inside the encrypted local vault (mirrors Rust `VaultFileDto`).
class VaultFileItem {
  const VaultFileItem({
    required this.fileIdHex,
    required this.displayName,
    required this.mimeType,
    required this.category,
    required this.plaintextSize,
    required this.blobHashHex,
    this.groupIdHex,
    required this.status,
    required this.createdAt,
  });

  final String fileIdHex;
  final String displayName;
  final String mimeType;
  final FileCategory category;
  final int plaintextSize;
  final String blobHashHex;
  final String? groupIdHex;
  final TransferStatus status;
  final int createdAt;
}

/// Invite link carrying a Base64URL payload strictly in `#fragment` (mirrors Rust `InviteLinkDto`).
class InviteLink {
  const InviteLink({
    required this.uri,
    required this.expiresAt,
    this.groupIdHex,
  });

  final String uri;
  final int expiresAt;
  final String? groupIdHex;
}

/// SPAKE2 session start output (mirrors Rust `SpakeStartDto`).
class SpakeStart {
  const SpakeStart({
    required this.sessionId,
    required this.publicMsgB64,
    required this.expiresAt,
  });

  final String sessionId;
  final String publicMsgB64;
  final int expiresAt;
}

/// SPAKE2 confirmation output (mirrors Rust `SpakeConfirmDto`).
class SpakeConfirm {
  const SpakeConfirm({
    required this.sessionId,
    required this.confirmMacB64,
    required this.signPubkeyHex,
    required this.dhPubkeyHex,
    required this.nodeId,
    this.directAddrs = const <String>[],
  });

  final String sessionId;
  final String confirmMacB64;
  final String signPubkeyHex;
  final String dhPubkeyHex;
  final String nodeId;
  final List<String> directAddrs;
}

/// Decrypted metadata from a fixed-size 256-byte `WakeUpPush` envelope.
class WakeUpInfo {
  const WakeUpInfo({
    required this.msgKind,
    required this.senderIdHashHex,
    required this.targetIdHex,
    required this.groupEpoch,
    required this.timestampUnixS,
  });

  final String msgKind;
  final String senderIdHashHex;
  final String targetIdHex;
  final int groupEpoch;
  final int timestampUnixS;
}

/// Sealed event hierarchy mirroring Rust `BridgeEventDto`.
sealed class BridgeEvent {
  const BridgeEvent();
}

final class TransferUpdatedEvent extends BridgeEvent {
  const TransferUpdatedEvent(this.transfer);
  final TransferItem transfer;
}

final class GroupUpdatedEvent extends BridgeEvent {
  const GroupUpdatedEvent(this.group);
  final GroupItem group;
}

final class ContactAddedEvent extends BridgeEvent {
  const ContactAddedEvent(this.contact);
  final ContactItem contact;
}

final class NodeStatusChangedEvent extends BridgeEvent {
  const NodeStatusChangedEvent({
    required this.online,
    required this.activeSeeders,
  });
  final bool online;
  final int activeSeeders;
}

final class ErrorOccurredEvent extends BridgeEvent {
  const ErrorOccurredEvent(this.message);
  final String message;
}

/// Native action emitted by Android notifications or Windows Toast buttons.
class NativeActionEvent {
  const NativeActionEvent({
    required this.action,
    this.fileIdHex,
    this.payload,
  });

  final String action;
  final String? fileIdHex;
  final Uint8List? payload;
}

String formatShortHex(String hex) {
  final trimmed = hex.trim();
  if (trimmed.length <= 14) return trimmed;
  return '${trimmed.substring(0, 6)}…${trimmed.substring(trimmed.length - 6)}';
}

String formatBytes(int bytes) {
  if (bytes < 0) return '0 B';
  if (bytes < 1024) return '$bytes B';
  const units = <String>['KB', 'MB', 'GB', 'TB'];
  double value = bytes / 1024;
  int unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex++;
  }
  return '${value.toStringAsFixed(value >= 100 ? 0 : 1)} ${units[unitIndex]}';
}

String formatCountdown(int remainingSeconds) {
  final clamped = remainingSeconds < 0 ? 0 : remainingSeconds;
  final m = clamped ~/ 60;
  final s = clamped % 60;
  return '${m.toString().padLeft(2, '0')}:${s.toString().padLeft(2, '0')}';
}

String formatTimestamp(int unixSeconds) {
  if (unixSeconds <= 0) return '—';
  final dt = DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000).toLocal();
  final d = dt.day.toString().padLeft(2, '0');
  final mo = dt.month.toString().padLeft(2, '0');
  final h = dt.hour.toString().padLeft(2, '0');
  final min = dt.minute.toString().padLeft(2, '0');
  return '$d/$mo/${dt.year} $h:$min';
}

String inferMimeTypeFromFileName(String name) {
  final lower = name.toLowerCase();
  if (lower.endsWith('.png')) return 'image/png';
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
  if (lower.endsWith('.webp')) return 'image/webp';
  if (lower.endsWith('.gif')) return 'image/gif';
  if (lower.endsWith('.mp4')) return 'video/mp4';
  if (lower.endsWith('.mkv')) return 'video/x-matroska';
  if (lower.endsWith('.mov')) return 'video/quicktime';
  if (lower.endsWith('.pdf')) return 'application/pdf';
  if (lower.endsWith('.txt')) return 'text/plain';
  if (lower.endsWith('.md')) return 'text/markdown';
  if (lower.endsWith('.csv')) return 'text/csv';
  if (lower.endsWith('.zip')) return 'application/zip';
  if (lower.endsWith('.7z')) return 'application/x-7z-compressed';
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return 'application/gzip';
  return 'application/octet-stream';
}
