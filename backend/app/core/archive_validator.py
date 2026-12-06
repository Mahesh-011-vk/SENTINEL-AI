import os
import stat
import zipfile
from pathlib import Path
from typing import List
from app.config import settings


class ArchiveSecurityError(Exception):
    """Raised when source archive violates path traversal, symlink, or resource limits."""
    pass


class ArchiveSecurityValidator:
    """
    Safely inspects and extracts untrusted source code archives, preventing
    Zip Slip, directory traversal, symlink escapes, and spoofed-header zip bombs.
    """

    CHUNK_SIZE = 65536

    @classmethod
    def validate_and_extract_zip(cls, archive_path: str, extract_to: str) -> List[str]:
        """
        Safely validate and extract a zip file to the target directory.
        Counts actual decompressed bytes during streaming to defeat spoofed headers.
        Returns a list of extracted file paths.
        """
        extract_dir = Path(extract_to).resolve()
        os.makedirs(extract_dir, exist_ok=True)

        if not os.path.exists(archive_path):
            raise ArchiveSecurityError(f"Archive file not found: {archive_path}")

        extracted_files: List[str] = []
        total_uncompressed_bytes = 0
        total_files = 0

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.infolist():
                    total_files += 1
                    if total_files > settings.MAX_ARCHIVE_FILES:
                        raise ArchiveSecurityError(
                            f"Archive file count exceeded safe limit ({settings.MAX_ARCHIVE_FILES} files)."
                        )

                    # Reject symlinks encoded in POSIX external attributes
                    unix_mode = member.external_attr >> 16
                    if stat.S_ISLNK(unix_mode):
                        raise ArchiveSecurityError(f"Symlink entry prohibited in archive: {member.filename}")

                    # Directory traversal and absolute/drive path checks
                    filename = member.filename
                    normalized_parts = filename.replace("\\", "/").split("/")
                    if (
                        ".." in normalized_parts
                        or filename.startswith("/")
                        or filename.startswith("\\")
                        or (len(normalized_parts[0]) >= 2 and normalized_parts[0][1] == ":")
                    ):
                        raise ArchiveSecurityError(f"Directory traversal detected in archive entry: {filename}")

                    target_path = (extract_dir / filename).resolve()
                    if target_path != extract_dir and not target_path.is_relative_to(extract_dir):
                        raise ArchiveSecurityError(f"Entry resolves outside target extraction directory: {filename}")

                    if member.is_dir():
                        os.makedirs(target_path, exist_ok=True)
                    else:
                        if total_uncompressed_bytes + member.file_size > settings.MAX_ARCHIVE_SIZE_BYTES:
                            raise ArchiveSecurityError(
                                f"Archive uncompressed size exceeded safe limit ({settings.MAX_ARCHIVE_SIZE_BYTES} bytes)."
                            )

                        os.makedirs(target_path.parent, exist_ok=True)
                        with zf.open(member) as source, open(target_path, "wb") as target:
                            while True:
                                chunk = source.read(cls.CHUNK_SIZE)
                                if not chunk:
                                    break
                                total_uncompressed_bytes += len(chunk)
                                if total_uncompressed_bytes > settings.MAX_ARCHIVE_SIZE_BYTES:
                                    target.close()
                                    if os.path.exists(target_path):
                                        os.remove(target_path)
                                    raise ArchiveSecurityError(
                                        f"Archive uncompressed stream exceeded safe limit ({settings.MAX_ARCHIVE_SIZE_BYTES} bytes)."
                                    )
                                target.write(chunk)
                        extracted_files.append(str(target_path))

        except zipfile.BadZipFile as e:
            raise ArchiveSecurityError(f"Corrupted or invalid zip file: {str(e)}")

        return extracted_files
